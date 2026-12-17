import Photon.STS
import Photon.Model

/-!
# Abstract Ingestion Semantics & State Transition System

Defines pure block projection (filtering failed transactions and unknown trees,
preserving event/output/message/nullifier ordering), idempotent replay,
batch ingestion, atomic DB transaction staging (`beginBatch` / `commitBatch` /
`abortBatch`), snapshot restoration, and the `photonSTS` transition system.
-/

namespace Photon

/-! ## Helper Predicates on Lists and Trees -/

def isKnownTree (trees : List TreeMeta) (pk : Pubkey) : Bool :=
  trees.any (fun t => t.pubkey == pk)

def lookupTreeId (trees : List TreeMeta) (pk : Pubkey) : Option TreeId :=
  (trees.find? (fun t => t.pubkey == pk)).map (·.treeId)

/-- Highest `treeId` among unpaused known trees (`newest_unpaused_tree_id`). -/
def newestUnpausedTreeId (trees : List TreeMeta) : Option TreeId :=
  trees.foldl
    (fun acc t =>
      if !t.paused then
        match acc with
        | none => some t.treeId
        | some best => some (Nat.max best t.treeId)
      else acc)
    none

/-- All tree pubkeys referenced by a shielded event (`rings_transaction_trees`). -/
def eventTrees (e : ShieldedEventSpec) : List Pubkey :=
  e.outputTree :: (e.outputs.map (·.outputTree) ++ e.nullifiers.map (·.nullifierTree))

def eventUsesOnlyKnownTrees (trees : List TreeMeta) (e : ShieldedEventSpec) : Bool :=
  (eventTrees e).all (isKnownTree trees)

/-- Insertion sort by a strict comparator, used to normalize lists canonically. -/
def insertBy {α : Type} (lt : α → α → Bool) (x : α) : List α → List α
  | [] => [x]
  | y :: ys => if lt x y then x :: y :: ys else y :: insertBy lt x ys

def sortBy {α : Type} (lt : α → α → Bool) : List α → List α
  | [] => []
  | x :: xs => insertBy lt x (sortBy lt xs)

/-- Project one `ShieldedEventSpec`: normalize its child collections by their
canonical indices (`outputIndex`, `messageIndex`, `inputIndex`). -/
def normalizeEvent (e : ShieldedEventSpec) : ShieldedEventSpec :=
  { e with
    outputs := sortBy (fun a b => decide (a.outputIndex < b.outputIndex)) e.outputs
    messages := sortBy (fun a b => decide (a.messageIndex < b.messageIndex)) e.messages
    nullifiers := sortBy (fun a b => decide (a.inputIndex < b.inputIndex)) e.nullifiers }

/-- Project one source transaction into an optional `IndexedTx`.
Failed transactions and transactions without any retained shielded events
produce no indexed shielded transaction. -/
def projectTx (trees : List TreeMeta) (slot : Slot) (tx : SourceTx) : Option IndexedTx :=
  if tx.failed then none
  else
    let retained :=
      (tx.events.filter (eventUsesOnlyKnownTrees trees)).map normalizeEvent
    let sortedEvents := sortBy (fun a b => decide (a.eventIndex < b.eventIndex)) retained
    if sortedEvents.isEmpty then none
    else some { slot := slot, signature := tx.signature, events := sortedEvents }

/-- Extract ring registrations from non-failed transactions in a block. -/
def projectRingRegistrations (b : SourceBlock) : List RingRegistrationSpec :=
  b.transactions.flatMap (fun tx => if tx.failed then [] else tx.ringRegistrations)

/-- Extract nullifier batch updates for known trees from non-failed transactions. -/
def projectNullifierBatches (trees : List TreeMeta) (b : SourceBlock) : List NullifierBatchSpec :=
  b.transactions.flatMap (fun tx =>
    if tx.failed then []
    else tx.nullifierBatches.filter (fun u => isKnownTree trees u.tree))

/-- Project one source block into an `IndexedBlock`.
Transactions are stored sorted canonically by raw signature bytes; note that
empty blocks still produce an `IndexedBlock` carrying `slot` and `blockTime`. -/
def projectBlock (trees : List TreeMeta) (b : SourceBlock) : IndexedBlock :=
  let txs := b.transactions.filterMap (projectTx trees b.slot)
  let sortedTxs := sortBy (fun a b => bytesLt a.signature b.signature) txs
  { slot := b.slot
    blockTime := b.blockTime
    transactions := sortedTxs
    ringRegistrations := projectRingRegistrations b
    nullifierBatches := projectNullifierBatches trees b }

/-! ## Well-Formedness of Source Blocks & Committed State -/

def listStrictlySorted {α : Type} (lt : α → α → Bool) : List α → Bool
  | [] => true
  | [_] => true
  | x :: y :: rest => lt x y && listStrictlySorted lt (y :: rest)

/-- A projected `IndexedTx` is well-formed if its event list is non-empty and
its event/output/message/nullifier indices are strictly ascending. -/
def indexedTxWF (tx : IndexedTx) : Bool :=
  !tx.events.isEmpty &&
  listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) tx.events &&
  tx.events.all (fun e =>
    listStrictlySorted (fun a b => decide (a.outputIndex < b.outputIndex)) e.outputs &&
    listStrictlySorted (fun a b => decide (a.messageIndex < b.messageIndex)) e.messages &&
    listStrictlySorted (fun a b => decide (a.inputIndex < b.inputIndex)) e.nullifiers)

/-- A projected `IndexedBlock` is well-formed if its transactions have strictly
ascending distinct signatures and every transaction is well-formed. -/
def indexedBlockWF (blk : IndexedBlock) : Bool :=
  listStrictlySorted (fun a b => bytesLt a.signature b.signature) blk.transactions &&
  blk.transactions.all (fun tx => tx.slot == blk.slot && indexedTxWF tx)

/-- A `CommittedState` is well-formed if its blocks are ordered by strictly
increasing slot and every block is well-formed. -/
def committedStateWF (cs : CommittedState) : Bool :=
  listStrictlySorted (fun a b => decide (a.slot < b.slot)) cs.blocks &&
  cs.blocks.all indexedBlockWF

/-! ## Block and Batch Ingestion Transitions -/

def findBlockBySlot (blocks : List IndexedBlock) (slot : Slot) : Option IndexedBlock :=
  blocks.find? (fun b => b.slot == slot)

def maxIndexedSlot (cs : CommittedState) : Option Slot :=
  cs.blocks.getLast?.map (·.slot)

def firstIndexedSlot (cs : CommittedState) : Option Slot :=
  cs.blocks.head?.map (·.slot)

def latestContext (cs : CommittedState) : Option Context :=
  cs.blocks.getLast?.map (fun b => { slot := b.slot, blockTime := b.blockTime })

/-- Does `cs` contain a transaction with `sig` in any earlier block?
Under Solana's global signature uniqueness, new blocks do not reuse signatures
already committed in prior slots. -/
def hasSignatureInOtherSlot (cs : CommittedState) (slot : Slot) (sig : Sig) : Bool :=
  cs.blocks.any (fun b => b.slot != slot && b.transactions.any (fun tx => tx.signature == sig))

/-- Pure atomic ingestion of a single `SourceBlock` into `CommittedState`.
- If `b.slot` is already committed: accepted iff its projection is identical
  (idempotent replay / duplicate delivery / snapshot overlap), leaving state
  unchanged.
- Otherwise: accepted iff `b.slot` is strictly greater than every already
  committed slot (append-only ordered ingestion), the projected block is
  well-formed, and no transaction reuses a signature from an earlier slot. -/
def ingestBlock (cs : CommittedState) (b : SourceBlock) : Option CommittedState :=
  let proj := projectBlock cs.knownTrees b
  if !indexedBlockWF proj then none
  else
    match findBlockBySlot cs.blocks b.slot with
    | some existing =>
        if existing == proj then some cs else none
    | none =>
        let afterAll :=
          match maxIndexedSlot cs with
          | none => true
          | some lastSlot => lastSlot < b.slot
        let freshSigs :=
          proj.transactions.all (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature)
        if afterAll && freshSigs then
          some { cs with blocks := cs.blocks ++ [proj] }
        else
          none

/-- Atomic ingestion of a batch of blocks, defined as left fold of `ingestBlock`. -/
def ingestBatch (cs : CommittedState) : List SourceBlock → Option CommittedState
  | [] => some cs
  | b :: bs =>
      match ingestBlock cs b with
      | none => none
      | some cs' => ingestBatch cs' bs

/-- Check whether every block in `bs` is already committed with an identical
projection (used for explicit `retryBatch` validation). -/
def isCommittedReplay (cs : CommittedState) (bs : List SourceBlock) : Bool :=
  bs.all (fun b =>
    let proj := projectBlock cs.knownTrees b
    indexedBlockWF proj && findBlockBySlot cs.blocks b.slot == some proj)

/-- Trim a source block the way Photon's snapshotter does
(`is_rings_snapshot_transaction`), keeping only transactions containing Rings
events, nullifier tree batch updates, or ring registrations while retaining
block metadata (even for empty blocks). -/
def trimBlockForSnapshot (b : SourceBlock) : SourceBlock :=
  { b with
    transactions := b.transactions.filter (fun tx =>
      !tx.events.isEmpty || !tx.ringRegistrations.isEmpty || !tx.nullifierBatches.isEmpty) }

/-! ## The Photon State Transition System -/

def initialState (trees : List TreeMeta) : IndexerState :=
  { committed := { knownTrees := trees, blocks := [] }, pending := none }

def photonInit (s : IndexerState) : Prop :=
  s.committed.blocks = [] ∧ s.pending = none

/-- Deterministic state transition function for `photonSTS`.
Read-only query actions are enabled in every state (including while a batch is
staged in `pending`) and never mutate `s`. -/
def photonNext (s : IndexerState) : Action → Option IndexerState
  | .setTreeMeta trees =>
      -- Tree metadata sync only updates metadata when no batch is staged and
      -- no blocks are indexed yet, or adds new trees without erasing committed
      -- tree ids needed by already-indexed outputs.
      if s.pending.isSome then none
      else if s.committed.blocks.isEmpty then
        some { s with committed := { s.committed with knownTrees := trees } }
      else
        -- Preserves every existing tree pubkey's treeId while permitting new
        -- trees or pause-flag updates.
        let preservesExisting :=
          s.committed.knownTrees.all (fun old =>
            trees.any (fun t => t.pubkey == old.pubkey && t.treeId == old.treeId))
        if preservesExisting then
          some { s with committed := { s.committed with knownTrees := trees } }
        else none
  | .pauseTree pk flag =>
      if s.pending.isSome || !isKnownTree s.committed.knownTrees pk then none
      else
        let updated := s.committed.knownTrees.map (fun t =>
          if t.pubkey == pk then { t with paused := flag } else t)
        some { s with committed := { s.committed with knownTrees := updated } }
  | .indexBlock b =>
      if s.pending.isSome then none
      else (ingestBlock s.committed b).map (fun cs' => { s with committed := cs' })
  | .indexBatch bs =>
      if s.pending.isSome then none
      else (ingestBatch s.committed bs).map (fun cs' => { s with committed := cs' })
  | .retryBatch bs =>
      if s.pending.isSome then none
      else if isCommittedReplay s.committed bs then some s
      else none
  | .beginBatch bs =>
      if s.pending.isSome then none
      else some { s with pending := some bs }
  | .commitBatch =>
      match s.pending with
      | none => none
      | some bs =>
          (ingestBatch s.committed bs).map (fun cs' =>
            { committed := cs', pending := none })
  | .abortBatch =>
      match s.pending with
      | none => none
      | some _ => some { s with pending := none }
  | .restoreSnapshot bs =>
      if s.pending.isSome then none
      else
        let trimmed := bs.map trimBlockForSnapshot
        (ingestBatch s.committed trimmed).map (fun cs' => { s with committed := cs' })
  | .queryByTags _ => some s
  | .queryByNullifiers _ => some s
  | .queryBySignature _ => some s
  | .queryEncryptedUtxos _ => some s
  | .queryNextPageTags _ => some s
  | .resumeFromCheckpointTags _ => some s

def photonSTS : STS where
  State := IndexerState
  Action := Action
  init := photonInit
  next := photonNext

end Photon

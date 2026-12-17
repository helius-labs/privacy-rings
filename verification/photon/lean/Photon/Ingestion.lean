import Photon.STS
import Photon.Model
import Photon.Merkle

/-!
# Abstract Ingestion Semantics & State Transition System

Defines pure block projection (filtering failed transactions and unknown trees,
preserving event/output/message/nullifier ordering), idempotent replay,
batch ingestion (including executing `IndexedTreeState.applyBatchEvent` on
committed `NullifierBatchSpec` updates), atomic DB transaction staging
(`beginBatch` / `commitBatch` / `abortBatch`), tree metadata upsert &
`pauseTree`, snapshot restoration, and the `photonSTS` transition system.

## Batch-Validity Assumptions (for Theorem 3: Ingestion Equivalence)
In this abstract model, `ingestBatch` folds `ingestBlock` over an ordered batch
of blocks. Theorem 3 establishes exact partition invariance for any valid
ordered history (strictly ascending distinct block slots, globally unique
transaction signatures across and within blocks, well-formed per-tx event and
output indices, and valid contiguous nullifier batch updates). Production
Photon's bulk SQL optimizations (`StateUpdate::merge_updates`, chunked
`ON CONFLICT` upserts) are validated empirically against this abstract fold via
differential batch-partition fixtures and fuzzing, not formally extracted from
SQL.
-/

namespace Photon

/-! ## Helper Predicates on Lists and Trees -/

def isKnownTree (trees : List TreeMeta) (pk : Pubkey) : Bool :=
  trees.any (fun t => t.pubkey == pk)

def lookupTreeId (trees : List TreeMeta) (pk : Pubkey) : Option TreeId :=
  (trees.find? (fun t => t.pubkey == pk)).map (·.treeId)

/-- Upsert one `TreeMeta` entry by `pubkey`, matching Photon's
`upsert_tree_metadata` (updating an existing pubkey in place or appending a new
entry, while retaining omitted trees). -/
def upsertTreeMetaOne (trees : List TreeMeta) (tm : TreeMeta) : List TreeMeta :=
  match trees with
  | [] => [tm]
  | t :: rest =>
      if t.pubkey == tm.pubkey then tm :: rest
      else t :: upsertTreeMetaOne rest tm

def upsertTreeMetas (existing incoming : List TreeMeta) : List TreeMeta :=
  incoming.foldl upsertTreeMetaOne existing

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

def normalizeEvent (e : ShieldedEventSpec) : ShieldedEventSpec :=
  { e with
    outputs := sortBy (fun a b => decide (a.outputIndex < b.outputIndex)) e.outputs
    messages := sortBy (fun a b => decide (a.messageIndex < b.messageIndex)) e.messages
    nullifiers := sortBy (fun a b => decide (a.inputIndex < b.inputIndex)) e.nullifiers }

def projectTx (trees : List TreeMeta) (slot : Slot) (tx : SourceTx) : Option IndexedTx :=
  if tx.failed then none
  else
    let retained :=
      (tx.events.filter (eventUsesOnlyKnownTrees trees)).map normalizeEvent
    let sortedEvents := sortBy (fun a b => decide (a.eventIndex < b.eventIndex)) retained
    if sortedEvents.isEmpty then none
    else some { slot := slot, signature := tx.signature, events := sortedEvents }

def projectRingRegistrations (b : SourceBlock) : List RingRegistrationSpec :=
  b.transactions.flatMap (fun tx => if tx.failed then [] else tx.ringRegistrations)

def projectNullifierBatches (trees : List TreeMeta) (b : SourceBlock) : List NullifierBatchSpec :=
  b.transactions.flatMap (fun tx =>
    if tx.failed then []
    else tx.nullifierBatches.filter (fun u => isKnownTree trees u.tree))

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

def indexedTxWF (tx : IndexedTx) : Bool :=
  !tx.events.isEmpty &&
  listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) tx.events &&
  tx.events.all (fun e =>
    listStrictlySorted (fun a b => decide (a.outputIndex < b.outputIndex)) e.outputs &&
    listStrictlySorted (fun a b => decide (a.messageIndex < b.messageIndex)) e.messages &&
    listStrictlySorted (fun a b => decide (a.inputIndex < b.inputIndex)) e.nullifiers)

def indexedBlockWF (blk : IndexedBlock) : Bool :=
  listStrictlySorted (fun a b => bytesLt a.signature b.signature) blk.transactions &&
  blk.transactions.all (fun tx => tx.slot == blk.slot && indexedTxWF tx)

def committedStateWF (cs : CommittedState) : Bool :=
  listStrictlySorted (fun a b => decide (a.slot < b.slot)) cs.blocks &&
  cs.blocks.all indexedBlockWF

/-! ## Per-Tree Nullifier Queue & Indexed Tree Integration -/

def lookupNullifierTree (trees : List (Pubkey × IndexedTreeState)) (tree : Pubkey) :
    IndexedTreeState :=
  match trees.find? (fun p => p.1 == tree) with
  | some (_, st) => st
  | none => IndexedTreeState.init bn254FieldMaxNat

def upsertNullifierTree (trees : List (Pubkey × IndexedTreeState)) (tree : Pubkey)
    (st : IndexedTreeState) : List (Pubkey × IndexedTreeState) :=
  match trees with
  | [] => [(tree, st)]
  | (k, v) :: rest =>
      if k == tree then (tree, st) :: rest
      else (k, v) :: upsertNullifierTree rest tree st

/-- Extract `(inputQueueSeq, bytesToNat nullifier)` pairs for `tree` from committed `blocks`. -/
def queuedNullifiersNatForTree (blocks : List IndexedBlock) (tree : Pubkey) : List (Nat × Nat) :=
  blocks.flatMap (fun blk =>
    blk.transactions.flatMap (fun tx =>
      tx.events.flatMap (fun e =>
        e.nullifiers.filterMap (fun n =>
          if n.nullifierTree == tree then
            some (n.inputQueueSeq, bytesToNat n.nullifier)
          else none))))

/-- Execute every `NullifierBatchSpec` in a block against `nullifierTrees`
using `IndexedTreeState.applyBatchEvent`. Fails closed (`none`) on any gap,
non-contiguous queue, zero-batch event, or duplicate nullifier. -/
def applyBlockNullifierBatches (blocksWithNew : List IndexedBlock)
    (ntrees : List (Pubkey × IndexedTreeState))
    (batches : List NullifierBatchSpec) : Option (List (Pubkey × IndexedTreeState)) :=
  batches.foldlM
    (fun acc batch =>
      let cur := lookupNullifierTree acc batch.tree
      let queue := queuedNullifiersNatForTree blocksWithNew batch.tree
      match cur.applyBatchEvent queue batch.oldNextIndex batch.zkpBatchSize
              batch.numUpdate batch.sequenceNumber with
      | none => none
      | some nextSt => some (upsertNullifierTree acc batch.tree nextSt))
    ntrees

/-! ## Block and Batch Ingestion Transitions -/

def findBlockBySlot (blocks : List IndexedBlock) (slot : Slot) : Option IndexedBlock :=
  blocks.find? (fun b => b.slot == slot)

def maxIndexedSlot (cs : CommittedState) : Option Slot :=
  cs.blocks.getLast?.map (·.slot)

def firstIndexedSlot (cs : CommittedState) : Option Slot :=
  cs.blocks.head?.map (·.slot)

def latestContext (cs : CommittedState) : Option Context :=
  cs.blocks.getLast?.map (fun b => { slot := b.slot, blockTime := b.blockTime })

def hasSignatureInOtherSlot (cs : CommittedState) (slot : Slot) (sig : Sig) : Bool :=
  cs.blocks.any (fun b => b.slot != slot && b.transactions.any (fun tx => tx.signature == sig))

def hasOutputLeafInCommitted (cs : CommittedState) (tree : Pubkey) (leafIdx : Nat) : Bool :=
  cs.blocks.any (fun b =>
    b.transactions.any (fun tx =>
      tx.events.any (fun e =>
        e.outputs.any (fun o => o.outputTree == tree && o.leafIndex == leafIdx))))

/-- Pure atomic ingestion of a single `SourceBlock` into `CommittedState`.
- Replay of an already-committed slot: accepted iff the projected block is
  identical (idempotent replay), leaving state unchanged.
- New slot: accepted iff `b.slot` exceeds every committed slot, the projection
  is well-formed, no signature collides with an earlier slot, no `(outputTree,
  leafIndex)` collides with an already-committed output (matching the
  `rings_outputs` UNIQUE constraint), AND all `NullifierBatchSpec` updates
  succeed against `IndexedTreeState.applyBatchEvent`. -/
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
        let freshOutputs :=
          proj.transactions.all (fun tx =>
            tx.events.all (fun e =>
              e.outputs.all (fun o => !hasOutputLeafInCommitted cs o.outputTree o.leafIndex)))
        if afterAll && freshSigs && freshOutputs then
          let newBlocks := cs.blocks ++ [proj]
          match applyBlockNullifierBatches newBlocks cs.nullifierTrees proj.nullifierBatches with
          | none => none
          | some newNTrees =>
              some { cs with blocks := newBlocks, nullifierTrees := newNTrees }
        else
          none

/-- Atomic ingestion of a batch of blocks, defined as left fold of `ingestBlock`. -/
def ingestBatch (cs : CommittedState) : List SourceBlock → Option CommittedState
  | [] => some cs
  | b :: bs =>
      match ingestBlock cs b with
      | none => none
      | some cs' => ingestBatch cs' bs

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
  { committed := { knownTrees := trees, blocks := [], nullifierTrees := [] }, pending := none }

def photonInit (s : IndexerState) : Prop :=
  s.committed.blocks = [] ∧ s.committed.nullifierTrees = [] ∧ s.pending = none

/-- Deterministic state transition function for `photonSTS`.
- `setTreeMeta` uses upsert semantics (matching `upsert_tree_metadata`),
  preserving existing `treeId` mappings once blocks have been committed.
- `pauseTree` toggles `paused` on a known tree without altering `treeId` or blocks.
- Read-only query actions are enabled in every state and never mutate `s`. -/
def photonNext (s : IndexerState) : Action → Option IndexerState
  | .setTreeMeta trees =>
      if s.pending.isSome then none
      else if s.committed.blocks.isEmpty then
        some { s with committed := { s.committed with knownTrees := upsertTreeMetas s.committed.knownTrees trees } }
      else
        let merged := upsertTreeMetas s.committed.knownTrees trees
        let preservesExisting :=
          s.committed.knownTrees.all (fun old =>
            merged.any (fun t => t.pubkey == old.pubkey && t.treeId == old.treeId))
        if preservesExisting then
          some { s with committed := { s.committed with knownTrees := merged } }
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

import Photon.Model
import Photon.Ingestion

/-!
# Canonical History Projection & Query Semantics

Defines the abstract, SQL-independent query semantics for:
- `getShieldedTransactionsByTags`
- `getShieldedTransactionsByNullifiers`
- `getShieldedTransactionsBySignature`
- `getEncryptedUtxosByTags`

Every query reads ONLY `s.committed` (never `s.pending`), resolves ring program
IDs strictly from indexed `ringRegistrations`, enforces request validation,
`minContextSlot` / `context_floor` freshness, and the lower indexed-history
boundary.
-/

namespace Photon

/-! ## Option Max and Slot Filter Semantics -/

def optMax : Option Nat → Option Nat → Option Nat
  | none, y => y
  | x, none => x
  | some a, some b => some (Nat.max a b)

theorem optMax_none_left (y : Option Nat) : optMax none y = y := rfl

theorem optMax_none_right (x : Option Nat) : optMax x none = x := by
  cases x <;> rfl

theorem optMax_ge_left {x y : Option Nat} {m : Nat} (h : x = some m) :
    ∃ r, optMax x y = some r ∧ m ≤ r := by
  subst h
  cases y with
  | none => exact ⟨m, rfl, Nat.le_refl m⟩
  | some b => exact ⟨Nat.max m b, rfl, Nat.le_max_left m b⟩

theorem optMax_ge_right {x y : Option Nat} {m : Nat} (h : y = some m) :
    ∃ r, optMax x y = some r ∧ m ≤ r := by
  subst h
  cases x with
  | none => exact ⟨m, rfl, Nat.le_refl m⟩
  | some a => exact ⟨Nat.max a m, rfl, Nat.le_max_right a m⟩

def SlotFilter.isUnbounded (sf : SlotFilter) : Bool :=
  sf.gt.isNone && sf.gte.isNone && sf.lt.isNone && sf.lte.isNone

def SlotFilter.isUncapped (sf : SlotFilter) : Bool :=
  sf.lt.isNone && sf.lte.isNone

def SlotFilter.contains (sf : SlotFilter) (slot : Slot) : Bool :=
  (match sf.gt with | none => true | some b => b < slot) &&
  (match sf.gte with | none => true | some b => b ≤ slot) &&
  (match sf.lt with | none => true | some b => slot < b) &&
  (match sf.lte with | none => true | some b => slot ≤ b)

/-- Newest slot strictly below the filtered range (`SlotFilter::floor`).
Used for freshness checks (`contextFloor`). -/
def SlotFilter.floor (sf : SlotFilter) : Option Slot :=
  optMax sf.gt (sf.gte.bind (fun b => if b == 0 then none else some (b - 1)))

/-- Lowest slot explicitly required by a `gt` or `gte` bound.
Unlike `floor + 1`, this preserves `gte = some 0` as requiring slot `0`
so a reader explicitly requesting `gte: 0` against an indexer whose first
indexed block is `> 0` is rejected rather than silently truncated. -/
def SlotFilter.requiredLowerSlot (sf : SlotFilter) : Option Slot :=
  optMax (sf.gt.map (· + 1)) sf.gte

def SlotFilter.afterSlot (slot : Slot) : SlotFilter :=
  { gt := some slot, gte := none, lt := none, lte := none }

/-- Minimum snapshot slot required to answer a paginated history query
(`PageRequest::context_floor`). -/
def contextFloor (minContextSlot : Option Slot) (token : Option TxPos)
    (sf : SlotFilter) : Option Slot :=
  optMax (optMax minContextSlot (token.map (·.slot))) sf.floor

/-- Minimum historical slot that must be covered by the indexer's first
indexed block for a resume / lower-bounded read to be complete. -/
def resumeRequiredSlot (token : Option TxPos) (sf : SlotFilter) : Option Slot :=
  optMax (token.map (·.slot)) sf.requiredLowerSlot

/-! ## Ring Resolution and Event / Output Hydration -/

/-- Resolve `ringConfig` to its registered `programId` from committed
`CREATE_RING_CONFIG` registrations. Because `ring_configs` is append-only
(`ON CONFLICT DO NOTHING`), the first registration wins. -/
def resolveRingProgramId (cs : CommittedState) (rc : Option Pubkey) : Option Pubkey :=
  match rc with
  | none => none
  | some cfg =>
      let allRegs := cs.blocks.flatMap (·.ringRegistrations)
      (allRegs.find? (fun r => r.ringConfig == cfg)).map (·.programId)

def hydrateOutputSlot (trees : List TreeMeta) (o : OutputSpec) : OutputSlotView :=
  { viewTag := o.viewTag
    hash := o.utxoHash
    tree := o.outputTree
    treeId := (lookupTreeId trees o.outputTree).getD 0
    leafIndex := o.leafIndex
    payload := o.payload }

def hydrateMessage (m : MessageSpec) : MessageView :=
  { viewTag := m.viewTag, payload := m.payload }

def hydrateEvent (cs : CommittedState) (slot : Slot) (sig : Sig)
    (e : ShieldedEventSpec) : ShieldedEventView :=
  { slot := slot
    signature := sig
    eventIndex := e.eventIndex
    txViewingPk := e.txViewingPk
    salt := e.salt
    outputSlots := e.outputs.map (hydrateOutputSlot cs.knownTrees)
    messages := e.messages.map hydrateMessage
    nullifiers := e.nullifiers.map (·.nullifier)
    proofless := e.proofless
    ringConfig := e.ringConfig
    ringProgramId := resolveRingProgramId cs e.ringConfig }

/-! ## Selection Predicates -/

def ringMatches (rf : Option RingFilter) (e : ShieldedEventSpec) : Bool :=
  match rf with
  | none => true
  | some r => e.ringConfig == some r.derivedConfig

def outputMatchesTags (tags : List Hash32) (o : OutputSpec) : Bool :=
  tags.isEmpty || tags.contains o.viewTag

def messageMatchesTags (tags : List Hash32) (m : MessageSpec) : Bool :=
  tags.isEmpty || tags.contains m.viewTag

def eventMatchesTags (tags : List Hash32) (rf : Option RingFilter)
    (e : ShieldedEventSpec) : Bool :=
  ringMatches rf e &&
  (if tags.isEmpty then rf.isSome
   else e.outputs.any (fun o => tags.contains o.viewTag) ||
        e.messages.any (fun m => tags.contains m.viewTag))

def eventMatchesNullifiers (nullifiers : List Hash32) (e : ShieldedEventSpec) : Bool :=
  e.nullifiers.any (fun n => nullifiers.contains n.nullifier)

/-! ## Canonical Filtered History (Pre-Pagination) -/

/-- All committed transactions in canonical order: ascending `slot`, then
ascending raw `signature` bytes (since blocks are strictly sorted by slot and
each block's transactions are strictly sorted by raw signature bytes). -/
def allCommittedTxs (cs : CommittedState) : List IndexedTx :=
  cs.blocks.flatMap (·.transactions)

def canonicalByTags (cs : CommittedState) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) : List TransactionEventsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else if tx.events.any (eventMatchesTags tags rf) then
      let visibleEvents := tx.events.filter (ringMatches rf)
      some { slot := tx.slot
             signature := tx.signature
             events := visibleEvents.map (hydrateEvent cs tx.slot tx.signature) }
    else none)

def canonicalByNullifiers (cs : CommittedState) (nullifiers : List Hash32)
    (sf : SlotFilter) : List TransactionEventsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else if tx.events.any (eventMatchesNullifiers nullifiers) then
      some { slot := tx.slot
             signature := tx.signature
             events := tx.events.map (hydrateEvent cs tx.slot tx.signature) }
    else none)

def canonicalEncryptedUtxos (cs : CommittedState) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) : List TransactionOutputsView :=
  (allCommittedTxs cs).filterMap (fun tx =>
    if !sf.contains tx.slot then none
    else
      let matchedOutputs :=
        tx.events.flatMap (fun e =>
          if !ringMatches rf e then []
          else
            let outs :=
              if tags.isEmpty && rf.isSome then e.outputs
              else e.outputs.filter (fun o => tags.contains o.viewTag)
            outs.map (fun o =>
              { slot := tx.slot
                signature := tx.signature
                outputSlot := hydrateOutputSlot cs.knownTrees o
                txViewingPk := e.txViewingPk
                salt := e.salt : EncryptedUtxoView }))
      if matchedOutputs.isEmpty then none
      else some { slot := tx.slot, signature := tx.signature, outputs := matchedOutputs })

/-! ## Request Validation and Pre-Query Guards -/

def validateLimit (limit : Nat) : Option QueryError :=
  if MIN_PAGE_LIMIT ≤ limit && limit ≤ PAGE_LIMIT then none
  else some .invalidLimit

def validateTagsRequest (req : TagsQuery) : Option QueryError :=
  if req.rawTokenInvalid then some .invalidPaginationToken
  else match validateLimit req.limit with
  | some err => some err
  | none =>
      if req.tags.isEmpty && req.ringFilter.isNone then some .validationError
      else if req.tags.length > PAGE_LIMIT then some .validationError
      else none

def validateNullifiersRequest (req : NullifiersQuery) : Option QueryError :=
  if req.rawTokenInvalid then some .invalidPaginationToken
  else match validateLimit req.limit with
  | some err => some err
  | none =>
      if req.nullifiers.isEmpty then some .validationError
      else if req.nullifiers.length > PAGE_LIMIT then some .validationError
      else none

/-- Upper slot bounds (`lt`/`lte`) do not enter `contextFloor`, so Photon
rejects values exceeding `i64::MAX` when binding SQL parameters in
`page_sql_conditions` (`bind_u64_as_i64`), after context and history checks. -/
def upperBoundExceedsI64 (sf : SlotFilter) : Bool :=
  (match sf.lt with | some b => b > MAX_I64 | none => false) ||
  (match sf.lte with | some b => b > MAX_I64 | none => false)

def checkContextAndResume (cs : CommittedState) (minContextSlot : Option Slot)
    (token : Option TxPos) (sf : SlotFilter) : QueryResult Context :=
  let finish (ctx : Context) : QueryResult Context :=
    if upperBoundExceedsI64 sf then .err .validationError else .ok ctx
  match latestContext cs with
  | none => .err .noDataIndexed
  | some ctx =>
      match contextFloor minContextSlot token sf with
      | some fl =>
          if ctx.slot < fl then .err (.minimumContextSlot ctx.slot)
          else
            match resumeRequiredSlot token sf with
            | none => finish ctx
            | some needed =>
                match firstIndexedSlot cs with
                | some first =>
                    if needed ≥ first then finish ctx
                    else .err .historyPrecedesIndexed
                | none => .err .historyPrecedesIndexed
      | none =>
          match resumeRequiredSlot token sf with
          | none => finish ctx
          | some needed =>
              match firstIndexedSlot cs with
              | some first =>
                  if needed ≥ first then finish ctx
                  else .err .historyPrecedesIndexed
              | none => .err .historyPrecedesIndexed

/-! ## Signature Lookup Semantics -/

/-- Pure semantics of `getShieldedTransactionsBySignature`.
Reads `context`, `outputTreeId`, and all matching events atomically from the
same committed snapshot `cs`, returning full `ringConfig` and resolved
`ringProgramId` so it agrees with history queries. -/
def evalQueryBySignature (cs : CommittedState) (sig : Sig) :
    QueryResult SignatureLookupView :=
  match latestContext cs with
  | none => .err .noDataIndexed
  | some ctx =>
      let matchedEvents :=
        (allCommittedTxs cs).flatMap (fun tx =>
          if tx.signature == sig then
            tx.events.map (hydrateEvent cs tx.slot tx.signature)
          else [])
      .ok { context := ctx
            outputTreeId := newestUnpausedTreeId cs.knownTrees
            events := matchedEvents }

end Photon

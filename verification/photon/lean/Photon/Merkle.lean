import Photon.Model

/-!
# Structural Merkle State, Dense Root History & Indexed Nullifier Tree Model

Models the structural and state-transition invariants of Photon's Merkle
persistence independently of cryptographic hash security:
1. State (UTXO) vs Nullifier tree separation under a shared `tree : Pubkey` account.
2. Hash-abstracted binary Merkle tree (`combine : α → α → α`), leaf persistence,
   slot-final root sequence, and inclusion proof round-trip consistency.
3. Dense on-chain state root-history index tracking (index 0 = init root, +1 per
   distinct updating slot modulo `STATE_ROOT_HISTORY_CAPACITY`; empty/skipped
   slots consume no entry and same-slot updates share one entry) vs nullifier
   root-history index (`rootSeq % NULLIFIER_ROOT_HISTORY_CAPACITY`).
4. Full indexed nullifier tree (`IndexedTreeState`) with strengthened linked-list
   invariant `IndexedTreeWF` (sentinel, unique leafIndex & value, exact index
   coverage `0..nextLeaf-1`, `nextIndex` link consistency, partition coverage,
   and range disjointness), `applyBatchEvent`, structural `linksEq` for
   multi-sequence cascade equivalence, and full exclusion-range query.
-/

namespace Photon

/-! ## 1. Logical Tree Separation (`(tree, TreeKind)` keyspace) -/

inductive LogicalTreeKind where
  | state
  | nullifier
  deriving DecidableEq, Repr

structure TreeNodeKey where
  tree : Pubkey
  kind : LogicalTreeKind
  nodeIdx : Nat
  deriving DecidableEq, Repr

structure TreeNodeEntry where
  key : TreeNodeKey
  hash : Hash32
  seq : Nat
  deriving DecidableEq, Repr

abbrev NodeStore := List TreeNodeEntry

def NodeStore.lookup (store : NodeStore) (k : TreeNodeKey) : Option (Hash32 × Nat) :=
  (store.find? (fun e => e.key == k)).map (fun e => (e.hash, e.seq))

def NodeStore.upsert (store : NodeStore) (k : TreeNodeKey) (h : Hash32) (s : Nat) : NodeStore :=
  match store with
  | [] => [{ key := k, hash := h, seq := s }]
  | e :: rest =>
      if e.key == k then
        if s ≥ e.seq then { key := k, hash := h, seq := s } :: rest
        else e :: rest
      else e :: NodeStore.upsert rest k h s

/-! ## 2. Hash-Abstracted Binary Merkle Tree -/

inductive BinTree (α : Type) : Nat → Type where
  | leaf (val : α) : BinTree α 0
  | node {h : Nat} (left right : BinTree α h) : BinTree α (h + 1)

def BinTree.root {α : Type} (combine : α → α → α) : {h : Nat} → BinTree α h → α
  | 0, .leaf v => v
  | _ + 1, .node l r => combine (l.root combine) (r.root combine)

def verifyMerklePath {α : Type} [DecidableEq α] (combine : α → α → α)
    (leafVal : α) : List (Bool × α) → α
  | [] => leafVal
  | (isRight, sib) :: rest =>
      let parent := if isRight then combine sib leafVal else combine leafVal sib
      verifyMerklePath combine parent rest

def BinTree.leafAt {α : Type} : {h : Nat} → BinTree α h → Nat → α
  | 0, .leaf v, _ => v
  | h + 1, .node l r, idx =>
      if idx < 2 ^ h then l.leafAt idx else r.leafAt (idx - 2 ^ h)

def BinTree.proofAt {α : Type} (combine : α → α → α) :
    {h : Nat} → BinTree α h → Nat → List (Bool × α)
  | 0, .leaf _, _ => []
  | h + 1, .node l r, idx =>
      if idx < 2 ^ h then
        l.proofAt combine idx ++ [(false, r.root combine)]
      else
        r.proofAt combine (idx - 2 ^ h) ++ [(true, l.root combine)]

def BinTree.setLeaf {α : Type} : {h : Nat} → BinTree α h → Nat → α → BinTree α h
  | 0, .leaf _, _, v => .leaf v
  | h + 1, .node l r, idx, v =>
      if idx < 2 ^ h then .node (l.setLeaf idx v) r
      else .node l (r.setLeaf (idx - 2 ^ h) v)

/-! ## 3. Slot-Final State Root Metadata & Dense History Ring Indices -/

structure StateLeafWrite where
  leafIndex : Nat
  hash : Hash32
  slot : Slot
  deriving DecidableEq, Repr

def slotFinalSeq (writes : List StateLeafWrite) : Option Slot :=
  writes.foldl
    (fun acc w =>
      match acc with
      | none => some w.slot
      | some s => some (Nat.max s w.slot))
    none

/-- Whether `blk` appends at least one output to state tree `tree`. -/
def blockUpdatesStateTree (tree : Pubkey) (blk : IndexedBlock) : Bool :=
  blk.transactions.any (fun tx =>
    tx.events.any (fun e => e.outputs.any (fun o => o.outputTree == tree)))

/-- Dense on-chain root-history position for a state tree across `blocks`.
Index `0` holds the initial empty root; each distinct updating slot advances
the dense ring by 1 modulo `STATE_ROOT_HISTORY_CAPACITY`. Skipped/empty slots
consume no entry and same-slot outputs overwrite the same entry. -/
def expectedStateRootHistoryIndex (blocks : List IndexedBlock) (tree : Pubkey) : Nat :=
  let updatingSlots := (blocks.filter (blockUpdatesStateTree tree)).length
  updatingSlots % STATE_ROOT_HISTORY_CAPACITY

/-- On-chain root-history position for a nullifier tree (`rootSeq % capacity`). -/
def expectedNullifierRootHistoryIndex (rootSeq : Nat) : Nat :=
  rootSeq % NULLIFIER_ROOT_HISTORY_CAPACITY

/-! ## 4. Indexed Nullifier Tree (Full Linked-Range Model) -/

/-- Initial indexed nullifier tree containing only the zeroeth exclusion sentinel
`(leafIndex = 0, value = 0, nextIndex = 0, nextValue = maxBound, seq = 0)`. -/
def IndexedTreeState.init (maxBound : Nat) : IndexedTreeState :=
  { maxBound := maxBound
    elems := [{ leafIndex := 0, value := 0, nextIndex := 0, nextValue := maxBound, seq := 0 }]
    nextLeaf := 1
    rootSeq := 0 }

def IndexedTreeState.findLow (st : IndexedTreeState) (v : Nat) : Option IndexedElem :=
  st.elems.find? (fun e => e.value < v && v < e.nextValue)

def IndexedTreeState.containsValue (st : IndexedTreeState) (v : Nat) : Bool :=
  st.elems.any (fun e => e.value == v)

/-- Strip the per-row sequence stamp from an element so we can state exact
structural link equivalence between sequential batches (advancing `seq`) and
cascaded batches (single `seq`). -/
structure IndexedElemLinks where
  leafIndex : Nat
  value : Nat
  nextIndex : Nat
  nextValue : Nat
  deriving DecidableEq, Repr

def IndexedElem.links (e : IndexedElem) : IndexedElemLinks :=
  { leafIndex := e.leafIndex, value := e.value, nextIndex := e.nextIndex, nextValue := e.nextValue }

def IndexedTreeState.linksEq (a b : IndexedTreeState) : Prop :=
  a.maxBound = b.maxBound ∧
  a.nextLeaf = b.nextLeaf ∧
  a.elems.map IndexedElem.links = b.elems.map IndexedElem.links

/-- Insert one nullifier `v` into `st` at sequence `batchSeq`, mirroring
`reconstruct_batch_updates` in `nullifier_tree_batch_update.rs`. -/
def IndexedTreeState.insertOne (st : IndexedTreeState) (v : Nat) (batchSeq : Nat) :
    Option IndexedTreeState :=
  if v == 0 || v ≥ st.maxBound || st.containsValue v then none
  else
    match st.findLow v with
    | none => none
    | some low =>
        let newIdx := st.nextLeaf
        let updatedElems :=
          st.elems.map (fun e =>
            if e.leafIndex == low.leafIndex then
              { e with nextIndex := newIdx, nextValue := v, seq := batchSeq }
            else e)
        let newElem : IndexedElem :=
          { leafIndex := newIdx
            value := v
            nextIndex := low.nextIndex
            nextValue := low.nextValue
            seq := batchSeq }
        some { st with
               elems := updatedElems ++ [newElem]
               nextLeaf := newIdx + 1
               rootSeq := batchSeq }

def IndexedTreeState.insertMany (st : IndexedTreeState) (vs : List Nat) (batchSeq : Nat) :
    Option IndexedTreeState :=
  vs.foldlM (fun acc v => acc.insertOne v batchSeq) st

def fetchContiguousQueue (queue : List (Nat × Nat)) (startSeq count : Nat) : Option (List Nat) :=
  let rec go (offset : Nat) : Nat → Option (List Nat)
    | 0 => some []
    | k + 1 =>
        match queue.find? (fun p => p.1 == startSeq + offset) with
        | none => none
        | some (_, v) =>
            match go (offset + 1) k with
            | none => none
            | some rest => some (v :: rest)
  go 0 count

/-- Apply one `NullifierTreeBatchUpdate` event against `queue`, mirroring
`persist_nullifier_tree_batch_update` in `nullifier_tree_batch_update.rs`. -/
def IndexedTreeState.applyBatchEvent (st : IndexedTreeState) (queue : List (Nat × Nat))
    (oldNextIndex zkpBatchSize numUpdate sequenceNumber : Nat) : Option IndexedTreeState :=
  let appended := zkpBatchSize * numUpdate
  if appended == 0 then none
  else if st.nextLeaf == oldNextIndex then
    match fetchContiguousQueue queue oldNextIndex appended with
    | none => none
    | some vals => st.insertMany vals sequenceNumber
  else if st.nextLeaf < oldNextIndex + appended then
    -- Fail closed on gap!
    none
  else
    -- Already applied (replay): verify every leaf matches the queued nullifier.
    match fetchContiguousQueue queue oldNextIndex appended with
    | none => none
    | some vals =>
        let ok :=
          (List.range appended).all (fun i =>
            match vals[i]?, st.elems.find? (fun e => e.leafIndex == oldNextIndex + i) with
            | some v, some e => e.value == v
            | _, _ => false)
        if ok then
          if st.nextLeaf == oldNextIndex + appended then
            some { st with rootSeq := sequenceNumber }
          else some st
        else none

/-- Full structural & linked-list invariant of an indexed nullifier tree:
1. `0 < maxBound`.
2. Zeroeth sentinel `(leafIndex = 0, value = 0)` is present.
3. Every element has a strictly positive exclusion interval `e.value < e.nextValue ≤ maxBound`.
4. Unique `leafIndex` and unique `value` across all elements.
5. Exact index coverage: every `e` has `e.leafIndex < nextLeaf`, every `i < nextLeaf`
   is occupied by some element, and `elems.length = nextLeaf`.
6. **Link consistency (`nextIndex` integrity)**:
   - If `e.nextValue = maxBound`, then `e.nextIndex = 0` (wraps to sentinel).
   - If `e.nextValue < maxBound`, there exists `nxt ∈ elems` with
     `nxt.leafIndex = e.nextIndex ∧ nxt.value = e.nextValue`.
7. Partition coverage: every `x ∈ (0, maxBound)` is either an element's `value`
   or strictly inside some element's open interval `(e.value, e.nextValue)`.
8. Range disjointness: no element's `value` falls strictly inside another
   element's `(e.value, e.nextValue)`. -/
def IndexedTreeWF (st : IndexedTreeState) : Prop :=
  0 < st.maxBound ∧
  (∃ z ∈ st.elems, z.leafIndex = 0 ∧ z.value = 0) ∧
  (∀ e ∈ st.elems, e.value < e.nextValue ∧ e.nextValue ≤ st.maxBound) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, e₁.leafIndex = e₂.leafIndex → e₁ = e₂) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, e₁.value = e₂.value → e₁ = e₂) ∧
  (∀ e ∈ st.elems, e.leafIndex < st.nextLeaf) ∧
  (∀ i, i < st.nextLeaf → ∃ e ∈ st.elems, e.leafIndex = i) ∧
  st.elems.length = st.nextLeaf ∧
  (∀ e ∈ st.elems,
    (e.nextValue = st.maxBound → e.nextIndex = 0) ∧
    (e.nextValue < st.maxBound → ∃ nxt ∈ st.elems, nxt.leafIndex = e.nextIndex ∧ nxt.value = e.nextValue)) ∧
  (∀ x, 0 < x → x < st.maxBound →
    (∃ e ∈ st.elems, e.value = x) ∨
    (∃ e ∈ st.elems, e.value < x ∧ x < e.nextValue)) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, ¬(e₁.value < e₂.value ∧ e₂.value < e₁.nextValue))

/-- Full non-inclusion exclusion witness: `(lowValue, lowIndex, highValue, highIndex)`. -/
structure ExclusionWitness where
  lowValue : Nat
  lowIndex : Nat
  highValue : Nat
  highIndex : Nat
  deriving DecidableEq, Repr

/-- Non-inclusion query rejecting reserved endpoints (`0`, `≥ maxBound`), queued
nullifiers, and already-inserted nullifiers; otherwise returning the full
exclusion witness including predecessor and successor leaf indices. -/
def queryNonInclusionFull (st : IndexedTreeState) (queued : List Nat) (v : Nat) :
    Option ExclusionWitness :=
  if v == 0 || v ≥ st.maxBound || queued.contains v || st.containsValue v then none
  else (st.findLow v).map (fun e =>
    { lowValue := e.value
      lowIndex := e.leafIndex
      highValue := e.nextValue
      highIndex := e.nextIndex })

def queryNonInclusion (st : IndexedTreeState) (queued : List Nat) (v : Nat) :
    Option (Nat × Nat) :=
  (queryNonInclusionFull st queued v).map (fun w => (w.lowValue, w.highValue))

/-- Follow `nextIndex` pointers starting from `idx` for `fuel` steps, returning
the visited values (used to verify sorted chain reachability). -/
def IndexedTreeState.walkValues (st : IndexedTreeState) : Nat → Nat → List Nat
  | 0, _ => []
  | fuel + 1, idx =>
      match st.elems.find? (fun e => e.leafIndex == idx) with
      | none => []
      | some e =>
          if e.nextValue == st.maxBound then [e.value]
          else e.value :: st.walkValues fuel e.nextIndex

end Photon

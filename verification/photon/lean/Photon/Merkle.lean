import Photon.Model
import Photon.Ingestion

/-!
# Phase 8 Extension: Structural Merkle State & Indexed Nullifier Tree Model

Models the structural and state-transition invariants of Photon's Merkle
persistence independently of cryptographic hash security:
1. State (UTXO) vs Nullifier tree separation under a shared `tree : Pubkey` account.
2. Hash-abstracted binary Merkle tree (`combine : Hash32 → Hash32 → Hash32`),
   leaf persistence, slot-final root sequence (`max` of child slot sequences),
   and inclusion proof round-trip consistency.
3. Indexed nullifier tree (`indexed_trees`): zeroeth exclusion sentinel
   `(0, 0, 0, BN254_MAX)`, ordered linked-list range insertion, strict range
   invariant (`value < nextValue`), partition coverage, non-inclusion proof
   consistency, contiguous queue enforcement, fail-closed gap rejection, and
   cascade equivalence (applying `k` batches one-by-one vs a single `num_update = k`
   cascade).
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

/-- A binary Merkle tree of fixed height `h` parameterized by an arbitrary
parent-hash function `combine` and zero-leaf value `zeroLeaf`. -/
inductive BinTree (α : Type) : Nat → Type where
  | leaf (val : α) : BinTree α 0
  | node {h : Nat} (left right : BinTree α h) : BinTree α (h + 1)

def BinTree.root {α : Type} (combine : α → α → α) : {h : Nat} → BinTree α h → α
  | 0, .leaf v => v
  | _ + 1, .node l r => combine (l.root combine) (r.root combine)

/-- A Merkle path of length `h`: at each level from leaf to root, stores
`(isRightChild, siblingHash)`. -/
def verifyMerklePath {α : Type} [DecidableEq α] (combine : α → α → α)
    (leafVal : α) : List (Bool × α) → α
  | [] => leafVal
  | (isRight, sib) :: rest =>
      let parent := if isRight then combine sib leafVal else combine leafVal sib
      verifyMerklePath combine parent rest

/-- Extract leaf value and authentication path for index `idx < 2^h`. -/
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

/-! ## 3. Slot-Final State Root Metadata -/

/-- State tree update record for one persisted leaf at `(leafIndex, slot)`. -/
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

/-! ## 4. Indexed Nullifier Tree (Structural Linked-Range Model) -/

/-- Abstract ordered key domain (`Nat`, modeling BN254 scalar field elements
ordered as big-endian unsigned integers, with sentinel max `maxBound > 0`). -/
structure IndexedElem where
  leafIndex : Nat
  value : Nat
  nextIndex : Nat
  nextValue : Nat
  seq : Nat
  deriving DecidableEq, Repr

structure IndexedTreeState where
  maxBound : Nat
  elems : List IndexedElem
  nextLeaf : Nat
  rootSeq : Nat
  deriving DecidableEq, Repr

/-- Initial indexed nullifier tree containing only the zeroeth exclusion sentinel
`(leafIndex = 0, value = 0, nextIndex = 0, nextValue = maxBound, seq = 0)`. -/
def IndexedTreeState.init (maxBound : Nat) : IndexedTreeState :=
  { maxBound := maxBound
    elems := [{ leafIndex := 0, value := 0, nextIndex := 0, nextValue := maxBound, seq := 0 }]
    nextLeaf := 1
    rootSeq := 0 }

/-- Find the low element whose open exclusion range `(e.value, e.nextValue)`
contains `v`. -/
def IndexedTreeState.findLow (st : IndexedTreeState) (v : Nat) : Option IndexedElem :=
  st.elems.find? (fun e => e.value < v && v < e.nextValue)

def IndexedTreeState.containsValue (st : IndexedTreeState) (v : Nat) : Bool :=
  st.elems.any (fun e => e.value == v)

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

/-- Apply a list of queued nullifiers at a single `batchSeq`. -/
def IndexedTreeState.insertMany (st : IndexedTreeState) (vs : List Nat) (batchSeq : Nat) :
    Option IndexedTreeState :=
  vs.foldlM (fun acc v => acc.insertOne v batchSeq) st

/-- Apply a `NullifierTreeBatchUpdate` event from a contiguous queue map
`queue : List (Nat × Nat)` (`(inputQueueSeq, value)`).
Enforces:
- `appendedCount = zkpBatchSize * numUpdate > 0`
- Gap check: `oldNextIndex == st.nextLeaf` (or replay if already applied)
- Contiguous queue entries at `oldNextIndex, oldNextIndex + 1, ..., oldNextIndex + appendedCount - 1`. -/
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
    -- Already applied (replay): verify queued leaves match persisted leaves.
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

/-- Structural invariant of an indexed nullifier tree:
1. `0 < maxBound`.
2. Every element has a strictly positive exclusion interval `e.value < e.nextValue ≤ maxBound`.
3. Unique `leafIndex` and unique `value` across all elements.
4. Every element has `leafIndex < nextLeaf`.
5. Partition coverage: every `x` with `0 < x < maxBound` is either an element's
   `value` OR strictly inside some element's open interval `(e.value, e.nextValue)`.
6. Disjointness: no element's `value` falls strictly inside any element's
   `(e.value, e.nextValue)`. -/
def IndexedTreeWF (st : IndexedTreeState) : Prop :=
  0 < st.maxBound ∧
  (∀ e ∈ st.elems, e.value < e.nextValue ∧ e.nextValue ≤ st.maxBound) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, e₁.leafIndex = e₂.leafIndex → e₁ = e₂) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, e₁.value = e₂.value → e₁ = e₂) ∧
  (∀ e ∈ st.elems, e.leafIndex < st.nextLeaf) ∧
  (∀ x, 0 < x → x < st.maxBound →
    (∃ e ∈ st.elems, e.value = x) ∨
    (∃ e ∈ st.elems, e.value < x ∧ x < e.nextValue)) ∧
  (∀ e₁ ∈ st.elems, ∀ e₂ ∈ st.elems, ¬(e₁.value < e₂.value ∧ e₂.value < e₁.nextValue))

/-- Non-inclusion proof soundness query: rejects any value already present in
the tree OR in the pending queue; otherwise returns the unique `(low, high)`
enclosing range. -/
def queryNonInclusion (st : IndexedTreeState) (queued : List Nat) (v : Nat) :
    Option (Nat × Nat) :=
  if v == 0 || v ≥ st.maxBound || queued.contains v || st.containsValue v then none
  else (st.findLow v).map (fun e => (e.value, e.nextValue))

end Photon

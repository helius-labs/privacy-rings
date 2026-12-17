/-!
# Core Data Model for the Zolana Photon Indexer

Defines opaque value types (raw byte sequences for signatures, hashes, public
keys, tags, and payloads), canonical raw-byte lexicographic ordering, protocol
constants, source blockchain blocks/transactions, projected committed state,
query requests, responses, errors, actions, and observations.

## Trusted Abstractions & Environmental Assumptions
1. Cryptographic hashes, signatures, public keys, view tags, nullifiers, and
   ciphertexts are modeled as opaque `List UInt8` values with exact byte
   equality and raw-byte lexicographic order (`bytesLt`).
2. `ring_auth(program_id)` PDA derivation is an external trusted deterministic
   mapping: queries carry both `programId` and `derivedConfig`.
3. Solana block finality / single canonical chain (no forks/reorgs): once a
   block at `slot` is committed, its projection is immutable.
4. Upstream block delivery (`BlockAssembler` / gRPC / snapshots) delivers new
   blocks in strictly ascending slot order (with arbitrary skipped slots
   allowed); duplicate replays of already-committed identical blocks are
   permitted.
-/

namespace Photon

abbrev Slot := Nat
abbrev BlockTime := Int
abbrev RawBytes := List UInt8
abbrev Sig := RawBytes
abbrev Hash32 := RawBytes
abbrev Pubkey := RawBytes
abbrev TreeId := Nat

/-- Shared API page limit constant (`spr_indexer_api::PAGE_LIMIT`). -/
def PAGE_LIMIT : Nat := 1000

/-- Minimum API page limit constant (`spr_indexer_api::MIN_PAGE_LIMIT`). -/
def MIN_PAGE_LIMIT : Nat := 1

/-- Maximum signed 64-bit integer (`i64::MAX`), the SQL `BIGINT` bind ceiling
enforced by `bind_u64_as_i64` and `get_nullifier_queue_elements`. -/
def MAX_I64 : Nat := 9223372036854775807

/-- Protocol tree constants (`program-libs/interface/src/state/`). -/
def STATE_TREE_HEIGHT : Nat := 32
def STATE_ROOT_HISTORY_CAPACITY : Nat := 500
def NULLIFIER_TREE_HEIGHT : Nat := 40
def NULLIFIER_ROOT_HISTORY_CAPACITY : Nat := 100
def MAX_PROOF_LEAVES : Nat := 64

/-- `p - 1` for the BN254 scalar field (`services/photon/src/common/bn254.rs`). -/
def bn254FieldMax : Hash32 :=
  [0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
   0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
   0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
   0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x00]

def zeroHash32 : Hash32 := List.replicate 32 0

/-- Big-endian unsigned integer interpretation of raw bytes (`BigUint::from_bytes_be`). -/
def bytesToNat (bs : RawBytes) : Nat :=
  bs.foldl (fun acc b => acc * 256 + b.toNat) 0

def bn254FieldMaxNat : Nat := bytesToNat bn254FieldMax

/-! ## Raw-Byte Lexicographic Ordering -/

/-- Strict lexicographic order on raw byte lists (matches PostgreSQL `BYTEA`
and SQLite `BLOB` comparison as well as Rust `[u8]::cmp`). -/
def bytesLt : RawBytes → RawBytes → Bool
  | [], [] => false
  | [], _ :: _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs =>
      if a < b then true
      else if b < a then false
      else bytesLt as bs

def isBn254FieldElement (h : Hash32) : Bool :=
  h.length == 32 && (bytesLt h bn254FieldMax || h == bn254FieldMax)

/-- Non-inclusion leaves must lie strictly inside `(0, p - 1)`: `0` and `p - 1`
are the reserved endpoints of the zeroeth exclusion sentinel. -/
def isStrictNonInclusionLeaf (h : Hash32) : Bool :=
  h.length == 32 && bytesLt zeroHash32 h && bytesLt h bn254FieldMax

theorem bytesLt_irrefl (xs : RawBytes) : bytesLt xs xs = false := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
      simp [bytesLt, ih]

theorem bytesLt_asymm {xs ys : RawBytes} (h : bytesLt xs ys = true) :
    bytesLt ys xs = false := by
  induction xs generalizing ys with
  | nil =>
      cases ys with
      | nil => cases h
      | cons _ _ => rfl
  | cons a as ih =>
      cases ys with
      | nil => cases h
      | cons b bs =>
          unfold bytesLt at h ⊢
          by_cases hab : a < b
          · have hba : ¬(b < a) := by
              intro hlt
              exact Nat.lt_asymm (UInt8.lt_iff_toNat_lt.mp hab) (UInt8.lt_iff_toNat_lt.mp hlt)
            simp [hab, hba]
          · by_cases hba : b < a
            · simp [hab, hba] at h
            · simp [hab, hba] at h ⊢
              exact ih h

private theorem uint8_eq_of_not_lt {a b : UInt8} (h1 : ¬(a < b)) (h2 : ¬(b < a)) : a = b := by
  have h1' : ¬(a.toNat < b.toNat) := fun h => h1 (UInt8.lt_iff_toNat_lt.mpr h)
  have h2' : ¬(b.toNat < a.toNat) := fun h => h2 (UInt8.lt_iff_toNat_lt.mpr h)
  have heq : a.toNat = b.toNat := Nat.le_antisymm (Nat.not_lt.mp h2') (Nat.not_lt.mp h1')
  exact UInt8.toNat_inj.mp heq

theorem bytesLt_trans {xs ys zs : RawBytes}
    (hxy : bytesLt xs ys = true) (hyz : bytesLt ys zs = true) :
    bytesLt xs zs = true := by
  induction xs generalizing ys zs with
  | nil =>
      cases ys with
      | nil => cases hxy
      | cons _ _ =>
          cases zs with
          | nil => cases hyz
          | cons _ _ => rfl
  | cons a as ih =>
      cases ys with
      | nil => cases hxy
      | cons b bs =>
          cases zs with
          | nil => cases hyz
          | cons c cs =>
              unfold bytesLt at hxy hyz ⊢
              by_cases hab : a < b
              · by_cases hbc : b < c
                · have hac : a < c :=
                    UInt8.lt_iff_toNat_lt.mpr
                      (Nat.lt_trans (UInt8.lt_iff_toNat_lt.mp hab) (UInt8.lt_iff_toNat_lt.mp hbc))
                  simp [hac]
                · by_cases hcb : c < b
                  · simp [hbc, hcb] at hyz
                  · have hbeq : b = c := uint8_eq_of_not_lt hbc hcb
                    subst hbeq
                    simp [hab]
              · by_cases hba : b < a
                · simp [hab, hba] at hxy
                · have haeq : a = b := uint8_eq_of_not_lt hab hba
                  subst haeq
                  simp [hab] at hxy
                  by_cases hac : a < c
                  · simp [hac]
                  · by_cases hca : c < a
                    · simp [hac, hca] at hyz
                    · simp [hac, hca] at hyz ⊢
                      exact ih hxy hyz

theorem bytesLt_trichotomy (xs ys : RawBytes) :
    bytesLt xs ys = true ∨ xs = ys ∨ bytesLt ys xs = true := by
  induction xs generalizing ys with
  | nil =>
      cases ys with
      | nil => exact Or.inr (Or.inl rfl)
      | cons _ _ => exact Or.inl rfl
  | cons a as ih =>
      cases ys with
      | nil => exact Or.inr (Or.inr rfl)
      | cons b bs =>
          by_cases hab : a < b
          · exact Or.inl (by simp [bytesLt, hab])
          · by_cases hba : b < a
            · exact Or.inr (Or.inr (by simp [bytesLt, hba]))
            · have haeq : a = b := uint8_eq_of_not_lt hab hba
              subst haeq
              rcases ih bs with h | h | h
              · exact Or.inl (by simp [bytesLt, h])
              · subst h; exact Or.inr (Or.inl rfl)
              · exact Or.inr (Or.inr (by simp [bytesLt, h]))

/-! ## Canonical Transaction Position `(slot, raw signature bytes)` -/

structure TxPos where
  slot : Slot
  signature : Sig
  deriving DecidableEq, Repr

def txPosLt (a b : TxPos) : Bool :=
  if a.slot < b.slot then true
  else if b.slot < a.slot then false
  else bytesLt a.signature b.signature

def txPosLe (a b : TxPos) : Bool :=
  txPosLt a b || (a == b)

theorem txPosLt_irrefl (a : TxPos) : txPosLt a a = false := by
  simp [txPosLt, bytesLt_irrefl]

theorem txPosLt_asymm {a b : TxPos} (h : txPosLt a b = true) : txPosLt b a = false := by
  unfold txPosLt at h ⊢
  by_cases h1 : a.slot < b.slot
  · have h2 : ¬(b.slot < a.slot) := Nat.lt_asymm h1
    simp [h1, h2]
  · by_cases h2 : b.slot < a.slot
    · simp [h1, h2] at h
    · simp [h1, h2] at h ⊢
      exact bytesLt_asymm h

theorem txPosLt_trans {a b c : TxPos}
    (hab : txPosLt a b = true) (hbc : txPosLt b c = true) : txPosLt a c = true := by
  unfold txPosLt at hab hbc ⊢
  by_cases h1 : a.slot < b.slot
  · by_cases h2 : b.slot < c.slot
    · have h3 : a.slot < c.slot := Nat.lt_trans h1 h2
      simp [h3]
    · by_cases h2' : c.slot < b.slot
      · simp [h2, h2'] at hbc
      · have hslot : b.slot = c.slot := Nat.le_antisymm (Nat.not_lt.mp h2') (Nat.not_lt.mp h2)
        rw [← hslot]
        simp [h1]
  · by_cases h1' : b.slot < a.slot
    · simp [h1, h1'] at hab
    · have hslot : a.slot = b.slot := Nat.le_antisymm (Nat.not_lt.mp h1') (Nat.not_lt.mp h1)
      simp [h1, h1'] at hab
      rw [hslot]
      by_cases h2 : b.slot < c.slot
      · simp [h2]
      · by_cases h2' : c.slot < b.slot
        · simp [h2, h2'] at hbc
        · simp [h2, h2'] at hbc ⊢
          exact bytesLt_trans hab hbc

theorem txPosLt_trichotomy (a b : TxPos) :
    txPosLt a b = true ∨ a = b ∨ txPosLt b a = true := by
  cases a with | mk sa siga =>
  cases b with | mk sb sigb =>
  by_cases h1 : sa < sb
  · exact Or.inl (by simp [txPosLt, h1])
  · by_cases h2 : sb < sa
    · exact Or.inr (Or.inr (by simp [txPosLt, h2]))
    · have hslot : sa = sb := Nat.le_antisymm (Nat.not_lt.mp h2) (Nat.not_lt.mp h1)
      subst hslot
      rcases bytesLt_trichotomy siga sigb with h | h | h
      · exact Or.inl (by simp [txPosLt, h])
      · subst h; exact Or.inr (Or.inl rfl)
      · exact Or.inr (Or.inr (by simp [txPosLt, h]))

/-! ## Tree Metadata, Source Blockchain Events & Indexed Nullifier Tree State -/

structure TreeMeta where
  pubkey : Pubkey
  treeId : TreeId
  paused : Bool
  deriving DecidableEq, Repr

structure OutputSpec where
  outputIndex : Nat
  outputTree : Pubkey
  leafIndex : Nat
  viewTag : Hash32
  utxoHash : Hash32
  payload : RawBytes
  deriving DecidableEq, Repr

structure MessageSpec where
  messageIndex : Nat
  viewTag : Hash32
  payload : RawBytes
  deriving DecidableEq, Repr

structure NullifierSpec where
  inputIndex : Nat
  nullifierTree : Pubkey
  inputQueueSeq : Nat
  nullifier : Hash32
  deriving DecidableEq, Repr

structure ShieldedEventSpec where
  eventIndex : Nat
  ringConfig : Option Pubkey
  sourceInstructionTag : Nat
  outputTree : Pubkey
  firstOutputLeafIndex : Nat
  txViewingPk : Option RawBytes
  salt : Option RawBytes
  proofless : Bool
  outputs : List OutputSpec
  messages : List MessageSpec
  nullifiers : List NullifierSpec
  deriving DecidableEq, Repr

structure RingRegistrationSpec where
  ringConfig : Pubkey
  programId : Pubkey
  authority : Pubkey
  deriving DecidableEq, Repr

structure NullifierBatchSpec where
  tree : Pubkey
  newRoot : Hash32
  zkpBatchSize : Nat
  numUpdate : Nat
  oldNextIndex : Nat
  sequenceNumber : Nat
  deriving DecidableEq, Repr

structure SourceTx where
  signature : Sig
  failed : Bool
  events : List ShieldedEventSpec
  ringRegistrations : List RingRegistrationSpec
  nullifierBatches : List NullifierBatchSpec
  deriving DecidableEq, Repr

structure SourceBlock where
  slot : Slot
  parentSlot : Slot
  blockTime : BlockTime
  transactions : List SourceTx
  deriving DecidableEq, Repr

/-- One node of an indexed nullifier Merkle tree (`indexed_trees` table).
Keys are ordered as big-endian unsigned integers (`Nat` up to `maxBound`). -/
structure IndexedElem where
  leafIndex : Nat
  value : Nat
  nextIndex : Nat
  nextValue : Nat
  seq : Nat
  deriving DecidableEq, Repr

/-- Per-tree state of an indexed nullifier tree, integrated directly into
`CommittedState` so ingestion executes batch reconstruction. -/
structure IndexedTreeState where
  maxBound : Nat
  elems : List IndexedElem
  nextLeaf : Nat
  rootSeq : Nat
  deriving DecidableEq, Repr

/-! ## Committed Indexer State (Abstract Projection of Blockchain History) -/

structure IndexedTx where
  slot : Slot
  signature : Sig
  events : List ShieldedEventSpec
  deriving DecidableEq, Repr

structure IndexedBlock where
  slot : Slot
  blockTime : BlockTime
  transactions : List IndexedTx
  ringRegistrations : List RingRegistrationSpec
  nullifierBatches : List NullifierBatchSpec
  deriving DecidableEq, Repr

/-- The committed abstract state of the Photon indexer, including both
projected blocks and reconstructed per-tree indexed nullifier trees. -/
structure CommittedState where
  knownTrees : List TreeMeta
  blocks : List IndexedBlock
  nullifierTrees : List (Pubkey × IndexedTreeState) := []
  deriving DecidableEq, Repr

/-- Full STS state, including an optional uncommitted staged DB batch. -/
structure IndexerState where
  committed : CommittedState
  pending : Option (List SourceBlock)
  deriving DecidableEq, Repr

/-! ## Query Types, Filters, Results, and Observations -/

structure SlotFilter where
  gt : Option Slot := none
  gte : Option Slot := none
  lt : Option Slot := none
  lte : Option Slot := none
  deriving DecidableEq, Repr

structure RingFilter where
  programId : Pubkey
  derivedConfig : Pubkey
  deriving DecidableEq, Repr

/-- Request for `getShieldedTransactionsByTags` and `getEncryptedUtxosByTags`.
`rawPaginationToken` preserves the original wire string so Lean parses and
validates token canonicality independently of Photon's Rust parser. -/
structure TagsQuery where
  tags : List Hash32
  ringFilter : Option RingFilter := none
  slotFilter : SlotFilter := {}
  paginationToken : Option TxPos := none
  rawPaginationToken : Option String := none
  limit : Nat := PAGE_LIMIT
  minContextSlot : Option Slot := none
  deriving DecidableEq, Repr

structure NullifiersQuery where
  nullifiers : List Hash32
  slotFilter : SlotFilter := {}
  paginationToken : Option TxPos := none
  rawPaginationToken : Option String := none
  limit : Nat := PAGE_LIMIT
  minContextSlot : Option Slot := none
  deriving DecidableEq, Repr

structure Context where
  slot : Slot
  blockTime : BlockTime
  deriving DecidableEq, Repr

structure OutputSlotView where
  viewTag : Hash32
  hash : Hash32
  tree : Pubkey
  treeId : TreeId
  leafIndex : Nat
  payload : RawBytes
  deriving DecidableEq, Repr

structure MessageView where
  viewTag : Hash32
  payload : RawBytes
  deriving DecidableEq, Repr

/-- Wire-faithful view of `ShieldedTransaction`. `eventIndex` is `Option Nat`
so an absent wire field cannot silently alias `some 0`. -/
structure ShieldedEventView where
  slot : Slot
  signature : Sig
  eventIndex : Option Nat
  txViewingPk : Option RawBytes
  salt : Option RawBytes
  outputSlots : List OutputSlotView
  messages : List MessageView
  nullifiers : List Hash32
  proofless : Bool
  ringConfig : Option Pubkey
  ringProgramId : Option Pubkey
  deriving DecidableEq, Repr

structure TransactionEventsView where
  slot : Slot
  signature : Sig
  events : List ShieldedEventView
  deriving DecidableEq, Repr

structure EncryptedUtxoView where
  slot : Slot
  signature : Sig
  outputSlot : OutputSlotView
  txViewingPk : Option RawBytes
  salt : Option RawBytes
  deriving DecidableEq, Repr

structure TransactionOutputsView where
  slot : Slot
  signature : Sig
  outputs : List EncryptedUtxoView
  deriving DecidableEq, Repr

structure PageView (α : Type) where
  context : Context
  outputTreeId : Option TreeId
  data : List α
  paginationToken : Option TxPos
  deriving DecidableEq, Repr

/-- Wire-faithful wrapper for `IndexedShieldedTransaction` returned by
`getShieldedTransactionsBySignature`, preserving BOTH the wrapper `eventIndex`
and the nested `transaction.eventIndex`. -/
structure IndexedEventEntry where
  wrapperEventIndex : Nat
  transaction : ShieldedEventView
  deriving DecidableEq, Repr

structure SignatureLookupView where
  context : Context
  outputTreeId : Option TreeId
  events : List IndexedEventEntry
  deriving DecidableEq, Repr

inductive QueryError where
  | validationError
  | invalidPaginationToken
  | invalidLimit
  | invalidPubkey
  | recordNotFound
  | noDataIndexed
  | minimumContextSlot (contextSlot : Slot)
  | historyPrecedesIndexed
  | staleRoot
  | unexpectedError
  deriving DecidableEq, Repr

inductive QueryResult (α : Type) where
  | ok (value : α)
  | err (error : QueryError)
  deriving DecidableEq, Repr

/-! ## STS Actions and Observations -/

inductive Action where
  | setTreeMeta (trees : List TreeMeta)
  | pauseTree (pubkey : Pubkey) (paused : Bool)
  | indexBlock (block : SourceBlock)
  | indexBatch (blocks : List SourceBlock)
  | retryBatch (blocks : List SourceBlock)
  | beginBatch (blocks : List SourceBlock)
  | commitBatch
  | abortBatch
  | restoreSnapshot (blocks : List SourceBlock)
  | queryByTags (req : TagsQuery)
  | queryByNullifiers (req : NullifiersQuery)
  | queryBySignature (sig : Sig)
  | queryEncryptedUtxos (req : TagsQuery)
  | queryNextPageTags (req : TagsQuery)
  | resumeFromCheckpointTags (req : TagsQuery)
  deriving DecidableEq, Repr

inductive Observation where
  | unit
  | txPage (res : QueryResult (PageView TransactionEventsView))
  | utxoPage (res : QueryResult (PageView TransactionOutputsView))
  | sigLookup (res : QueryResult SignatureLookupView)
  deriving DecidableEq, Repr

end Photon

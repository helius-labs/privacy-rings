import Lean.Data.Json
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Merkle

/-!
# Strict Versioned Trace Schema (v1) & Deterministic Reduction

Parses JSONL traces (`schema_version = 1`) emitted by the Rust harness and
deterministically reduces each event into a model `Action` + `ActualObservation`
or structured proof/queue check.

Strict validation rules (Findings #3, #19, #27, #28):
- `init` requires `"schema_version": 1`.
- Required arrays, booleans (`ok`), and typed `error_kind` fields are mandatory
  (never defaulted silently when omitted).
- Fixed-length byte fields enforce exact lengths: 32 bytes for pubkeys, hashes,
  view tags, roots, nullifiers, and Merkle path siblings; 64 bytes for
  Solana transaction signatures.
- Pagination tokens preserve raw wire strings (`raw_pagination_token`) so Lean
  determines syntactic and canonical Base58 validity independently.
- `event_index` on `ShieldedEventView` preserves `Option Nat`; signature lookup
  preserves BOTH wrapper `event_index` and nested `transaction.event_index`.
- `pause_tree` decodes directly into `Action.pauseTree`.
-/

namespace Photon.Trace

open Lean (Json)
open Photon

def TRACE_SCHEMA_VERSION : Nat := 1

/-! ## Hex Byte Encoding Helpers -/

def hexDigitVal (c : Char) : Except String UInt8 :=
  if '0' ≤ c && c ≤ '9' then .ok (UInt8.ofNat (c.toNat - '0'.toNat))
  else if 'a' ≤ c && c ≤ 'f' then .ok (UInt8.ofNat (10 + c.toNat - 'a'.toNat))
  else if 'A' ≤ c && c ≤ 'F' then .ok (UInt8.ofNat (10 + c.toNat - 'A'.toNat))
  else .error s!"invalid hex character '{c}'"

def parseHexBytes (s : String) : Except String RawBytes :=
  let rec go : List Char → Except String RawBytes
    | [] => .ok []
    | [_] => .error s!"odd-length hex string: {s}"
    | hi :: lo :: rest => do
        let h ← hexDigitVal hi
        let l ← hexDigitVal lo
        let tail ← go rest
        return (h * 16 + l) :: tail
  go s.toList

def parseHexExact (n : Nat) (label : String) (s : String) : Except String RawBytes := do
  let bs ← parseHexBytes s
  if bs.length != n then
    throw s!"{label} must be {n} bytes, got {bs.length}"
  return bs

def bytesToHex (bs : RawBytes) : String :=
  let hexChar (n : Nat) : Char :=
    if n < 10 then Char.ofNat ('0'.toNat + n)
    else Char.ofNat ('a'.toNat + (n - 10))
  String.ofList (bs.flatMap (fun b => [hexChar (b.toNat / 16), hexChar (b.toNat % 16)]))

/-! ## Strict JSON Extraction Helpers -/

def getField (j : Json) (k : String) : Except String Json :=
  j.getObjVal? k

/-- Strictly require field `k` to exist in the JSON object, allowing `null`. -/
def getNullableField (j : Json) (k : String) : Except String (Option Json) := do
  let v ← getField j k
  match v with
  | Json.null => return none
  | other => return some other

/-- Optional field (may be omitted or `null`) — used ONLY for genuinely optional
metadata such as `provenance` or `ref_root` on failing checks. -/
def getOptField (j : Json) (k : String) : Except String (Option Json) :=
  match j.getObjVal? k with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => .ok (some v)

def getStr (j : Json) (k : String) : Except String String := do
  (← getField j k).getStr?

def getNullableStr (j : Json) (k : String) : Except String (Option String) := do
  match ← getNullableField j k with
  | none => return none
  | some v => return some (← v.getStr?)

def getNat (j : Json) (k : String) : Except String Nat := do
  (← getField j k).getNat?

def getNullableNat (j : Json) (k : String) : Except String (Option Nat) := do
  match ← getNullableField j k with
  | none => return none
  | some v => return some (← v.getNat?)

def getInt (j : Json) (k : String) : Except String Int := do
  (← getField j k).getInt?

def getBool (j : Json) (k : String) : Except String Bool := do
  (← getField j k).getBool?

def getHex (j : Json) (k : String) : Except String RawBytes := do
  parseHexBytes (← getStr j k)

def getHex32 (j : Json) (k : String) : Except String Hash32 := do
  parseHexExact 32 k (← getStr j k)

def getHex64 (j : Json) (k : String) : Except String Sig := do
  parseHexExact 64 k (← getStr j k)

def getNullableHex (j : Json) (k : String) : Except String (Option RawBytes) := do
  match ← getNullableField j k with
  | none => return none
  | some v => return some (← parseHexBytes (← v.getStr?))

def getNullableHex32 (j : Json) (k : String) : Except String (Option Hash32) := do
  match ← getNullableField j k with
  | none => return none
  | some v => return some (← parseHexExact 32 k (← v.getStr?))

def getArray (j : Json) (k : String) : Except String (List Json) := do
  return ((← (← getField j k).getArr?)).toList

/-! ## Domain Decoders -/

def decodeTreeMeta (j : Json) : Except String TreeMeta := do
  return {
    pubkey := ← getHex32 j "pubkey"
    treeId := ← getNat j "tree_id"
    paused := ← getBool j "paused"
  }

def decodeOutputSpec (j : Json) : Except String OutputSpec := do
  return {
    outputIndex := ← getNat j "output_index"
    outputTree := ← getHex32 j "output_tree"
    leafIndex := ← getNat j "leaf_index"
    viewTag := ← getHex32 j "view_tag"
    utxoHash := ← getHex32 j "utxo_hash"
    payload := ← getHex j "payload"
  }

def decodeMessageSpec (j : Json) : Except String MessageSpec := do
  return {
    messageIndex := ← getNat j "message_index"
    viewTag := ← getHex32 j "view_tag"
    payload := ← getHex j "payload"
  }

def decodeNullifierSpec (j : Json) : Except String NullifierSpec := do
  return {
    inputIndex := ← getNat j "input_index"
    nullifierTree := ← getHex32 j "nullifier_tree"
    inputQueueSeq := ← getNat j "input_queue_seq"
    nullifier := ← getHex32 j "nullifier"
  }

def decodeEventSpec (j : Json) : Except String ShieldedEventSpec := do
  let outs ← (← getArray j "outputs").mapM decodeOutputSpec
  let msgs ← (← getArray j "messages").mapM decodeMessageSpec
  let nuls ← (← getArray j "nullifiers").mapM decodeNullifierSpec
  return {
    eventIndex := ← getNat j "event_index"
    ringConfig := ← getNullableHex32 j "ring_config"
    sourceInstructionTag := ← getNat j "source_instruction_tag"
    outputTree := ← getHex32 j "output_tree"
    firstOutputLeafIndex := ← getNat j "first_output_leaf_index"
    txViewingPk := ← getNullableHex j "tx_viewing_pk"
    salt := ← getNullableHex j "salt"
    proofless := ← getBool j "proofless"
    outputs := outs
    messages := msgs
    nullifiers := nuls
  }

def decodeRingRegSpec (j : Json) : Except String RingRegistrationSpec := do
  return {
    ringConfig := ← getHex32 j "ring_config"
    programId := ← getHex32 j "program_id"
    authority := ← getHex32 j "authority"
  }

def decodeNullifierBatchSpec (j : Json) : Except String NullifierBatchSpec := do
  return {
    tree := ← getHex32 j "tree"
    newRoot := ← getHex32 j "new_root"
    zkpBatchSize := ← getNat j "zkp_batch_size"
    numUpdate := ← getNat j "num_update"
    oldNextIndex := ← getNat j "old_next_index"
    sequenceNumber := ← getNat j "sequence_number"
  }

def decodeSourceTx (j : Json) : Except String SourceTx := do
  let evs ← (← getArray j "events").mapM decodeEventSpec
  let regs ← (← getArray j "ring_registrations").mapM decodeRingRegSpec
  let nbs ← (← getArray j "nullifier_batches").mapM decodeNullifierBatchSpec
  return {
    signature := ← getHex64 j "signature"
    failed := ← getBool j "failed"
    events := evs
    ringRegistrations := regs
    nullifierBatches := nbs
  }

def decodeSourceBlock (j : Json) : Except String SourceBlock := do
  let txs ← (← getArray j "transactions").mapM decodeSourceTx
  return {
    slot := ← getNat j "slot"
    parentSlot := ← getNat j "parent_slot"
    blockTime := ← getInt j "block_time"
    transactions := txs
  }

def decodeTxPos (j : Json) : Except String TxPos := do
  return {
    slot := ← getNat j "slot"
    signature := ← getHex64 j "signature"
  }

def decodeSlotFilter (j : Json) : Except String SlotFilter := do
  return {
    gt := ← getNullableNat j "gt"
    gte := ← getNullableNat j "gte"
    lt := ← getNullableNat j "lt"
    lte := ← getNullableNat j "lte"
  }

def decodeRingFilter (j : Json) : Except String RingFilter := do
  return {
    programId := ← getHex32 j "program_id"
    derivedConfig := ← getHex32 j "derived_config"
  }

def decodeTagsQuery (j : Json) : Except String TagsQuery := do
  let tags ← (← getArray j "tags").mapM (fun v => do parseHexExact 32 "tag" (← v.getStr?))
  let rf ← match ← getNullableField j "ring_filter" with
    | none => pure none
    | some v => pure (some (← decodeRingFilter v))
  let sf ← decodeSlotFilter (← getField j "slot_filter")
  let tok ← match ← getNullableField j "pagination_token" with
    | none => pure none
    | some v => pure (some (← decodeTxPos v))
  let rawTok ← getNullableStr j "raw_pagination_token"
  let limit ← match ← getNullableNat j "limit" with
    | none => pure PAGE_LIMIT
    | some l => pure l
  let minCtx ← getNullableNat j "min_context_slot"
  return {
    tags := tags
    ringFilter := rf
    slotFilter := sf
    paginationToken := tok
    rawPaginationToken := rawTok
    limit := limit
    minContextSlot := minCtx
  }

def decodeNullifiersQuery (j : Json) : Except String NullifiersQuery := do
  let nuls ← (← getArray j "nullifiers").mapM (fun v => do parseHexExact 32 "nullifier" (← v.getStr?))
  let sf ← decodeSlotFilter (← getField j "slot_filter")
  let tok ← match ← getNullableField j "pagination_token" with
    | none => pure none
    | some v => pure (some (← decodeTxPos v))
  let rawTok ← getNullableStr j "raw_pagination_token"
  let limit ← match ← getNullableNat j "limit" with
    | none => pure PAGE_LIMIT
    | some l => pure l
  let minCtx ← getNullableNat j "min_context_slot"
  return {
    nullifiers := nuls
    slotFilter := sf
    paginationToken := tok
    rawPaginationToken := rawTok
    limit := limit
    minContextSlot := minCtx
  }

/-! ## Actual Response Decoders -/

def decodeContext (j : Json) : Except String Context := do
  return {
    slot := ← getNat j "slot"
    blockTime := ← getInt j "block_time"
  }

def decodeOutputSlotView (j : Json) : Except String OutputSlotView := do
  return {
    viewTag := ← getHex32 j "view_tag"
    hash := ← getHex32 j "hash"
    tree := ← getHex32 j "tree"
    treeId := ← getNat j "tree_id"
    leafIndex := ← getNat j "leaf_index"
    payload := ← getHex j "payload"
  }

def decodeMessageView (j : Json) : Except String MessageView := do
  return {
    viewTag := ← getHex32 j "view_tag"
    payload := ← getHex j "payload"
  }

def decodeShieldedEventView (j : Json) : Except String ShieldedEventView := do
  let outs ← (← getArray j "output_slots").mapM decodeOutputSlotView
  let msgs ← (← getArray j "messages").mapM decodeMessageView
  let nuls ← (← getArray j "nullifiers").mapM (fun v => do parseHexExact 32 "nullifier" (← v.getStr?))
  return {
    slot := ← getNat j "slot"
    signature := ← getHex64 j "signature"
    eventIndex := ← getNullableNat j "event_index"
    txViewingPk := ← getNullableHex j "tx_viewing_pk"
    salt := ← getNullableHex j "salt"
    outputSlots := outs
    messages := msgs
    nullifiers := nuls
    proofless := ← getBool j "proofless"
    ringConfig := ← getNullableHex32 j "ring_config"
    ringProgramId := ← getNullableHex32 j "ring_program_id"
  }

def decodeIndexedEventEntry (j : Json) : Except String IndexedEventEntry := do
  return {
    wrapperEventIndex := ← getNat j "event_index"
    transaction := ← decodeShieldedEventView (← getField j "transaction")
  }

def decodeTxEventsView (j : Json) : Except String TransactionEventsView := do
  let evs ← (← getArray j "events").mapM decodeShieldedEventView
  return {
    slot := ← getNat j "slot"
    signature := ← getHex64 j "signature"
    events := evs
  }

def decodeEncryptedUtxoView (j : Json) : Except String EncryptedUtxoView := do
  return {
    slot := ← getNat j "slot"
    signature := ← getHex64 j "signature"
    outputSlot := ← decodeOutputSlotView (← getField j "output_slot")
    txViewingPk := ← getNullableHex j "tx_viewing_pk"
    salt := ← getNullableHex j "salt"
  }

def decodeTxOutputsView (j : Json) : Except String TransactionOutputsView := do
  let outs ← (← getArray j "outputs").mapM decodeEncryptedUtxoView
  return {
    slot := ← getNat j "slot"
    signature := ← getHex64 j "signature"
    outputs := outs
  }

def decodeQueryError (j : Json) : Except String QueryError := do
  let errKind ← getStr j "error_kind"
  match errKind with
  | "validation_error" => return .validationError
  | "invalid_pagination_token" => return .invalidPaginationToken
  | "invalid_limit" => return .invalidLimit
  | "no_data_indexed" => return .noDataIndexed
  | "minimum_context_slot" => return .minimumContextSlot (← getNat j "context_slot")
  | "history_precedes_indexed" => return .historyPrecedesIndexed
  | "invalid_pubkey" => return .invalidPubkey
  | "record_not_found" => return .recordNotFound
  | "stale_root" => return .staleRoot
  | "unexpected_error" => return .unexpectedError
  | other => throw s!"unknown query error_kind: {other}"

def decodePageResult {α : Type} (decItem : Json → Except String α) (j : Json) :
    Except String (QueryResult (PageView α)) := do
  let ok ← getBool j "ok"
  if !ok then
    return .err (← decodeQueryError j)
  else
    let ctx ← decodeContext (← getField j "context")
    let outTree ← getNullableNat j "output_tree_id"
    let data ← (← getArray j "data").mapM decItem
    let tok ← match ← getNullableField j "pagination_token" with
      | none => pure none
      | some v => pure (some (← decodeTxPos v))
    return .ok {
      context := ctx
      outputTreeId := outTree
      data := data
      paginationToken := tok
    }

def decodeSigLookupResult (j : Json) : Except String (QueryResult SignatureLookupView) := do
  let ok ← getBool j "ok"
  if !ok then
    return .err (← decodeQueryError j)
  else
    let ctx ← decodeContext (← getField j "context")
    let outTree ← getNullableNat j "output_tree_id"
    let evs ← (← getArray j "events").mapM decodeIndexedEventEntry
    return .ok {
      context := ctx
      outputTreeId := outTree
      events := evs
    }

/-! ## Merkle, Non-Inclusion & Nullifier Queue Trace Records -/

structure NullifierQueueObs where
  tree : Pubkey
  startSeq : Nat
  limit : Nat
  ok : Bool
  errorKind : Option QueryError
  contextSlot : Option Slot
  elements : List (Nat × Hash32)
  deriving DecidableEq, Repr

structure MerkleProofItemObs where
  leaf : Hash32
  leafIndex : Nat
  root : Hash32
  rootSeq : Slot
  rootIndex : Nat
  path : List Hash32
  treeKind : Nat
  tree : Pubkey
  deriving DecidableEq, Repr

structure MerkleProofsObs where
  tree : Pubkey
  leaves : List Hash32
  ok : Bool
  errorKind : Option QueryError
  contextSlot : Option Slot
  proofs : List MerkleProofItemObs
  refRoot : Option Hash32
  refRootIndex : Option Nat
  refPaths : List (List Hash32)
  deriving DecidableEq, Repr

structure NonInclusionItemObs where
  leaf : Hash32
  lowElement : Hash32
  lowElementIndex : Nat
  highElement : Hash32
  highElementIndex : Nat
  root : Hash32
  rootSeq : Nat
  rootIndex : Nat
  path : List Hash32
  treeKind : Nat
  tree : Pubkey
  deriving DecidableEq, Repr

structure NonInclusionObs where
  tree : Pubkey
  leaves : List Hash32
  ok : Bool
  errorKind : Option QueryError
  contextSlot : Option Slot
  proofs : List NonInclusionItemObs
  refRoot : Option Hash32
  refPaths : List (List Hash32)
  deriving DecidableEq, Repr

/-! ## Reduced Trace Event -/

inductive TraceEvent where
  | init (scenario : String) (backend : String) (trees : List TreeMeta)
  | step (action : Action) (actual : Observation) (expectOk : Bool)
  | concurrentQueryByTags (req : TagsQuery) (actual : QueryResult (PageView TransactionEventsView)) (overlapCommit : Bool)
  | concurrentQueryBySignature (sig : Sig) (actual : QueryResult SignatureLookupView) (overlapCommit : Bool)
  | checkNullifierQueue (obs : NullifierQueueObs)
  | checkMerkleProofs (obs : MerkleProofsObs)
  | checkNonInclusion (obs : NonInclusionObs)
  deriving Repr

def decodeHashList (j : Json) (k : String) (elemLabel : String) : Except String (List Hash32) := do
  (← getArray j k).mapM (fun v => do parseHexExact 32 elemLabel (← v.getStr?))

def decodeRefPaths (j : Json) : Except String (List (List Hash32)) := do
  match ← getOptField j "ref_paths" with
  | none => return []
  | some v =>
      let outer ← v.getArr?
      outer.toList.mapM (fun inner => do
        let arr ← inner.getArr?
        arr.toList.mapM (fun h => do parseHexExact 32 "ref_path_node" (← h.getStr?)))

/-- Strict deterministic reduction from one JSONL trace line (`schema_version = 1`). -/
def reduceJsonLine (line : String) : Except String TraceEvent := do
  let j ← Json.parse line
  let kind ← getStr j "kind"
  match kind with
  | "init" =>
      let ver ← getNat j "schema_version"
      if ver != TRACE_SCHEMA_VERSION then
        throw s!"unsupported trace schema_version {ver} (expected {TRACE_SCHEMA_VERSION})"
      let scenario ← getStr j "scenario"
      let backend ← getStr j "backend"
      let trees ← (← getArray j "known_trees").mapM decodeTreeMeta
      return .init scenario backend trees
  | "set_tree_meta" =>
      let trees ← (← getArray j "trees").mapM decodeTreeMeta
      let ok ← getBool j "ok"
      return .step (.setTreeMeta trees) .unit ok
  | "pause_tree" =>
      let tree ← getHex32 j "tree"
      let paused ← getBool j "paused"
      let ok ← getBool j "ok"
      return .step (.pauseTree tree paused) .unit ok
  | "index_block" =>
      let blk ← decodeSourceBlock (← getField j "block")
      let ok ← getBool j "ok"
      return .step (.indexBlock blk) .unit ok
  | "index_batch" =>
      let blks ← (← getArray j "blocks").mapM decodeSourceBlock
      let ok ← getBool j "ok"
      return .step (.indexBatch blks) .unit ok
  | "retry_batch" =>
      let blks ← (← getArray j "blocks").mapM decodeSourceBlock
      let ok ← getBool j "ok"
      return .step (.retryBatch blks) .unit ok
  | "begin_batch" =>
      let blks ← (← getArray j "blocks").mapM decodeSourceBlock
      return .step (.beginBatch blks) .unit true
  | "commit_batch" =>
      let ok ← getBool j "ok"
      return .step .commitBatch .unit ok
  | "abort_batch" =>
      return .step .abortBatch .unit true
  | "restore_snapshot" =>
      let blks ← (← getArray j "blocks").mapM decodeSourceBlock
      let ok ← getBool j "ok"
      return .step (.restoreSnapshot blks) .unit ok
  | "query_by_tags" =>
      let req ← decodeTagsQuery (← getField j "request")
      let actual ← decodePageResult decodeTxEventsView (← getField j "actual")
      return .step (.queryByTags req) (.txPage actual) true
  | "query_next_page_tags" =>
      let req ← decodeTagsQuery (← getField j "request")
      let actual ← decodePageResult decodeTxEventsView (← getField j "actual")
      return .step (.queryNextPageTags req) (.txPage actual) true
  | "resume_from_checkpoint_tags" =>
      let req ← decodeTagsQuery (← getField j "request")
      let actual ← decodePageResult decodeTxEventsView (← getField j "actual")
      return .step (.resumeFromCheckpointTags req) (.txPage actual) true
  | "query_by_nullifiers" =>
      let req ← decodeNullifiersQuery (← getField j "request")
      let actual ← decodePageResult decodeTxEventsView (← getField j "actual")
      return .step (.queryByNullifiers req) (.txPage actual) true
  | "query_by_signature" =>
      let sig ← getHex64 j "signature"
      let actual ← decodeSigLookupResult (← getField j "actual")
      return .step (.queryBySignature sig) (.sigLookup actual) true
  | "query_encrypted_utxos" =>
      let req ← decodeTagsQuery (← getField j "request")
      let actual ← decodePageResult decodeTxOutputsView (← getField j "actual")
      return .step (.queryEncryptedUtxos req) (.utxoPage actual) true
  | "concurrent_query_by_tags" =>
      let req ← decodeTagsQuery (← getField j "request")
      let actual ← decodePageResult decodeTxEventsView (← getField j "actual")
      let overlap ← getBool j "overlap_commit"
      return .concurrentQueryByTags req actual overlap
  | "concurrent_query_by_signature" =>
      let sig ← getHex64 j "signature"
      let actual ← decodeSigLookupResult (← getField j "actual")
      let overlap ← getBool j "overlap_commit"
      return .concurrentQueryBySignature sig actual overlap
  | "check_nullifier_queue" =>
      let tree ← getHex32 j "tree"
      let startSeq ← getNat j "start_seq"
      let limit ← getNat j "limit"
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      if !ok then
        let errKind ← decodeQueryError actual
        return .checkNullifierQueue {
          tree := tree, startSeq := startSeq, limit := limit,
          ok := false, errorKind := some errKind, contextSlot := none, elements := []
        }
      else
        let ctxSlot ← getNat actual "context_slot"
        let elems ← (← getArray actual "elements").mapM (fun e => do
          return (← getNat e "seq", ← getHex32 e "value"))
        return .checkNullifierQueue {
          tree := tree, startSeq := startSeq, limit := limit,
          ok := true, errorKind := none, contextSlot := some ctxSlot, elements := elems
        }
  | "check_merkle_proofs" =>
      let tree ← getHex32 j "tree"
      let leaves ← decodeHashList j "leaves" "leaf"
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      let refRoot ← match ← getOptField j "ref_root" with
        | none => pure none
        | some v => pure (some (← parseHexExact 32 "ref_root" (← v.getStr?)))
      let refRootIndex ← match ← getOptField j "ref_root_index" with
        | none => pure none
        | some v => pure (some (← v.getNat?))
      let refPaths ← decodeRefPaths j
      if !ok then
        let errKind ← decodeQueryError actual
        return .checkMerkleProofs {
          tree := tree, leaves := leaves, ok := false, errorKind := some errKind,
          contextSlot := none, proofs := [],
          refRoot := refRoot, refRootIndex := refRootIndex, refPaths := refPaths
        }
      else
        let ctxSlot ← getNat actual "context_slot"
        let proofs ← (← getArray actual "proofs").mapM (fun p => do
          return {
            leaf := ← getHex32 p "leaf"
            leafIndex := ← getNat p "leaf_index"
            root := ← getHex32 p "root"
            rootSeq := ← getNat p "root_seq"
            rootIndex := ← getNat p "root_index"
            path := ← decodeHashList p "path" "path_node"
            treeKind := ← getNat p "tree_kind"
            tree := ← getHex32 p "tree"
          })
        return .checkMerkleProofs {
          tree := tree, leaves := leaves, ok := true, errorKind := none,
          contextSlot := some ctxSlot, proofs := proofs,
          refRoot := refRoot, refRootIndex := refRootIndex, refPaths := refPaths
        }
  | "check_non_inclusion" =>
      let tree ← getHex32 j "tree"
      let leaves ← decodeHashList j "leaves" "leaf"
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      let refRoot ← match ← getOptField j "ref_root" with
        | none => pure none
        | some v => pure (some (← parseHexExact 32 "ref_root" (← v.getStr?)))
      let refPaths ← decodeRefPaths j
      if !ok then
        let errKind ← decodeQueryError actual
        return .checkNonInclusion {
          tree := tree, leaves := leaves, ok := false, errorKind := some errKind,
          contextSlot := none, proofs := [],
          refRoot := refRoot, refPaths := refPaths
        }
      else
        let ctxSlot ← getNat actual "context_slot"
        let proofs ← (← getArray actual "proofs").mapM (fun p => do
          return {
            leaf := ← getHex32 p "leaf"
            lowElement := ← getHex32 p "low_element"
            lowElementIndex := ← getNat p "low_element_index"
            highElement := ← getHex32 p "high_element"
            highElementIndex := ← getNat p "high_element_index"
            root := ← getHex32 p "root"
            rootSeq := ← getNat p "root_seq"
            rootIndex := ← getNat p "root_index"
            path := ← decodeHashList p "path" "path_node"
            treeKind := ← getNat p "tree_kind"
            tree := ← getHex32 p "tree"
          })
        return .checkNonInclusion {
          tree := tree, leaves := leaves, ok := true, errorKind := none,
          contextSlot := some ctxSlot, proofs := proofs,
          refRoot := refRoot, refPaths := refPaths
        }
  | other => throw s!"unknown trace event kind: {other}"

end Photon.Trace

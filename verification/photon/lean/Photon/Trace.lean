import Lean.Data.Json
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Merkle

/-!
# Trace Parsing & Deterministic Reduction (Paper Section 5)

Parses structured JSONL execution traces emitted by the Rust harness and
deterministically reduces each implementation event to:
- a verified model `Action` (executed through `photonSTS.next`), and
- an `ActualObservation` (compared against the model's independently computed
  `observeAction`),
plus support for concurrent-read snapshot checks and Phase 8 Merkle /
nullifier-queue / non-inclusion consistency checks.

Crucially, source block events carry independent synthetic block definitions
never reconstructed from Photon's database rows, and expected query answers
are NEVER derived from actual responses.
-/

namespace Photon.Trace

open Lean (Json FromJson fromJson?)
open Photon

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

def bytesToHex (bs : RawBytes) : String :=
  let hexChar (n : Nat) : Char :=
    if n < 10 then Char.ofNat ('0'.toNat + n)
    else Char.ofNat ('a'.toNat + (n - 10))
  String.ofList (bs.flatMap (fun b => [hexChar (b.toNat / 16), hexChar (b.toNat % 16)]))

/-! ## JSON Extraction Helpers -/

def getField (j : Json) (k : String) : Except String Json :=
  j.getObjVal? k

def getOptField (j : Json) (k : String) : Except String (Option Json) :=
  match j.getObjVal? k with
  | .error _ => .ok none
  | .ok Json.null => .ok none
  | .ok v => .ok (some v)

def getStr (j : Json) (k : String) : Except String String := do
  let v ← getField j k
  v.getStr?

def getNat (j : Json) (k : String) : Except String Nat := do
  let v ← getField j k
  v.getNat?

def getInt (j : Json) (k : String) : Except String Int := do
  let v ← getField j k
  v.getInt?

def getBool (j : Json) (k : String) : Except String Bool := do
  let v ← getField j k
  v.getBool?

def getHex (j : Json) (k : String) : Except String RawBytes := do
  let s ← getStr j k
  parseHexBytes s

def getOptHex (j : Json) (k : String) : Except String (Option RawBytes) := do
  match ← getOptField j k with
  | none => return none
  | some v =>
      let s ← v.getStr?
      return some (← parseHexBytes s)

def getOptNat (j : Json) (k : String) : Except String (Option Nat) := do
  match ← getOptField j k with
  | none => return none
  | some v => return some (← v.getNat?)

def getArray (j : Json) (k : String) : Except String (List Json) := do
  let v ← getField j k
  let arr ← v.getArr?
  return arr.toList

def getOptArray (j : Json) (k : String) : Except String (List Json) := do
  match ← getOptField j k with
  | none => return []
  | some v =>
      let arr ← v.getArr?
      return arr.toList

/-! ## Domain Decoders -/

def decodeTreeMeta (j : Json) : Except String TreeMeta := do
  return {
    pubkey := ← getHex j "pubkey"
    treeId := ← getNat j "tree_id"
    paused := ← getBool j "paused"
  }

def decodeOutputSpec (j : Json) : Except String OutputSpec := do
  return {
    outputIndex := ← getNat j "output_index"
    outputTree := ← getHex j "output_tree"
    leafIndex := ← getNat j "leaf_index"
    viewTag := ← getHex j "view_tag"
    utxoHash := ← getHex j "utxo_hash"
    payload := ← getHex j "payload"
  }

def decodeMessageSpec (j : Json) : Except String MessageSpec := do
  return {
    messageIndex := ← getNat j "message_index"
    viewTag := ← getHex j "view_tag"
    payload := ← getHex j "payload"
  }

def decodeNullifierSpec (j : Json) : Except String NullifierSpec := do
  return {
    inputIndex := ← getNat j "input_index"
    nullifierTree := ← getHex j "nullifier_tree"
    inputQueueSeq := ← getNat j "input_queue_seq"
    nullifier := ← getHex j "nullifier"
  }

def decodeEventSpec (j : Json) : Except String ShieldedEventSpec := do
  let outs ← (← getOptArray j "outputs").mapM decodeOutputSpec
  let msgs ← (← getOptArray j "messages").mapM decodeMessageSpec
  let nuls ← (← getOptArray j "nullifiers").mapM decodeNullifierSpec
  return {
    eventIndex := ← getNat j "event_index"
    ringConfig := ← getOptHex j "ring_config"
    sourceInstructionTag := ← getNat j "source_instruction_tag"
    outputTree := ← getHex j "output_tree"
    firstOutputLeafIndex := ← getNat j "first_output_leaf_index"
    txViewingPk := ← getOptHex j "tx_viewing_pk"
    salt := ← getOptHex j "salt"
    proofless := ← getBool j "proofless"
    outputs := outs
    messages := msgs
    nullifiers := nuls
  }

def decodeRingRegSpec (j : Json) : Except String RingRegistrationSpec := do
  return {
    ringConfig := ← getHex j "ring_config"
    programId := ← getHex j "program_id"
    authority := ← getHex j "authority"
  }

def decodeNullifierBatchSpec (j : Json) : Except String NullifierBatchSpec := do
  return {
    tree := ← getHex j "tree"
    newRoot := ← getHex j "new_root"
    zkpBatchSize := ← getNat j "zkp_batch_size"
    numUpdate := ← getNat j "num_update"
    oldNextIndex := ← getNat j "old_next_index"
    sequenceNumber := ← getNat j "sequence_number"
  }

def decodeSourceTx (j : Json) : Except String SourceTx := do
  let evs ← (← getOptArray j "events").mapM decodeEventSpec
  let regs ← (← getOptArray j "ring_registrations").mapM decodeRingRegSpec
  let nbs ← (← getOptArray j "nullifier_batches").mapM decodeNullifierBatchSpec
  return {
    signature := ← getHex j "signature"
    failed := ← getBool j "failed"
    events := evs
    ringRegistrations := regs
    nullifierBatches := nbs
  }

def decodeSourceBlock (j : Json) : Except String SourceBlock := do
  let txs ← (← getOptArray j "transactions").mapM decodeSourceTx
  return {
    slot := ← getNat j "slot"
    parentSlot := ← getNat j "parent_slot"
    blockTime := ← getInt j "block_time"
    transactions := txs
  }

def decodeTxPos (j : Json) : Except String TxPos := do
  return {
    slot := ← getNat j "slot"
    signature := ← getHex j "signature"
  }

def decodeSlotFilter (j : Json) : Except String SlotFilter := do
  return {
    gt := ← getOptNat j "gt"
    gte := ← getOptNat j "gte"
    lt := ← getOptNat j "lt"
    lte := ← getOptNat j "lte"
  }

def decodeRingFilter (j : Json) : Except String RingFilter := do
  return {
    programId := ← getHex j "program_id"
    derivedConfig := ← getHex j "derived_config"
  }

def decodeTagsQuery (j : Json) : Except String TagsQuery := do
  let tags ← (← getOptArray j "tags").mapM (fun v => do parseHexBytes (← v.getStr?))
  let rf ← match ← getOptField j "ring_filter" with
    | none => pure none
    | some v => pure (some (← decodeRingFilter v))
  let sf ← match ← getOptField j "slot_filter" with
    | none => pure ({} : SlotFilter)
    | some v => decodeSlotFilter v
  let tok ← match ← getOptField j "pagination_token" with
    | none => pure none
    | some v => pure (some (← decodeTxPos v))
  let rawInvalid ← match ← getOptField j "raw_token_invalid" with
    | none => pure false
    | some v => v.getBool?
  let limit ← match ← getOptNat j "limit" with
    | none => pure PAGE_LIMIT
    | some l => pure l
  let minCtx ← getOptNat j "min_context_slot"
  return {
    tags := tags
    ringFilter := rf
    slotFilter := sf
    paginationToken := tok
    rawTokenInvalid := rawInvalid
    limit := limit
    minContextSlot := minCtx
  }

def decodeNullifiersQuery (j : Json) : Except String NullifiersQuery := do
  let nuls ← (← getOptArray j "nullifiers").mapM (fun v => do parseHexBytes (← v.getStr?))
  let sf ← match ← getOptField j "slot_filter" with
    | none => pure ({} : SlotFilter)
    | some v => decodeSlotFilter v
  let tok ← match ← getOptField j "pagination_token" with
    | none => pure none
    | some v => pure (some (← decodeTxPos v))
  let rawInvalid ← match ← getOptField j "raw_token_invalid" with
    | none => pure false
    | some v => v.getBool?
  let limit ← match ← getOptNat j "limit" with
    | none => pure PAGE_LIMIT
    | some l => pure l
  let minCtx ← getOptNat j "min_context_slot"
  return {
    nullifiers := nuls
    slotFilter := sf
    paginationToken := tok
    rawTokenInvalid := rawInvalid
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
    viewTag := ← getHex j "view_tag"
    hash := ← getHex j "hash"
    tree := ← getHex j "tree"
    treeId := ← getNat j "tree_id"
    leafIndex := ← getNat j "leaf_index"
    payload := ← getHex j "payload"
  }

def decodeMessageView (j : Json) : Except String MessageView := do
  return {
    viewTag := ← getHex j "view_tag"
    payload := ← getHex j "payload"
  }

def decodeShieldedEventView (j : Json) : Except String ShieldedEventView := do
  let outs ← (← getOptArray j "output_slots").mapM decodeOutputSlotView
  let msgs ← (← getOptArray j "messages").mapM decodeMessageView
  let nuls ← (← getOptArray j "nullifiers").mapM (fun v => do parseHexBytes (← v.getStr?))
  return {
    slot := ← getNat j "slot"
    signature := ← getHex j "signature"
    eventIndex := ← getNat j "event_index"
    txViewingPk := ← getOptHex j "tx_viewing_pk"
    salt := ← getOptHex j "salt"
    outputSlots := outs
    messages := msgs
    nullifiers := nuls
    proofless := ← getBool j "proofless"
    ringConfig := ← getOptHex j "ring_config"
    ringProgramId := ← getOptHex j "ring_program_id"
  }

def decodeTxEventsView (j : Json) : Except String TransactionEventsView := do
  let evs ← (← getOptArray j "events").mapM decodeShieldedEventView
  return {
    slot := ← getNat j "slot"
    signature := ← getHex j "signature"
    events := evs
  }

def decodeEncryptedUtxoView (j : Json) : Except String EncryptedUtxoView := do
  return {
    slot := ← getNat j "slot"
    signature := ← getHex j "signature"
    outputSlot := ← decodeOutputSlotView (← getField j "output_slot")
    txViewingPk := ← getOptHex j "tx_viewing_pk"
    salt := ← getOptHex j "salt"
  }

def decodeTxOutputsView (j : Json) : Except String TransactionOutputsView := do
  let outs ← (← getOptArray j "outputs").mapM decodeEncryptedUtxoView
  return {
    slot := ← getNat j "slot"
    signature := ← getHex j "signature"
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
  | other => throw s!"unknown query error_kind: {other}"

def decodePageResult {α : Type} (decItem : Json → Except String α) (j : Json) :
    Except String (QueryResult (PageView α)) := do
  let ok ← getBool j "ok"
  if !ok then
    return .err (← decodeQueryError j)
  else
    let ctx ← decodeContext (← getField j "context")
    let outTree ← getOptNat j "output_tree_id"
    let data ← (← getOptArray j "data").mapM decItem
    let tok ← match ← getOptField j "pagination_token" with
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
    let outTree ← getOptNat j "output_tree_id"
    let evs ← (← getOptArray j "events").mapM decodeShieldedEventView
    return .ok {
      context := ctx
      outputTreeId := outTree
      events := evs
    }

/-! ## Phase 8 Merkle & Nullifier Queue Trace Records -/

structure NullifierQueueObs where
  tree : Pubkey
  startSeq : Nat
  limit : Nat
  ok : Bool
  contextSlot : Option Slot
  elements : List (Nat × Hash32)
  deriving DecidableEq, Repr

structure MerkleProofItemObs where
  leaf : Hash32
  leafIndex : Nat
  root : Hash32
  rootSeq : Slot
  pathLen : Nat
  treeKind : Nat
  tree : Pubkey
  verified : Bool
  deriving DecidableEq, Repr

structure MerkleProofsObs where
  tree : Pubkey
  leaves : List Hash32
  ok : Bool
  contextSlot : Option Slot
  proofs : List MerkleProofItemObs
  deriving DecidableEq, Repr

structure NonInclusionItemObs where
  leaf : Hash32
  lowElement : Hash32
  highElement : Hash32
  rootSeq : Nat
  rootIndex : Nat
  treeKind : Nat
  lowLtLeafLtHigh : Bool
  deriving DecidableEq, Repr

structure NonInclusionObs where
  tree : Pubkey
  leaves : List Hash32
  ok : Bool
  contextSlot : Option Slot
  proofs : List NonInclusionItemObs
  deriving DecidableEq, Repr

/-! ## Reduced Trace Step -/

inductive TraceEvent where
  | init (scenario : String) (backend : String) (trees : List TreeMeta)
  | step (action : Action) (actual : Observation) (expectOk : Bool)
  | concurrentQueryByTags (req : TagsQuery) (actual : QueryResult (PageView TransactionEventsView)) (overlapCommit : Bool)
  | concurrentQueryBySignature (sig : Sig) (actual : QueryResult SignatureLookupView) (overlapCommit : Bool)
  | checkNullifierQueue (obs : NullifierQueueObs)
  | checkMerkleProofs (obs : MerkleProofsObs)
  | checkNonInclusion (obs : NonInclusionObs)
  deriving Repr

/-- Deterministic reduction from one raw JSON trace line to a `TraceEvent`. -/
def reduceJsonLine (line : String) : Except String TraceEvent := do
  let j ← Json.parse line
  let kind ← getStr j "kind"
  match kind with
  | "init" =>
      let scenario ← getStr j "scenario"
      let backend ← getStr j "backend"
      let trees ← (← getOptArray j "known_trees").mapM decodeTreeMeta
      return .init scenario backend trees
  | "set_tree_meta" =>
      let trees ← (← getOptArray j "trees").mapM decodeTreeMeta
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
      return .step (.setTreeMeta trees) .unit ok
  | "index_block" =>
      let blk ← decodeSourceBlock (← getField j "block")
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
      return .step (.indexBlock blk) .unit ok
  | "index_batch" =>
      let blks ← (← getOptArray j "blocks").mapM decodeSourceBlock
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
      return .step (.indexBatch blks) .unit ok
  | "retry_batch" =>
      let blks ← (← getOptArray j "blocks").mapM decodeSourceBlock
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
      return .step (.retryBatch blks) .unit ok
  | "begin_batch" =>
      let blks ← (← getOptArray j "blocks").mapM decodeSourceBlock
      return .step (.beginBatch blks) .unit true
  | "commit_batch" =>
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
      return .step .commitBatch .unit ok
  | "abort_batch" =>
      return .step .abortBatch .unit true
  | "restore_snapshot" =>
      let blks ← (← getOptArray j "blocks").mapM decodeSourceBlock
      let ok ← match ← getOptField j "ok" with | none => pure true | some v => v.getBool?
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
      let sig ← getHex j "signature"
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
      let sig ← getHex j "signature"
      let actual ← decodeSigLookupResult (← getField j "actual")
      let overlap ← getBool j "overlap_commit"
      return .concurrentQueryBySignature sig actual overlap
  | "check_nullifier_queue" =>
      let tree ← getHex j "tree"
      let startSeq ← getNat j "start_seq"
      let limit ← getNat j "limit"
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      let ctxSlot ← getOptNat actual "context_slot"
      let elems ← (← getOptArray actual "elements").mapM (fun e => do
        return (← getNat e "seq", ← getHex e "value"))
      return .checkNullifierQueue {
        tree := tree, startSeq := startSeq, limit := limit,
        ok := ok, contextSlot := ctxSlot, elements := elems
      }
  | "check_merkle_proofs" =>
      let tree ← getHex j "tree"
      let leaves ← (← getOptArray j "leaves").mapM (fun v => do parseHexBytes (← v.getStr?))
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      let ctxSlot ← getOptNat actual "context_slot"
      let proofs ← (← getOptArray actual "proofs").mapM (fun p => do
        return {
          leaf := ← getHex p "leaf"
          leafIndex := ← getNat p "leaf_index"
          root := ← getHex p "root"
          rootSeq := ← getNat p "root_seq"
          pathLen := ← getNat p "path_len"
          treeKind := ← getNat p "tree_kind"
          tree := ← getHex p "tree"
          verified := ← getBool p "verified"
        })
      return .checkMerkleProofs {
        tree := tree, leaves := leaves, ok := ok, contextSlot := ctxSlot, proofs := proofs
      }
  | "check_non_inclusion" =>
      let tree ← getHex j "tree"
      let leaves ← (← getOptArray j "leaves").mapM (fun v => do parseHexBytes (← v.getStr?))
      let actual ← getField j "actual"
      let ok ← getBool actual "ok"
      let ctxSlot ← getOptNat actual "context_slot"
      let proofs ← (← getOptArray actual "proofs").mapM (fun p => do
        return {
          leaf := ← getHex p "leaf"
          lowElement := ← getHex p "low_element"
          highElement := ← getHex p "high_element"
          rootSeq := ← getNat p "root_seq"
          rootIndex := ← getNat p "root_index"
          treeKind := ← getNat p "tree_kind"
          lowLtLeafLtHigh := ← getBool p "low_lt_leaf_lt_high"
        })
      return .checkNonInclusion {
        tree := tree, leaves := leaves, ok := ok, contextSlot := ctxSlot, proofs := proofs
      }
  | other => throw s!"unknown trace event kind: {other}"

end Photon.Trace

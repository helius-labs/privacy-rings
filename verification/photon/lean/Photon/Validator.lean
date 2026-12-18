import Lean.Data.Json
import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Merkle
import Photon.Trace

/-!
# Executable Deterministic Trace Validator (`photon-validator`)

Steps the exact `photonSTS.next` and `observeAction` definitions proved in
`Photon.Properties` against schema-v1 JSONL traces from unmodified Photon.

Structured outcomes & exit codes:
- Exit `0`: Every trace validated cleanly.
- Exit `1`: Model divergence (`kind = "divergence"`, with `op`, `field`,
  `reason`, `expected`, `actual`).
- Exit `2`: Trace parse/schema error (`kind = "parse_error"`) or CLI usage error.

Key soundness checks:
- Commit-consistent concurrency (`pendingCommitRequired` rejects `abort_batch`,
  failed `commit_batch`, or EOF after a concurrent read observed post-commit
  state — Finding #20).
- Duplicate state output hashes rejected with `validationError` (Finding #8).
- Independent state Merkle root, 32-element path, height, leaf index, tree,
  `root_seq`, and dense `root_index` (`% 500`) verification (Findings #4, #5).
- Independent indexed nullifier tree `ExclusionWitness` (`low`/`high` values and
  indices, `low < leaf < high`, 40-element path, root, `root_seq`,
  `root_index = rootSeq % 100`) driven by actual `NullifierBatchSpec` ingestion
  (Findings #5, #6, #7).
- Exact typed `QueryError` verification on every proof/queue failure (Finding #19).
-/

namespace Photon.Validator

open Lean (Json)
open Photon
open Photon.Trace

inductive FailureKind where
  | divergence
  | parseError
  deriving DecidableEq, Repr

def FailureKind.toStr : FailureKind → String
  | .divergence => "divergence"
  | .parseError => "parse_error"

structure Failure where
  kind : FailureKind
  file : String
  scenario : String
  backend : String
  lineNo : Nat
  stepNo : Nat
  op : String
  field : String
  reason : String
  expected : String
  actual : String

structure TraceStats where
  file : String
  scenario : String
  backend : String
  steps : Nat
  queries : Nat
  merkleChecks : Nat

/-! ## Independent Model Expectations from `CommittedState` -/

def expectedNullifierQueue (cs : CommittedState) (tree : Pubkey)
    (startSeq limit : Nat) : List (Nat × Hash32) :=
  let allNuls :=
    (allCommittedTxs cs).flatMap (fun tx =>
      tx.events.flatMap (fun e =>
        e.nullifiers.filterMap (fun n =>
          if n.nullifierTree == tree && n.inputQueueSeq ≥ startSeq then
            some (n.inputQueueSeq, n.nullifier)
          else none)))
  let sorted := sortBy (fun a b => decide (a.1 < b.1)) allNuls
  sorted.take limit

def expectedStateLeafInfo (cs : CommittedState) (tree : Pubkey) :
    Option Slot × List (Hash32 × Nat) :=
  let outs :=
    (allCommittedTxs cs).flatMap (fun tx =>
      tx.events.flatMap (fun e =>
        e.outputs.filterMap (fun o =>
          if o.outputTree == tree then some (tx.slot, o.utxoHash, o.leafIndex) else none)))
  let maxSlot := outs.foldl (fun acc x =>
    match acc with
    | none => some x.1
    | some s => some (Nat.max s x.1)) none
  (maxSlot, outs.map (fun x => (x.2.1, x.2.2)))

def validProofLeafCount (leaves : List Hash32) : Bool :=
  !leaves.isEmpty && leaves.length ≤ MAX_PROOF_LEAVES

def anyNullifierKnown (cs : CommittedState) (tree : Pubkey) (leaves : List Hash32) : Bool :=
  let known :=
    (allCommittedTxs cs).flatMap (fun tx =>
      tx.events.flatMap (fun e =>
        e.nullifiers.filterMap (fun n =>
          if n.nullifierTree == tree then some n.nullifier else none)))
  leaves.any (fun l => known.contains l)

/-- Classify requested leaves against `leafMap` matching Photon's
`rings_output_leaf_indices`: duplicate stored hashes for ANY requested leaf fail
first with `validationError`; missing leaves fail with `recordNotFound`; unique
matches return their exact leaf indices. -/
def resolveUniqueStateLeafIndices (leafMap : List (Hash32 × Nat)) (leaves : List Hash32) :
    Except QueryError (List Nat) := do
  -- Mirror Photon: scan all rows matching the requested leaf set first for ambiguity.
  for l in leaves do
    let matches_ := leafMap.filter (fun p => p.1 == l)
    if matches_.length > 1 then
      throw .validationError
  leaves.mapM (fun l =>
    match leafMap.find? (fun p => p.1 == l) with
    | some (_, idx) => .ok idx
    | none => .error .recordNotFound)

/-! ## Compact Formatting -/

def describeAction : Action → String
  | .setTreeMeta ts => s!"SetTreeMeta(n={ts.length})"
  | .pauseTree pk flag => s!"PauseTree(tree={bytesToHex (pk.take 6)}.., paused={flag})"
  | .indexBlock b => s!"IndexBlock(slot={b.slot}, txs={b.transactions.length})"
  | .indexBatch bs => s!"IndexBatch(n={bs.length}, slots={bs.map (·.slot)})"
  | .retryBatch bs => s!"RetryBatch(n={bs.length}, slots={bs.map (·.slot)})"
  | .beginBatch bs => s!"BeginBatch(n={bs.length}, slots={bs.map (·.slot)})"
  | .commitBatch => "CommitBatch"
  | .abortBatch => "AbortBatch"
  | .restoreSnapshot bs => s!"RestoreSnapshot(n={bs.length}, slots={bs.map (·.slot)})"
  | .queryByTags r => s!"QueryByTags(tags={r.tags.length}, ring={r.ringFilter.isSome}, lim={r.limit}, tok={r.paginationToken.map (·.slot)}, rawTok={r.rawPaginationToken.isSome}, minCtx={r.minContextSlot})"
  | .queryNextPageTags r => s!"QueryNextPageTags(tags={r.tags.length}, lim={r.limit}, tok={r.paginationToken.map (·.slot)})"
  | .resumeFromCheckpointTags r => s!"ResumeFromCheckpointTags(tags={r.tags.length}, gt={r.slotFilter.gt}, gte={r.slotFilter.gte}, lim={r.limit})"
  | .queryByNullifiers r => s!"QueryByNullifiers(nuls={r.nullifiers.length}, lim={r.limit}, tok={r.paginationToken.map (·.slot)}, rawTok={r.rawPaginationToken.isSome}, minCtx={r.minContextSlot})"
  | .queryBySignature sig => s!"QueryBySignature(sig={bytesToHex (sig.take 6)}..)"
  | .queryEncryptedUtxos r => s!"QueryEncryptedUtxos(tags={r.tags.length}, ring={r.ringFilter.isSome}, lim={r.limit}, tok={r.paginationToken.map (·.slot)})"

def actionOpName : Action → String
  | .setTreeMeta _ => "set_tree_meta"
  | .pauseTree _ _ => "pause_tree"
  | .indexBlock _ => "index_block"
  | .indexBatch _ => "index_batch"
  | .retryBatch _ => "retry_batch"
  | .beginBatch _ => "begin_batch"
  | .commitBatch => "commit_batch"
  | .abortBatch => "abort_batch"
  | .restoreSnapshot _ => "restore_snapshot"
  | .queryByTags _ => "query_by_tags"
  | .queryNextPageTags _ => "query_next_page_tags"
  | .resumeFromCheckpointTags _ => "resume_from_checkpoint_tags"
  | .queryByNullifiers _ => "query_by_nullifiers"
  | .queryBySignature _ => "query_by_signature"
  | .queryEncryptedUtxos _ => "query_encrypted_utxos"

def isQueryAction : Action → Bool
  | .queryByTags _ | .queryNextPageTags _ | .resumeFromCheckpointTags _
  | .queryByNullifiers _ | .queryBySignature _ | .queryEncryptedUtxos _ => true
  | _ => false

/-- Pin the first differing field name between expected and actual observations
for clear diagnostics and regression pins. -/
def diffObservationField (expected actual : Observation) : String :=
  match expected, actual with
  | .txPage (.ok ep), .txPage (.ok ap) =>
      if ep.context != ap.context then "context"
      else if ep.outputTreeId != ap.outputTreeId then "output_tree_id"
      else if ep.paginationToken != ap.paginationToken then "pagination_token"
      else if ep.data.length != ap.data.length then "data.len"
      else "data"
  | .txPage _, .txPage _ => "result_status"
  | .utxoPage (.ok ep), .utxoPage (.ok ap) =>
      if ep.context != ap.context then "context"
      else if ep.outputTreeId != ap.outputTreeId then "output_tree_id"
      else if ep.paginationToken != ap.paginationToken then "pagination_token"
      else if ep.data.length != ap.data.length then "data.len"
      else "data"
  | .utxoPage _, .utxoPage _ => "result_status"
  | .sigLookup (.ok ev), .sigLookup (.ok av) =>
      if ev.context != av.context then "context"
      else if ev.outputTreeId != av.outputTreeId then "output_tree_id"
      else if ev.events.length != av.events.length then "events.len"
      else
        match (ev.events.zip av.events).find? (fun (e, a) => e != a) with
        | none => "events"
        | some (e, a) =>
            if e.wrapperEventIndex != a.wrapperEventIndex then "events[].event_index"
            else if e.transaction.eventIndex != a.transaction.eventIndex then "events[].transaction.event_index"
            else if e.transaction.ringConfig != a.transaction.ringConfig then "events[].transaction.ring_config"
            else if e.transaction.ringProgramId != a.transaction.ringProgramId then "events[].transaction.ring_program_id"
            else "events[]"
  | .sigLookup _, .sigLookup _ => "result_status"
  | _, _ => "observation"

private def mkDiv (file scenario backend : String) (lineNo stepNo : Nat)
    (op field reason expected actual : String) : Failure :=
  { kind := .divergence, file, scenario, backend, lineNo, stepNo, op, field, reason, expected, actual }

private def mkParseErr (file scenario backend : String) (lineNo stepNo : Nat)
    (reason expected actual : String) : Failure :=
  { kind := .parseError, file, scenario, backend, lineNo, stepNo,
    op := "parse", field := "schema", reason, expected, actual }

private def expectErrorKind (file scenario backend : String) (lineNo stepNo : Nat)
    (op reason : String) (expErr : QueryError) (obsOk : Bool) (obsErr : Option QueryError) :
    Except Failure Unit := do
  if obsOk then
    throw (mkDiv file scenario backend lineNo stepNo op "ok" reason s!"ok=false ({reprStr expErr})" "ok=true")
  if obsErr != some expErr then
    throw (mkDiv file scenario backend lineNo stepNo op "error_kind"
      s!"{reason}: error_kind mismatch" (reprStr expErr) (reprStr obsErr))

/-! ## Single-Trace Validation Loop -/

def validateTraceLines (file : String) (lines : List String) :
    Except Failure TraceStats := do
  let nonEmpty :=
    (lines.zipIdx.map (fun (l, idx) => (l.trimAscii.toString, idx + 1))).filter
      (fun (l, _) => !l.isEmpty)
  let mut state : IndexerState := initialState []
  let mut initialized := false
  let mut pendingCommitRequired := false
  let mut scenario := "unknown"
  let mut backend := "unknown"
  let mut stepNo : Nat := 0
  let mut queries : Nat := 0
  let mut merkleChecks : Nat := 0

  for (line, lineNo) in nonEmpty do
    let ev ← match reduceJsonLine line with
      | .ok e => pure e
      | .error err =>
          throw (mkParseErr file scenario backend lineNo stepNo
            s!"trace parse/reduction error: {err}" "valid schema v1 JSONL trace event"
            (line.take 160 |>.toString))
    if !initialized then
      match ev with
      | .init sc bk trees =>
          scenario := sc
          backend := bk
          state := initialState trees
          initialized := true
          continue
      | _ =>
          throw (mkParseErr file scenario backend lineNo stepNo
            "trace event appeared before init" "init event first"
            (line.take 160 |>.toString))
    match ev with
    | .init _ _ _ =>
        throw (mkParseErr file scenario backend lineNo stepNo
          "duplicate init event in trace" "single init event at start of trace"
          (line.take 160 |>.toString))
    | .step action actual expectOk =>
        stepNo := stepNo + 1
        let op := actionOpName action
        if isQueryAction action then
          queries := queries + 1
        -- Commit-consistent concurrency check (Finding #20)
        match action with
        | .abortBatch =>
            if pendingCommitRequired then
              throw (mkDiv file scenario backend lineNo stepNo op "pending_commit"
                "aborted batch after a concurrent read already observed its post-commit snapshot"
                "commit_batch (ok=true)" "abort_batch")
        | .commitBatch =>
            if !expectOk && pendingCommitRequired then
              throw (mkDiv file scenario backend lineNo stepNo op "pending_commit"
                "batch commit failed after a concurrent read already observed its post-commit snapshot"
                "commit_batch (ok=true)" "commit_batch (ok=false)")
        | _ => pure ()
        let expected := observeAction state action
        match photonSTS.next state action with
        | none =>
            if expectOk then
              throw (mkDiv file scenario backend lineNo stepNo op "ok"
                s!"action disabled in verified model: {describeAction action}"
                "enabled transition (next = some _)" "ok = true")
            else
              pure ()
        | some nextState =>
            if !expectOk then
              throw (mkDiv file scenario backend lineNo stepNo op "ok"
                s!"implementation rejected action that model accepts: {describeAction action}"
                "ok = true" "ok = false")
            if expected != actual then
              throw (mkDiv file scenario backend lineNo stepNo op
                (diffObservationField expected actual)
                s!"observation divergence on {describeAction action}"
                (reprStr expected) (reprStr actual))
            if action == .commitBatch then
              pendingCommitRequired := false
            state := nextState
    | .concurrentQueryByTags req actual overlapCommit =>
        stepNo := stepNo + 1
        queries := queries + 1
        let expBefore := evalQueryByTags state.committed req
        if actual == expBefore then
          pure ()
        else if overlapCommit then
          match photonSTS.next state .commitBatch with
          | some post =>
              let expAfter := evalQueryByTags post.committed req
              if actual == expAfter then
                pendingCommitRequired := true
              else
                throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_tags"
                  "snapshot" "concurrent tag query violated snapshot isolation (overlapCommit=true)"
                  s!"pre-commit: {reprStr expBefore}\n  OR post-commit: {reprStr expAfter}"
                  (reprStr actual))
          | none =>
              throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_tags"
                "snapshot" "concurrent tag query violated snapshot isolation (no committable pending batch)"
                (reprStr expBefore) (reprStr actual))
        else
          throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_tags"
            "snapshot" "concurrent tag query violated snapshot isolation (overlapCommit=false)"
            s!"pre-commit snapshot ONLY: {reprStr expBefore}" (reprStr actual))
    | .concurrentQueryBySignature sig actual overlapCommit =>
        stepNo := stepNo + 1
        queries := queries + 1
        let expBefore := evalQueryBySignature state.committed sig
        if actual == expBefore then
          pure ()
        else if overlapCommit then
          match photonSTS.next state .commitBatch with
          | some post =>
              let expAfter := evalQueryBySignature post.committed sig
              if actual == expAfter then
                pendingCommitRequired := true
              else
                throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_signature"
                  "context" "concurrent signature query violated snapshot isolation (overlapCommit=true)"
                  s!"pre-commit: {reprStr expBefore}\n  OR post-commit: {reprStr expAfter}"
                  (reprStr actual))
          | none =>
              throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_signature"
                "context" "concurrent signature query violated snapshot isolation (no committable pending batch)"
                (reprStr expBefore) (reprStr actual))
        else
          throw (mkDiv file scenario backend lineNo stepNo "concurrent_query_by_signature"
            "context" "concurrent signature query violated snapshot isolation (overlapCommit=false)"
            s!"pre-commit snapshot ONLY: {reprStr expBefore}" (reprStr actual))
    | .checkNullifierQueue obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        let op := "check_nullifier_queue"
        if obs.limit < MIN_PAGE_LIMIT || obs.limit > PAGE_LIMIT then
          expectErrorKind file scenario backend lineNo stepNo op
            "nullifier queue limit out of range" .invalidLimit obs.ok obs.errorKind
        else
          match latestContext state.committed with
          | none =>
              expectErrorKind file scenario backend lineNo stepNo op
                "nullifier queue query on empty history" .noDataIndexed obs.ok obs.errorKind
          | some ctx =>
              if obs.startSeq > MAX_I64 then
                expectErrorKind file scenario backend lineNo stepNo op
                  "nullifier queue start_seq exceeds i64::MAX" .validationError obs.ok obs.errorKind
              else
                let expElems := expectedNullifierQueue state.committed obs.tree obs.startSeq obs.limit
                if !obs.ok then
                  throw (mkDiv file scenario backend lineNo stepNo op "ok"
                    "nullifier queue query failed unexpectedly" "ok=true" s!"ok=false ({reprStr obs.errorKind})")
                if obs.contextSlot != some ctx.slot then
                  throw (mkDiv file scenario backend lineNo stepNo op "context_slot"
                    "nullifier queue context_slot mismatch" (reprStr (some ctx.slot)) (reprStr obs.contextSlot))
                if obs.elements != expElems then
                  throw (mkDiv file scenario backend lineNo stepNo op "elements"
                    "nullifier queue elements diverged from model" (reprStr expElems) (reprStr obs.elements))
    | .checkMerkleProofs obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        let op := "check_merkle_proofs"
        if !validProofLeafCount obs.leaves || !obs.leaves.all isBn254FieldElement then
          expectErrorKind file scenario backend lineNo stepNo op
            "merkle proofs invalid leaf count or out-of-field leaf" .validationError obs.ok obs.errorKind
        else
          match latestContext state.committed with
          | none =>
              expectErrorKind file scenario backend lineNo stepNo op
                "merkle proofs on empty history" .noDataIndexed obs.ok obs.errorKind
          | some ctx =>
              if !isKnownTree state.committed.knownTrees obs.tree then
                expectErrorKind file scenario backend lineNo stepNo op
                  "merkle proofs for unknown tree" .invalidPubkey obs.ok obs.errorKind
              else
                let (expMaxSlot, leafMap) := expectedStateLeafInfo state.committed obs.tree
                match resolveUniqueStateLeafIndices leafMap obs.leaves with
                | .error expErr =>
                    expectErrorKind file scenario backend lineNo stepNo op
                      "merkle proofs leaf lookup rejection (duplicate or missing)" expErr obs.ok obs.errorKind
                | .ok idxs =>
                    if !obs.ok then
                      throw (mkDiv file scenario backend lineNo stepNo op "ok"
                        "merkle proofs query failed for unique committed outputs"
                        s!"ok=true, indices={idxs}" s!"ok=false ({reprStr obs.errorKind})")
                    if obs.contextSlot != some ctx.slot then
                      throw (mkDiv file scenario backend lineNo stepNo op "context_slot"
                        "merkle proofs context_slot mismatch"
                        (reprStr (some ctx.slot)) (reprStr obs.contextSlot))
                    if obs.proofs.length != obs.leaves.length then
                      throw (mkDiv file scenario backend lineNo stepNo op "proofs.len"
                        "merkle proofs length mismatch"
                        s!"{obs.leaves.length}" s!"{obs.proofs.length}")
                    let expRootIdx := expectedStateRootHistoryIndex state.committed.blocks obs.tree
                    match obs.refRoot, obs.refRootIndex with
                    | some refR, some refRI =>
                        if refRI != expRootIdx then
                          throw (mkDiv file scenario backend lineNo stepNo op "ref_root_index"
                            "independent reference root_index disagreed with Lean dense history count"
                            s!"{expRootIdx}" s!"{refRI}")
                        if obs.refPaths.length != obs.leaves.length then
                          throw (mkDiv file scenario backend lineNo stepNo op "ref_paths.len"
                            "missing independent reference authentication paths"
                            s!"{obs.leaves.length}" s!"{obs.refPaths.length}")
                        for (p, ((expLeaf, expIdx), expPath)) in
                            obs.proofs.zip ((obs.leaves.zip idxs).zip obs.refPaths) do
                          if p.leaf != expLeaf then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].leaf"
                              "merkle proof leaf mismatch" (bytesToHex expLeaf) (bytesToHex p.leaf))
                          if p.leafIndex != expIdx then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].leaf_index"
                              "merkle proof leaf_index mismatch" s!"{expIdx}" s!"{p.leafIndex}")
                          if p.tree != obs.tree then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].tree"
                              "merkle proof tree mismatch" (bytesToHex obs.tree) (bytesToHex p.tree))
                          if p.treeKind != 1 then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].tree_kind"
                              "merkle proof tree_kind must be 1 (State)" "1" s!"{p.treeKind}")
                          if p.path.length != STATE_TREE_HEIGHT then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].path.len"
                              "merkle proof path length must equal STATE_TREE_HEIGHT"
                              s!"{STATE_TREE_HEIGHT}" s!"{p.path.length}")
                          if some p.rootSeq != expMaxSlot then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root_seq"
                              "merkle proof root_seq must equal slot-final completed slot"
                              (reprStr expMaxSlot) (reprStr p.rootSeq))
                          if p.rootIndex != expRootIdx then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root_index"
                              "merkle proof root_index must equal dense state history index"
                              s!"{expRootIdx}" s!"{p.rootIndex}")
                          if p.root != refR then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root"
                              "merkle proof root disagreed with independent synthetic Poseidon tree"
                              (bytesToHex refR) (bytesToHex p.root))
                          if p.path != expPath then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].path"
                              "merkle proof path disagreed with independent synthetic Poseidon tree"
                              s!"{expPath.map bytesToHex}" s!"{p.path.map bytesToHex}")
                    | _, _ =>
                        throw (mkParseErr file scenario backend lineNo stepNo
                          "successful check_merkle_proofs missing required independent ref_root / ref_root_index"
                          "ref_root and ref_root_index computed from synthetic source outputs" "none")
    | .checkNonInclusion obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        let op := "check_non_inclusion"
        if !validProofLeafCount obs.leaves || !obs.leaves.all isBn254FieldElement then
          expectErrorKind file scenario backend lineNo stepNo op
            "non-inclusion invalid leaf count or out-of-field leaf" .validationError obs.ok obs.errorKind
        else
          match latestContext state.committed with
          | none =>
              expectErrorKind file scenario backend lineNo stepNo op
                "non-inclusion query on empty history" .noDataIndexed obs.ok obs.errorKind
          | some ctx =>
              if !isKnownTree state.committed.knownTrees obs.tree then
                expectErrorKind file scenario backend lineNo stepNo op
                  "non-inclusion query for unknown tree" .invalidPubkey obs.ok obs.errorKind
              else if anyNullifierKnown state.committed obs.tree obs.leaves then
                expectErrorKind file scenario backend lineNo stepNo op
                  "non-inclusion query for queued/spent nullifier" .validationError obs.ok obs.errorKind
              else if !obs.leaves.all isStrictNonInclusionLeaf then
                expectErrorKind file scenario backend lineNo stepNo op
                  "non-inclusion boundary leaf (0 or p-1) has no strict exclusion range"
                  .validationError obs.ok obs.errorKind
              else
                let nst := lookupNullifierTree state.committed.nullifierTrees obs.tree
                let queuedVals := (queuedNullifiersNatForTree state.committed.blocks obs.tree).map (·.2)
                let expWitnesses := obs.leaves.mapM (fun l => queryNonInclusionFull nst queuedVals (bytesToNat l))
                match expWitnesses with
                | none =>
                    expectErrorKind file scenario backend lineNo stepNo op
                      "non-inclusion query for leaf already present in indexed nullifier tree"
                      .validationError obs.ok obs.errorKind
                | some witnesses =>
                    if !obs.ok then
                      throw (mkDiv file scenario backend lineNo stepNo op "ok"
                        "non-inclusion query failed for valid absent leaves"
                        s!"ok=true, count={obs.leaves.length}" s!"ok=false ({reprStr obs.errorKind})")
                    if obs.contextSlot != some ctx.slot then
                      throw (mkDiv file scenario backend lineNo stepNo op "context_slot"
                        "non-inclusion context_slot mismatch"
                        (reprStr (some ctx.slot)) (reprStr obs.contextSlot))
                    if obs.proofs.length != obs.leaves.length then
                      throw (mkDiv file scenario backend lineNo stepNo op "proofs.len"
                        "non-inclusion proofs length mismatch"
                        s!"{obs.leaves.length}" s!"{obs.proofs.length}")
                    let expRootIdx := expectedNullifierRootHistoryIndex nst.rootSeq
                    match obs.refRoot with
                    | none =>
                        throw (mkParseErr file scenario backend lineNo stepNo
                          "successful check_non_inclusion missing required independent ref_root"
                          "ref_root computed from independent indexed nullifier tree" "none")
                    | some refR =>
                        if obs.refPaths.length != obs.leaves.length then
                          throw (mkDiv file scenario backend lineNo stepNo op "ref_paths.len"
                            "missing independent reference non-inclusion authentication paths"
                            s!"{obs.leaves.length}" s!"{obs.refPaths.length}")
                        for (p, ((expLeaf, w), expPath)) in
                            obs.proofs.zip ((obs.leaves.zip witnesses).zip obs.refPaths) do
                          if p.leaf != expLeaf then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].leaf"
                              "non-inclusion leaf mismatch" (bytesToHex expLeaf) (bytesToHex p.leaf))
                          if p.tree != obs.tree then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].tree"
                              "non-inclusion tree mismatch" (bytesToHex obs.tree) (bytesToHex p.tree))
                          if p.treeKind != 2 then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].tree_kind"
                              "non-inclusion tree_kind must be 2 (Nullifier)" "2" s!"{p.treeKind}")
                          if p.path.length != NULLIFIER_TREE_HEIGHT then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].path.len"
                              "non-inclusion path length must equal NULLIFIER_TREE_HEIGHT"
                              s!"{NULLIFIER_TREE_HEIGHT}" s!"{p.path.length}")
                          if bytesToNat p.lowElement != w.lowValue then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].low_element"
                              "non-inclusion low_element disagreed with model indexed tree"
                              s!"{w.lowValue}" s!"{bytesToNat p.lowElement}")
                          if p.lowElementIndex != w.lowIndex then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].low_element_index"
                              "non-inclusion low_element_index disagreed with model indexed tree"
                              s!"{w.lowIndex}" s!"{p.lowElementIndex}")
                          if bytesToNat p.highElement != w.highValue then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].high_element"
                              "non-inclusion high_element disagreed with model indexed tree"
                              s!"{w.highValue}" s!"{bytesToNat p.highElement}")
                          if p.highElementIndex != w.highIndex then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].high_element_index"
                              "non-inclusion high_element_index disagreed with model indexed tree"
                              s!"{w.highIndex}" s!"{p.highElementIndex}")
                          if !(bytesLt p.lowElement p.leaf && bytesLt p.leaf p.highElement) then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].range"
                              "non-inclusion witness does not satisfy low_element < leaf < high_element"
                              "low < leaf < high"
                              s!"low={bytesToHex p.lowElement}, leaf={bytesToHex p.leaf}, high={bytesToHex p.highElement}")
                          if p.rootSeq != nst.rootSeq then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root_seq"
                              "non-inclusion root_seq disagreed with indexed nullifier tree sequence"
                              s!"{nst.rootSeq}" s!"{p.rootSeq}")
                          if p.rootIndex != expRootIdx then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root_index"
                              "non-inclusion root_index must equal root_seq % NULLIFIER_ROOT_HISTORY_CAPACITY"
                              s!"{expRootIdx}" s!"{p.rootIndex}")
                          if p.root != refR then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].root"
                              "non-inclusion root disagreed with independent synthetic Poseidon nullifier tree"
                              (bytesToHex refR) (bytesToHex p.root))
                          if p.path != expPath then
                            throw (mkDiv file scenario backend lineNo stepNo op "proofs[].path"
                              "non-inclusion path disagreed with independent synthetic Poseidon nullifier tree"
                              s!"{expPath.map bytesToHex}" s!"{p.path.map bytesToHex}")

  if !initialized then
    throw (mkParseErr file scenario backend nonEmpty.length stepNo
      "trace ended without an init event" "init event" "EOF")
  if pendingCommitRequired then
    throw (mkDiv file scenario backend nonEmpty.length stepNo "eof" "pending_commit"
      "trace ended without committing a batch whose post-commit snapshot was observed concurrently"
      "commit_batch (ok=true)" "EOF")

  return { file, scenario, backend, steps := stepNo, queries, merkleChecks }

/-! ## Structured JSON Rendering & CLI Entry Point -/

def statsToJson (s : TraceStats) : Json :=
  Json.mkObj [
    ("file", Json.str s.file),
    ("scenario", Json.str s.scenario),
    ("backend", Json.str s.backend),
    ("steps", Json.num s.steps),
    ("queries", Json.num s.queries),
    ("merkle_checks", Json.num s.merkleChecks)
  ]

def failureToJson (f : Failure) : Json :=
  Json.mkObj [
    ("status", Json.str "fail"),
    ("kind", Json.str f.kind.toStr),
    ("file", Json.str f.file),
    ("scenario", Json.str f.scenario),
    ("backend", Json.str f.backend),
    ("line", Json.num f.lineNo),
    ("step", Json.num f.stepNo),
    ("op", Json.str f.op),
    ("field", Json.str f.field),
    ("reason", Json.str f.reason),
    ("expected", Json.str f.expected),
    ("actual", Json.str f.actual)
  ]

structure CliArgs where
  files : List String := []
  failOut : Option String := none
  quiet : Bool := false
  jsonOut : Bool := false

def parseArgs : List String → Except String CliArgs
  | [] => .ok {}
  | "--quiet" :: rest => do return { (← parseArgs rest) with quiet := true }
  | "--json" :: rest => do return { (← parseArgs rest) with jsonOut := true }
  | "--fail-out" :: path :: rest => do return { (← parseArgs rest) with failOut := some path }
  | "--fail-out" :: [] => .error "--fail-out requires a path"
  | path :: rest => do
      let a ← parseArgs rest
      return { a with files := path :: a.files }

end Photon.Validator

open Photon.Validator in
def main (args : List String) : IO UInt32 := do
  let parsed ← match parseArgs args with
    | .ok a => pure a
    | .error err =>
        IO.eprintln s!"error: {err}"
        return 2
  if parsed.files.isEmpty then
    IO.eprintln "usage: photon-validator [--quiet] [--json] [--fail-out <path>] <trace.jsonl> ..."
    return 2

  let mut results : Array TraceStats := #[]
  let mut totalSteps : Nat := 0
  let mut totalQueries : Nat := 0
  let mut totalMerkle : Nat := 0

  for file in parsed.files do
    let content ← IO.FS.readFile file
    let lines := content.splitOn "\n"
    match validateTraceLines file lines with
    | .ok stats =>
        results := results.push stats
        totalSteps := totalSteps + stats.steps
        totalQueries := totalQueries + stats.queries
        totalMerkle := totalMerkle + stats.merkleChecks
        if !parsed.quiet && !parsed.jsonOut then
          IO.println s!"PASS  {stats.file} [{stats.backend}] scenario={stats.scenario} steps={stats.steps} queries={stats.queries} merkle={stats.merkleChecks}"
    | .error fail =>
        if parsed.jsonOut then
          IO.println (failureToJson fail).compress
        else
          let tag := if fail.kind == .divergence then "FAIL" else "PARSE_ERROR"
          IO.eprintln s!"{tag}  {fail.file} [{fail.backend}] scenario={fail.scenario} line={fail.lineNo} step={fail.stepNo} op={fail.op} field={fail.field}"
          IO.eprintln s!"  kind:     {fail.kind.toStr}"
          IO.eprintln s!"  reason:   {fail.reason}"
          IO.eprintln s!"  expected: {fail.expected}"
          IO.eprintln s!"  actual:   {fail.actual}"
        if let some outPath := parsed.failOut then
          let prefixLines := lines.take fail.lineNo
          IO.FS.writeFile outPath (String.intercalate "\n" prefixLines ++ "\n")
          if !parsed.jsonOut then
            IO.eprintln s!"  wrote failing trace prefix to {outPath}"
        return (if fail.kind == .divergence then 1 else 2)

  if parsed.jsonOut then
    let summary := Lean.Json.mkObj [
      ("status", Lean.Json.str "ok"),
      ("traces", Lean.Json.num results.size),
      ("steps", Lean.Json.num totalSteps),
      ("queries", Lean.Json.num totalQueries),
      ("merkle_checks", Lean.Json.num totalMerkle),
      ("results", Lean.Json.arr (results.map statsToJson))
    ]
    IO.println summary.compress
  else
    IO.println s!"OK: validated {results.size} trace(s), {totalSteps} transition(s), {totalQueries} query check(s), {totalMerkle} merkle/queue check(s)."
  return 0

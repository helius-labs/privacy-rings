import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Merkle
import Photon.Trace

/-!
# Executable Deterministic Trace Validator (`photon-validator`)

Steps the EXACT SAME `photonSTS.next` and `observeAction` definitions proved in
`Photon.Proofs` and `Photon.Properties` against real JSONL traces captured from
the Rust Photon implementation.

Usage:
  photon-validator <trace1.jsonl> [trace2.jsonl ...] [--fail-out <path>] [--quiet]

Exits 0 iff every trace validates without divergence; exits 1 on the first
divergence with a concise, actionable diagnostic and (optionally) writes the
prefix up to and including the failing line to `--fail-out`.
-/

namespace Photon.Validator

open Photon
open Photon.Trace

structure Divergence where
  file : String
  scenario : String
  backend : String
  lineNo : Nat
  stepNo : Nat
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

/-! ## Independent Phase 8 Model Expectations from `CommittedState` -/

/-- Independently compute expected queued nullifiers for `tree` from `cs`
(ordered ascending by `inputQueueSeq`, filtered by `seq >= startSeq`, up to `limit`). -/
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

/-- Independently compute the slot-final sequence (`max` slot of any output
persisted to `tree`) and expected leaf indices for `leaves`. -/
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

/-- Maximum leaves accepted by `getMerkleProofs` / `getNonInclusionProofs`
(`services/photon/src/api/method/rings/common.rs::MAX_PROOF_LEAVES`). -/
def MAX_PROOF_LEAVES : Nat := 64

/-- Maximum signed 64-bit integer (`i64::MAX`), the upper cursor bound enforced
by `get_nullifier_queue_elements` when binding `start_seq`. -/
def MAX_I64 : Nat := 9223372036854775807

/-- `p - 1` for the BN254 scalar field (`services/photon/src/common/bn254.rs`). -/
def bn254FieldMax : Hash32 :=
  [0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29,
   0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
   0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91,
   0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x00]

def zeroHash32 : Hash32 := List.replicate 32 0

def isBn254FieldElement (h : Hash32) : Bool :=
  h.length == 32 && (bytesLt h bn254FieldMax || h == bn254FieldMax)

/-- Non-inclusion leaves must lie strictly inside `(0, p - 1)`: `0` and `p - 1`
are the reserved endpoints of the zeroeth exclusion sentinel. -/
def isStrictNonInclusionLeaf (h : Hash32) : Bool :=
  h.length == 32 && bytesLt zeroHash32 h && bytesLt h bn254FieldMax

def validProofLeafCount (leaves : List Hash32) : Bool :=
  !leaves.isEmpty && leaves.length ≤ MAX_PROOF_LEAVES

/-- Independently compute whether any leaf in `leaves` is already queued/used
in `tree` according to `cs`. -/
def anyNullifierKnown (cs : CommittedState) (tree : Pubkey) (leaves : List Hash32) : Bool :=
  let known :=
    (allCommittedTxs cs).flatMap (fun tx =>
      tx.events.flatMap (fun e =>
        e.nullifiers.filterMap (fun n =>
          if n.nullifierTree == tree then some n.nullifier else none)))
  leaves.any (fun l => known.contains l)

/-! ## Compact Diff Formatting -/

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
  | .queryByTags r => s!"QueryByTags(tags={r.tags.length}, ring={r.ringFilter.isSome}, lim={r.limit}, tok={r.paginationToken.map (·.slot)}, minCtx={r.minContextSlot})"
  | .queryNextPageTags r => s!"QueryNextPageTags(tags={r.tags.length}, lim={r.limit}, tok={r.paginationToken.map (·.slot)})"
  | .resumeFromCheckpointTags r => s!"ResumeFromCheckpointTags(tags={r.tags.length}, gt={r.slotFilter.gt}, gte={r.slotFilter.gte}, lim={r.limit})"
  | .queryByNullifiers r => s!"QueryByNullifiers(nuls={r.nullifiers.length}, lim={r.limit}, tok={r.paginationToken.map (·.slot)}, minCtx={r.minContextSlot})"
  | .queryBySignature sig => s!"QueryBySignature(sig={bytesToHex (sig.take 6)}..)"
  | .queryEncryptedUtxos r => s!"QueryEncryptedUtxos(tags={r.tags.length}, ring={r.ringFilter.isSome}, lim={r.limit}, tok={r.paginationToken.map (·.slot)})"

def isQueryAction : Action → Bool
  | .queryByTags _ | .queryNextPageTags _ | .resumeFromCheckpointTags _
  | .queryByNullifiers _ | .queryBySignature _ | .queryEncryptedUtxos _ => true
  | _ => false

/-! ## Single-Trace Validation Loop -/

def validateTraceLines (file : String) (lines : List String) :
    Except Divergence TraceStats := do
  let nonEmpty :=
    (lines.zipIdx.map (fun (l, idx) => (l.trimAscii.toString, idx + 1))).filter
      (fun (l, _) => !l.isEmpty)
  let mut state : IndexerState := initialState []
  let mut initialized := false
  let mut scenario := "unknown"
  let mut backend := "unknown"
  let mut stepNo : Nat := 0
  let mut queries : Nat := 0
  let mut merkleChecks : Nat := 0

  for (line, lineNo) in nonEmpty do
    let ev ← match reduceJsonLine line with
      | .ok e => pure e
      | .error err =>
          throw {
            file := file, scenario := scenario, backend := backend,
            lineNo := lineNo, stepNo := stepNo,
            reason := s!"trace parse/reduction error: {err}",
            expected := "valid JSONL trace event",
            actual := line.take 160 |>.toString
          }
    if !initialized then
      match ev with
      | .init sc bk trees =>
          scenario := sc
          backend := bk
          state := initialState trees
          initialized := true
          continue
      | _ =>
          throw {
            file := file, scenario := scenario, backend := backend,
            lineNo := lineNo, stepNo := stepNo,
            reason := "trace event appeared before init",
            expected := "init event first",
            actual := line.take 160 |>.toString
          }
    match ev with
    | .init _ _ _ =>
        throw {
          file := file, scenario := scenario, backend := backend,
          lineNo := lineNo, stepNo := stepNo,
          reason := "duplicate init event in trace",
          expected := "single init event at start of trace",
          actual := line.take 160 |>.toString
        }
    | .step action actual expectOk =>
        stepNo := stepNo + 1
        if isQueryAction action then
          queries := queries + 1
        -- 1. Compute expected observation BEFORE transitioning (reads committed state)
        let expected := observeAction state action
        -- 2. Apply the verified transition function `photonSTS.next`
        match photonSTS.next state action with
        | none =>
            if expectOk then
              throw {
                file := file, scenario := scenario, backend := backend,
                lineNo := lineNo, stepNo := stepNo,
                reason := s!"action disabled in verified model: {describeAction action}",
                expected := "enabled transition (next = some _)",
                actual := "implementation succeeded (ok = true)"
              }
            else
              -- Both model and implementation rejected the invalid action; state unchanged.
              pure ()
        | some nextState =>
            if !expectOk then
              throw {
                file := file, scenario := scenario, backend := backend,
                lineNo := lineNo, stepNo := stepNo,
                reason := s!"implementation rejected action that model accepts: {describeAction action}",
                expected := "ok = true",
                actual := "ok = false"
              }
            -- 3. Compare expected vs actual observation
            if expected != actual then
              throw {
                file := file, scenario := scenario, backend := backend,
                lineNo := lineNo, stepNo := stepNo,
                reason := s!"observation divergence on {describeAction action}",
                expected := reprStr expected,
                actual := reprStr actual
              }
            state := nextState
    | .concurrentQueryByTags req actual overlapCommit =>
        stepNo := stepNo + 1
        queries := queries + 1
        let expBefore := evalQueryByTags state.committed req
        let allowed :=
          if overlapCommit then
            match photonSTS.next state .commitBatch with
            | some post => actual == expBefore || actual == evalQueryByTags post.committed req
            | none => actual == expBefore
          else
            actual == expBefore
        if !allowed then
          let expStr :=
            if overlapCommit then
              match photonSTS.next state .commitBatch with
              | some post => s!"pre-commit: {reprStr expBefore}\n  OR post-commit: {reprStr (evalQueryByTags post.committed req)}"
              | none => reprStr expBefore
            else
              s!"pre-commit snapshot ONLY: {reprStr expBefore}"
          throw {
            file := file, scenario := scenario, backend := backend,
            lineNo := lineNo, stepNo := stepNo,
            reason := s!"concurrent tag query violated snapshot isolation (overlapCommit={overlapCommit})",
            expected := expStr,
            actual := reprStr actual
          }
    | .concurrentQueryBySignature sig actual overlapCommit =>
        stepNo := stepNo + 1
        queries := queries + 1
        let expBefore := evalQueryBySignature state.committed sig
        let allowed :=
          if overlapCommit then
            match photonSTS.next state .commitBatch with
            | some post => actual == expBefore || actual == evalQueryBySignature post.committed sig
            | none => actual == expBefore
          else
            actual == expBefore
        if !allowed then
          let expStr :=
            if overlapCommit then
              match photonSTS.next state .commitBatch with
              | some post => s!"pre-commit: {reprStr expBefore}\n  OR post-commit: {reprStr (evalQueryBySignature post.committed sig)}"
              | none => reprStr expBefore
            else
              s!"pre-commit snapshot ONLY: {reprStr expBefore}"
          throw {
            file := file, scenario := scenario, backend := backend,
            lineNo := lineNo, stepNo := stepNo,
            reason := s!"concurrent signature query violated snapshot isolation (overlapCommit={overlapCommit})",
            expected := expStr,
            actual := reprStr actual
          }
    | .checkNullifierQueue obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        if obs.startSeq > MAX_I64 || obs.limit < MIN_PAGE_LIMIT || obs.limit > PAGE_LIMIT then
          if obs.ok then
            throw {
              file := file, scenario := scenario, backend := backend,
              lineNo := lineNo, stepNo := stepNo,
              reason := "nullifier queue query succeeded for out-of-range start_seq or limit",
              expected := "ok = false (validation_error)",
              actual := "ok = true"
            }
        else
          match latestContext state.committed with
          | none =>
              if obs.ok then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "nullifier queue query succeeded on empty history",
                  expected := "ok = false (noDataIndexed)",
                  actual := "ok = true"
                }
          | some ctx =>
              let expElems := expectedNullifierQueue state.committed obs.tree obs.startSeq obs.limit
              if !obs.ok || obs.contextSlot != some ctx.slot || obs.elements != expElems then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "nullifier queue observation diverged from model",
                  expected := s!"ok=true, ctxSlot={ctx.slot}, elements={reprStr expElems}",
                  actual := s!"ok={obs.ok}, ctxSlot={obs.contextSlot}, elements={reprStr obs.elements}"
                }
    | .checkMerkleProofs obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        if !validProofLeafCount obs.leaves || !obs.leaves.all isBn254FieldElement then
          if obs.ok then
            throw {
              file := file, scenario := scenario, backend := backend,
              lineNo := lineNo, stepNo := stepNo,
              reason := "merkle proofs succeeded for invalid leaf count or out-of-field leaf",
              expected := "ok=false (validation_error)",
              actual := "ok=true"
            }
        else
          let (expMaxSlot, leafMap) := expectedStateLeafInfo state.committed obs.tree
          let treeKnown := isKnownTree state.committed.knownTrees obs.tree
          let ctxOpt := latestContext state.committed
          let expIndices :=
            if treeKnown then
              obs.leaves.mapM (fun l =>
                (leafMap.find? (fun p => p.1 == l)).map (·.2))
            else none
          match ctxOpt, expIndices with
          | some ctx, some idxs =>
              if !obs.ok then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "merkle proofs query failed for committed outputs",
                  expected := s!"ok=true, indices={idxs}",
                  actual := "ok=false"
                }
              if obs.contextSlot != some ctx.slot then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "merkle proofs context.slot mismatch",
                  expected := s!"contextSlot={some ctx.slot}",
                  actual := s!"contextSlot={obs.contextSlot}"
                }
              if obs.proofs.length != obs.leaves.length then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "merkle proofs length mismatch",
                  expected := s!"len={obs.leaves.length}",
                  actual := s!"len={obs.proofs.length}"
                }
              -- Check every proof: verified path, matching leaf/index/tree/kind, and slot-final rootSeq!
              for (p, (expLeaf, expIdx)) in obs.proofs.zip (obs.leaves.zip idxs) do
                if !p.verified || p.leaf != expLeaf || p.leafIndex != expIdx ||
                   p.tree != obs.tree || p.treeKind != 1 || some p.rootSeq != expMaxSlot then
                  throw {
                    file := file, scenario := scenario, backend := backend,
                    lineNo := lineNo, stepNo := stepNo,
                    reason := "merkle proof item violated structural/slot-final invariant",
                    expected := s!"verified=true, leaf={bytesToHex expLeaf}, idx={expIdx}, kind=1, rootSeq={expMaxSlot}",
                    actual := reprStr p
                  }
          | _, _ =>
              if obs.ok then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "merkle proofs succeeded for unknown/unindexed leaf",
                  expected := "ok=false",
                  actual := "ok=true"
                }
    | .checkNonInclusion obs =>
        stepNo := stepNo + 1
        merkleChecks := merkleChecks + 1
        if !validProofLeafCount obs.leaves || !obs.leaves.all isStrictNonInclusionLeaf then
          if obs.ok then
            throw {
              file := file, scenario := scenario, backend := backend,
              lineNo := lineNo, stepNo := stepNo,
              reason := "non-inclusion query succeeded for invalid leaf count or out-of-range leaf (must satisfy 0 < leaf < p - 1)",
              expected := "ok=false (validation_error)",
              actual := "ok=true"
            }
        else
          let hasKnown := anyNullifierKnown state.committed obs.tree obs.leaves
          let treeKnown := isKnownTree state.committed.knownTrees obs.tree
          let ctxOpt := latestContext state.committed
          match ctxOpt with
          | none =>
              if obs.ok then
                throw {
                  file := file, scenario := scenario, backend := backend,
                  lineNo := lineNo, stepNo := stepNo,
                  reason := "non-inclusion query succeeded on empty history",
                  expected := "ok=false",
                  actual := "ok=true"
                }
          | some ctx =>
              if !treeKnown || hasKnown then
                if obs.ok then
                  throw {
                    file := file, scenario := scenario, backend := backend,
                    lineNo := lineNo, stepNo := stepNo,
                    reason := "non-inclusion query succeeded for known/queued nullifier or unknown tree",
                    expected := "ok=false (rejected)",
                    actual := "ok=true"
                  }
              else
                if !obs.ok || obs.contextSlot != some ctx.slot || obs.proofs.length != obs.leaves.length then
                  throw {
                    file := file, scenario := scenario, backend := backend,
                    lineNo := lineNo, stepNo := stepNo,
                    reason := "non-inclusion query failed for valid absent leaves",
                    expected := s!"ok=true, ctxSlot={ctx.slot}, count={obs.leaves.length}",
                    actual := s!"ok={obs.ok}, ctxSlot={obs.contextSlot}, count={obs.proofs.length}"
                  }
                for (p, expLeaf) in obs.proofs.zip obs.leaves do
                  if p.leaf != expLeaf || p.treeKind != 2 || !p.lowLtLeafLtHigh then
                    throw {
                      file := file, scenario := scenario, backend := backend,
                      lineNo := lineNo, stepNo := stepNo,
                      reason := "non-inclusion proof failed low < leaf < high or treeKind=2 check",
                      expected := s!"leaf={bytesToHex expLeaf}, kind=2, lowLtLeafLtHigh=true",
                      actual := reprStr p
                    }

  if !initialized then
    throw {
      file := file, scenario := scenario, backend := backend,
      lineNo := nonEmpty.length, stepNo := stepNo,
      reason := "trace ended without an init event",
      expected := "init event",
      actual := "EOF"
    }

  return {
    file := file, scenario := scenario, backend := backend,
    steps := stepNo, queries := queries, merkleChecks := merkleChecks
  }

/-! ## CLI Entry Point -/

structure CliArgs where
  files : List String := []
  failOut : Option String := none
  quiet : Bool := false

def parseArgs : List String → Except String CliArgs
  | [] => .ok {}
  | "--quiet" :: rest => do
      let a ← parseArgs rest
      return { a with quiet := true }
  | "--fail-out" :: path :: rest => do
      let a ← parseArgs rest
      return { a with failOut := some path }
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
    IO.eprintln "usage: photon-validator [--quiet] [--fail-out <path>] <trace.jsonl> ..."
    return 2

  let mut totalTraces : Nat := 0
  let mut totalSteps : Nat := 0
  let mut totalQueries : Nat := 0
  let mut totalMerkle : Nat := 0

  for file in parsed.files do
    let content ← IO.FS.readFile file
    let lines := content.splitOn "\n"
    match validateTraceLines file lines with
    | .ok stats =>
        totalTraces := totalTraces + 1
        totalSteps := totalSteps + stats.steps
        totalQueries := totalQueries + stats.queries
        totalMerkle := totalMerkle + stats.merkleChecks
        if !parsed.quiet then
          IO.println s!"PASS  {stats.file} [{stats.backend}] scenario={stats.scenario} steps={stats.steps} queries={stats.queries} merkle={stats.merkleChecks}"
    | .error div =>
        IO.eprintln s!"FAIL  {div.file} [{div.backend}] scenario={div.scenario} line={div.lineNo} step={div.stepNo}"
        IO.eprintln s!"  reason:   {div.reason}"
        IO.eprintln s!"  expected: {div.expected}"
        IO.eprintln s!"  actual:   {div.actual}"
        if let some outPath := parsed.failOut then
          let prefixLines := lines.take div.lineNo
          IO.FS.writeFile outPath (String.intercalate "\n" prefixLines ++ "\n")
          IO.eprintln s!"  wrote failing trace prefix to {outPath}"
        return 1

  IO.println s!"OK: validated {totalTraces} trace(s), {totalSteps} transition(s), {totalQueries} query check(s), {totalMerkle} merkle/queue check(s)."
  return 0

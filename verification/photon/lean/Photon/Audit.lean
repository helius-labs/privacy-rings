import Lean
import Lean.Util.CollectAxioms
import Photon.Properties

/-!
# Complete Machine-Checked Axiom Auditor (Finding #21)

Enumerates EVERY declared public theorem across all Photon proof modules
(including zero-axiom theorems), inspects its complete transitive axiom closure
via `Lean.collectAxioms`, enforces the strict allowlist
`{propext, Classical.choice, Quot.sound}`, and verifies that every required
public guarantee is present. Fails closed (exit 1) on any missing theorem,
empty audit, or unapproved axiom.
-/

open Lean

namespace Photon.Audit

def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

/-- Core guarantees that MUST exist in the compiled environment so an accidental
deletion or rename cannot silently pass the audit. -/
def requiredTheorems : List Name :=
  [ ``Photon.PaginationProofs.theorem1_pagination_completeness_tags
  , ``Photon.PaginationProofs.theorem1_pagination_completeness_nullifiers
  , ``Photon.PaginationProofs.theorem1_pagination_completeness_encrypted_utxos
  , ``Photon.PaginationProofs.prop19_page_strictly_ordered
  , ``Photon.PaginationProofs.prop20_page_respects_limit
  , ``Photon.PaginationProofs.prop21_no_tx_split_across_pages
  , ``Photon.PaginationProofs.prop22_consecutive_pages_disjoint
  , ``Photon.PaginationProofs.prop24_token_identifies_last_item
  , ``Photon.PaginationProofs.prop25_token_iff_more_matches
  , ``Photon.PaginationProofs.prop26_slot_filter_boundaries
  , ``Photon.PaginationProofs.prop27_noncanonical_tokens_rejected
  , ``Photon.PaginationProofs.prop28_pagination_makes_progress
  , ``Photon.CheckpointProofs.theorem2_checkpoint_safety_tags
  , ``Photon.CheckpointProofs.theorem2_checkpoint_safety_nullifiers
  , ``Photon.CheckpointProofs.theorem2_checkpoint_safety_encrypted_utxos
  , ``Photon.CheckpointProofs.theorem_concurrent_ingestion_pagination_safety
  , ``Photon.CheckpointProofs.prop30_empty_result_safe_checkpoint_advance
  , ``Photon.CheckpointProofs.prop31_capped_scan_cannot_cover_past_cap
  , ``Photon.CheckpointProofs.prop32_checkpoint_does_not_cover_new_tags
  , ``Photon.CheckpointProofs.prop33_min_context_slot_independent
  , ``Photon.CheckpointProofs.prop34_no_silent_resume_below_first_indexed_slot
  , ``Photon.CheckpointProofs.prop35_out_of_order_ingestion_breaks_pagination
  , ``Photon.HistoryProofs.prop09_returned_satisfies_criteria
  , ``Photon.HistoryProofs.prop10_complete_matching_history
  , ``Photon.HistoryProofs.prop11_multi_tag_no_duplicate
  , ``Photon.HistoryProofs.prop12_shared_tag_multi_tx_discoverable
  , ``Photon.HistoryProofs.prop13_message_vs_output_tag_semantics
  , ``Photon.HistoryProofs.prop14_sibling_events_preserved
  , ``Photon.HistoryProofs.prop15_ring_filter_selection_and_visibility
  , ``Photon.HistoryProofs.prop16_signature_lookup_agrees_with_history
  , ``Photon.HistoryProofs.prop17_nullifier_lookup_exact
  , ``Photon.HistoryProofs.prop18_encrypted_utxos_exact_outputs
  , ``Photon.IngestionProofs.theorem3_ingestion_equivalence
  , ``Photon.IngestionProofs.theorem4_snapshot_recovery_equivalence
  , ``Photon.IngestionProofs.theorem4b_interrupted_snapshot_recovery_equivalence
  , ``Photon.IngestionProofs.prop01_indexed_tx_queryable
  , ``Photon.IngestionProofs.prop02_failed_tx_not_indexed
  , ``Photon.IngestionProofs.prop03_replay_idempotent
  , ``Photon.IngestionProofs.prop04_single_vs_batch_equivalent
  , ``Photon.IngestionProofs.prop05_aborted_batch_exposes_no_partial_state
  , ``Photon.IngestionProofs.prop06_slot_advance_atomic
  , ``Photon.IngestionProofs.prop07_event_order_preserved
  , ``Photon.IngestionProofs.prop08_empty_block_advances_context_no_fabrication
  , ``Photon.IngestionProofs.prop36_pause_tree_preserves_history
  , ``Photon.MerkleProofs.propM1_state_and_nullifier_trees_separated
  , ``Photon.MerkleProofs.propM2_merkle_inclusion_proof_roundtrip
  , ``Photon.MerkleProofs.propM3_merkle_leaf_update_locality
  , ``Photon.MerkleProofs.propM4_slot_final_root_seq
  , ``Photon.MerkleProofs.propM5_indexed_nullifier_tree_soundness
  , ``Photon.MerkleProofs.propM6_nullifier_gap_fails_closed
  , ``Photon.MerkleProofs.propM7_nullifier_cascade_equivalence
  , ``Photon.Reachability.reachable_committedStateWF
  , ``Photon.Reachability.reachable_uniqueSigs
  , ``Photon.Reachability.reachable_nullifierTreesWF
  , ``Photon.Properties.witness_end_to_end_sync
  , ``Photon.Properties.witness_batch_and_snapshot_equivalence
  , ``Photon.Properties.witness_indexed_nullifier_tree
  ]

def isPublicAuditedTheorem (name : Name) (info : ConstantInfo) : Bool :=
  match info with
  | .thmInfo _ =>
      if isPrivateName name then false
      else
        let s := name.toString
        s.startsWith "Photon." &&
        !(s.startsWith "Photon.Audit.") &&
        (s.splitOn "._").length == 1 &&
        !(s.endsWith ".eq_def") &&
        !(s.endsWith ".eq_1") &&
        !(s.endsWith ".eq_2")
  | _ => false

private instance : MonadEnv (ReaderM Environment) where
  getEnv := read
  modifyEnv _ := pure ()

def collectAxiomsFor (env : Environment) (decl : Name) : Array Name :=
  ((Lean.collectAxioms decl : ReaderM Environment (Array Name)).run env)

def runAudit : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `Photon.Properties }] {}
  let mut audited : Array (Name × Array Name) := #[]
  let mut violations : Array String := #[]
  let mut zeroAxiomCount : Nat := 0

  -- 1. Check every required theorem exists and is a theorem.
  for req in requiredTheorems do
    match env.find? req with
    | some (.thmInfo _) => pure ()
    | _ => violations := violations.push s!"missing required theorem: {req}"

  -- 2. Enumerate EVERY public theorem across all audited modules (including zero-axiom ones).
  let allTheorems : Array Name :=
    env.constants.fold (init := #[]) fun acc name info =>
      if isPublicAuditedTheorem name info then acc.push name else acc
  for name in allTheorems do
    let axs := collectAxiomsFor env name
    if axs.isEmpty then
      zeroAxiomCount := zeroAxiomCount + 1
    for ax in axs do
      if !allowedAxioms.contains ax then
        violations := violations.push s!"{name} uses disallowed axiom: {ax}"
    audited := audited.push (name, axs)

  if audited.isEmpty then
    violations := violations.push "audit enumerated zero theorems"
  if audited.size < requiredTheorems.length then
    violations := violations.push s!"audited only {audited.size} theorems, fewer than required {requiredTheorems.length}"

  let sorted := audited.qsort (fun a b => a.1.toString < b.1.toString)
  let mut allAxioms : List Name := []
  for (_, axs) in sorted do
    for ax in axs do
      if !allAxioms.contains ax then
        allAxioms := ax :: allAxioms
  let axNames := (allAxioms.map (·.toString)).mergeSort (· < ·)

  if violations.isEmpty then
    IO.println s!"AUDIT PASS: theorems={sorted.size} required={requiredTheorems.length} zero_axiom={zeroAxiomCount} axioms=[{String.intercalate ", " axNames}]"
    return 0
  else
    IO.eprintln s!"AUDIT FAIL: {violations.size} violation(s)"
    for v in violations do
      IO.eprintln s!"  - {v}"
    return 1

end Photon.Audit

def main : IO UInt32 := Photon.Audit.runAudit

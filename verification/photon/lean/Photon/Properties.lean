import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Checkpoint
import Photon.Merkle
import Photon.Order
import Photon.Reachability
import Photon.PaginationProofs
import Photon.CheckpointProofs
import Photon.HistoryProofs
import Photon.IngestionProofs
import Photon.MerkleProofs

/-!
# Public Guarantee Barrel & Nontrivial Witnesses

Re-exports the modular theorem suites (`PaginationProofs`, `CheckpointProofs`,
`HistoryProofs`, `IngestionProofs`, `MerkleProofs`) and provides concrete
nontrivial witnesses proving that the preconditions of every end-to-end theorem
are simultaneously satisfiable.
-/

namespace Photon.Properties

open Photon
open Photon.Order
open Photon.Reachability
open Photon.PaginationProofs
open Photon.CheckpointProofs
open Photon.HistoryProofs
open Photon.IngestionProofs
open Photon.MerkleProofs

private def sampleTree : TreeMeta := { pubkey := [1], treeId := 1, paused := false }
private def tagA : Hash32 := [10]
private def tagB : Hash32 := [20]
private def sig1 : Sig := [1]
private def sig2 : Sig := [2]
private def sig3 : Sig := [3]

private def mkSimpleTx (sig : Sig) (tag : Hash32) (leafIdx : Nat) : SourceTx :=
  { signature := sig, failed := false
    events := [{
      eventIndex := 0, ringConfig := none, sourceInstructionTag := 1
      outputTree := sampleTree.pubkey, firstOutputLeafIndex := leafIdx
      txViewingPk := none, salt := none, proofless := false
      outputs := [{ outputIndex := 0, outputTree := sampleTree.pubkey, leafIndex := leafIdx,
                    viewTag := tag, utxoHash := [leafIdx.toUInt8], payload := [9] }]
      messages := [], nullifiers := [] }]
    ringRegistrations := [], nullifierBatches := [] }

private def mkBlock (slot : Slot) (txs : List SourceTx) : SourceBlock :=
  { slot := slot, parentSlot := slot - 1, blockTime := Int.ofNat slot, transactions := txs }

/-- Nontrivial witness for evaluator-coupled Theorem 1, request-response
Theorem 2 (`walletTwoPhaseTagSync`), and Concurrent-Ingestion Pagination Safety
(`walletConcurrentSplitTagScan`) over a concrete reachable 3-block history with
multi-page splitting (`limit = 1`). -/
theorem witness_end_to_end_sync :
    ∃ (s₁ : IndexerState) (cs₂ : CommittedState) (ctx₁ : Context) (req₁ : TagsQuery),
      Reachable photonSTS s₁ ∧
      committedStateWF cs₂ = true ∧
      latestContext s₁.committed = some ctx₁ ∧
      AppendOnlyExtension s₁.committed cs₂ ∧
      (canonicalByTags s₁.committed [tagA] none {}).length = 2 ∧
      (canonicalByTags cs₂ [tagA] none {}).length = 3 ∧
      collectPagesByTags s₁.committed req₁ = .ok (canonicalByTags s₁.committed [tagA] none {}) ∧
      walletTwoPhaseTagSync s₁.committed cs₂ req₁ = .ok (canonicalByTags cs₂ [tagA] none {}) ∧
      walletConcurrentSplitTagScan s₁.committed cs₂ req₁ = .ok (canonicalByTags cs₂ [tagA] none {}) := by
  let s0 : IndexerState := initialState [sampleTree]
  let b1 := mkBlock 10 [mkSimpleTx sig2 tagA 0, mkSimpleTx sig1 tagA 1]
  let b2 := mkBlock 15 []
  let b3 := mkBlock 20 [mkSimpleTx sig3 tagA 2]
  have h0 : Reachable photonSTS s0 := Reachable.initial ⟨rfl, rfl, rfl⟩
  let s1 : IndexerState :=
    { committed := { knownTrees := [sampleTree],
                     blocks := [projectBlock [sampleTree] b1, projectBlock [sampleTree] b2] }
      pending := none }
  have hstep1 : photonSTS.next s0 (.indexBatch [b1, b2]) = some s1 := by
    change photonNext s0 (.indexBatch [b1, b2]) = some s1
    decide
  have hr1 : Reachable photonSTS s1 := Reachable.step h0 hstep1
  let cs2 : CommittedState :=
    { knownTrees := [sampleTree]
      blocks := [projectBlock [sampleTree] b1, projectBlock [sampleTree] b2, projectBlock [sampleTree] b3] }
  have hwf2 : committedStateWF cs2 = true := by decide
  have hctx1 : latestContext s1.committed = some { slot := 15, blockTime := 15 } := by decide
  have hext : AppendOnlyExtension s1.committed cs2 := by
    refine ⟨rfl, [projectBlock [sampleTree] b3], rfl, ?_, ?_⟩
    · intro x hx y hy
      simp [s1] at hx hy
      rcases hx with rfl | rfl <;> subst hy <;> decide
    · intro tx _ e _
      have h1 : s1.committed.blocks.flatMap (·.ringRegistrations) = [] := by decide
      have h2 : cs2.blocks.flatMap (·.ringRegistrations) = [] := by decide
      cases e.ringConfig with
      | none => rfl
      | some cfg => simp [resolveRingProgramId, h1, h2]
  let req₁ : TagsQuery := { tags := [tagA], ringFilter := none, slotFilter := {}, limit := 1 }
  have hval : validateTagsRequest req₁ = none := by decide
  have hchk : checkContextAndResume s1.committed req₁.minContextSlot none req₁.slotFilter =
      .ok { slot := 15, blockTime := 15 } := by decide
  have ht1 := (theorem1_pagination_completeness_tags s1 hr1 { slot := 15, blockTime := 15 } hctx1 req₁ rfl rfl hval hchk).1
  have ht2 := theorem2_checkpoint_safety_tags s1 hr1 cs2 hwf2 { slot := 15, blockTime := 15 } hctx1 hext req₁ rfl rfl rfl rfl hval
  have hconc := theorem_concurrent_ingestion_pagination_safety s1 hr1 cs2 hwf2 { slot := 15, blockTime := 15 } hctx1 hext req₁ rfl rfl rfl rfl hval (by decide)
  exact ⟨s1, cs2, { slot := 15, blockTime := 15 }, req₁, hr1, hwf2, hctx1, hext,
    by decide, by decide, ht1, ht2, hconc⟩

/-- Nontrivial witness for Theorem 3 (Batch Partition Equivalence), Theorem 4
(Clean Snapshot Recovery), and Theorem 4b (Interrupted Snapshot Recovery). -/
theorem witness_batch_and_snapshot_equivalence :
    let cs0 : CommittedState := { knownTrees := [sampleTree], blocks := [] }
    let noiseTx : SourceTx :=
      { signature := [99], failed := false, events := [], ringRegistrations := [], nullifierBatches := [] }
    let b1 := mkBlock 10 [noiseTx, mkSimpleTx sig1 tagA 0]
    let b2 := mkBlock 12 [mkSimpleTx sig2 tagA 1]
    let b3 := mkBlock 20 [noiseTx, mkSimpleTx sig3 tagB 2]
    ([[b1], [b2], [b3]].foldlM ingestBatch cs0) = ([[b1, b2], [b3]].foldlM ingestBatch cs0) ∧
    ingestBatch cs0 ([b1, b2] ++ [b3]) =
      ((ingestBatch cs0 ([b1, b2].map trimBlockForSnapshot)).bind (fun m => ingestBatch m [b3])) ∧
    (∃ csLive csPartial csRecovered,
      ingestBatch cs0 ([b1] ++ [b2] ++ [b3]) = some csLive ∧
      ingestBatch cs0 ([b1].map trimBlockForSnapshot) = some csPartial ∧
      ((ingestBatch csPartial (([b1] ++ [b2]).map trimBlockForSnapshot)).bind (fun s => ingestBatch s [b3])) = some csRecovered ∧
      csLive = csRecovered) := by
  let cs0 : CommittedState := { knownTrees := [sampleTree], blocks := [] }
  let noiseTx : SourceTx :=
    { signature := [99], failed := false, events := [], ringRegistrations := [], nullifierBatches := [] }
  let b1 := mkBlock 10 [noiseTx, mkSimpleTx sig1 tagA 0]
  let b2 := mkBlock 12 [mkSimpleTx sig2 tagA 1]
  let b3 := mkBlock 20 [noiseTx, mkSimpleTx sig3 tagB 2]
  refine ⟨batch_partition_equivalence cs0 [[b1], [b2], [b3]] [[b1, b2], [b3]] rfl,
          snapshot_recovery_equivalence cs0 [b1, b2] [b3], ?_⟩
  cases hLive : ingestBatch cs0 ([b1] ++ [b2] ++ [b3]) with
  | none => exfalso; revert hLive; decide
  | some csLive =>
      cases hPart : ingestBatch cs0 ([b1].map trimBlockForSnapshot) with
      | none => exfalso; revert hPart; decide
      | some csPartial =>
          have hPart_eq : csPartial = (ingestBatch cs0 ([b1].map trimBlockForSnapshot)).getD cs0 := by rw [hPart]; rfl
          cases hRec : ((ingestBatch csPartial (([b1] ++ [b2]).map trimBlockForSnapshot)).bind (fun s => ingestBatch s [b3])) with
          | none => exfalso; rw [hPart_eq] at hRec; revert hRec; decide
          | some csRecovered =>
              have hwf0 : committedStateWF cs0 = true := by decide
              have heq := (theorem4b_interrupted_snapshot_recovery_equivalence cs0 hwf0 [b1] [b2] [b3]
                csLive csPartial csRecovered hLive hPart hRec .abortBatch).1
              exact ⟨csLive, csPartial, csRecovered, rfl, rfl, hRec, heq⟩

/-- Nontrivial witness for strengthened `IndexedTreeWF`, full `ExclusionWitness`,
successor-link reachability (`walkValues`), and multi-sequence M7 cascade equivalence. -/
theorem witness_indexed_nullifier_tree :
    ∃ st' stMid stSeq stCasc,
      (IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2 = some st' ∧
      IndexedTreeWF st' ∧
      st'.walkValues 10 0 = [0, 17, 42, 100, 500] ∧
      queryNonInclusionFull st' [250] 250 = none ∧
      queryNonInclusionFull st' [250] 42 = none ∧
      queryNonInclusionFull st' [250] 50 = some { lowValue := 42, lowIndex := 1, highValue := 100, highIndex := 4 } ∧
      (IndexedTreeState.init 1000).applyBatchEvent [(1, 42), (2, 17), (3, 500), (4, 100)] 1 2 1 1 = some stMid ∧
      stMid.applyBatchEvent [(1, 42), (2, 17), (3, 500), (4, 100)] stMid.nextLeaf 2 1 2 = some stSeq ∧
      (IndexedTreeState.init 1000).applyBatchEvent [(1, 42), (2, 17), (3, 500), (4, 100)] 1 2 2 2 = some stCasc ∧
      stSeq.linksEq stCasc ∧
      stSeq.rootSeq = stCasc.rootSeq := by
  let queue : List (Nat × Nat) := [(1, 42), (2, 17), (3, 500), (4, 100)]
  cases h : (IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2 with
  | none => exfalso; revert h; decide
  | some st' =>
      cases h1 : (IndexedTreeState.init 1000).applyBatchEvent queue 1 2 1 1 with
      | none => exfalso; revert h1; decide
      | some stMid =>
          have hMid_eq : stMid = ((IndexedTreeState.init 1000).applyBatchEvent queue 1 2 1 1).getD (IndexedTreeState.init 1000) := by
            rw [h1]; rfl
          cases h2 : stMid.applyBatchEvent queue stMid.nextLeaf 2 1 2 with
          | none => exfalso; rw [hMid_eq] at h2; revert h2; decide
          | some stSeq =>
              cases hc : (IndexedTreeState.init 1000).applyBatchEvent queue 1 2 2 2 with
              | none => exfalso; revert hc; decide
              | some stCasc =>
                  have hwf := indexed_tree_insertMany_preserves_wf (indexed_tree_init_wf 1000 (by omega)) h
                  have hst : st' = ((IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2).getD (IndexedTreeState.init 1000) := by
                    rw [h]; rfl
                  have hwalk : st'.walkValues 10 0 = [0, 17, 42, 100, 500] := by rw [hst]; decide
                  have hq1 : queryNonInclusionFull st' [250] 250 = none :=
                    (indexed_tree_non_inclusion_full_sound hwf [250] 250).1 (Or.inl (by decide))
                  have hq2 : queryNonInclusionFull st' [250] 42 = none := by rw [hst]; decide
                  have hq3 : queryNonInclusionFull st' [250] 50 =
                      some { lowValue := 42, lowIndex := 1, highValue := 100, highIndex := 4 } := by
                    rw [hst]; decide
                  have hm7 := propM7_nullifier_cascade_equivalence
                    (IndexedTreeState.init 1000) queue 2 1 2 (by omega) stMid stSeq stCasc h1 h2 hc
                  exact ⟨st', stMid, stSeq, stCasc, rfl, hwf, hwalk, hq1, hq2, hq3,
                    rfl, h2, rfl, hm7.1, hm7.2⟩

end Photon.Properties

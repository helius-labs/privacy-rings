import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Checkpoint
import Photon.Order
import Photon.Reachability
import Photon.PaginationProofs

/-!
# Checkpoint Safety, Concurrent-Ingestion Pagination & Counterexamples

Proves **End-to-End Theorem 2** directly over the real wallet request-response
loops (`walletTwoPhaseTagSync`, `walletTwoPhaseNullifierSync`,
`walletTwoPhaseEncryptedUtxoSync`) and **Concurrent-Ingestion Pagination Safety**
over `walletConcurrentSplitTagScan` (Finding #2).

Permitted metadata changes: `AppendOnlyExtension cs₁ cs₂` requires
`cs₁.knownTrees = cs₂.knownTrees` and invariant `resolveRingProgramId` on
already-committed transactions; `pauseTree` separately preserves `lookupTreeId`
(proved in `IngestionProofs.prop36_pause_tree_preserves_history`).
-/

namespace Photon.CheckpointProofs

open Photon
open Photon.Order
open Photon.Reachability
open Photon.PaginationProofs

private theorem checkContextAndResume_unbounded
    {cs : CommittedState} {ctx : Context}
    (hctx : latestContext cs = some ctx) :
    checkContextAndResume cs none none {} = .ok ctx := by
  simp [checkContextAndResume, hctx, contextFloor, SlotFilter.floor, optMax,
    resumeRequiredSlot, upperBoundExceedsI64]

private theorem checkContextAndResume_afterSlot
    {cs₁ cs₂ : CommittedState} {ctx₁ ctx₂ : Context} {first₁ : Slot}
    (hwf₁ : committedStateWF cs₁ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hfirst₁ : firstIndexedSlot cs₁ = some first₁)
    (hfirst₂ : firstIndexedSlot cs₂ = firstIndexedSlot cs₁)
    (hctx₂ : latestContext cs₂ = some ctx₂)
    (hle : ctx₁.slot ≤ ctx₂.slot) :
    checkContextAndResume cs₂ none none (SlotFilter.afterSlot ctx₁.slot) = .ok ctx₂ := by
  have hfirst_le_ctx1 : first₁ ≤ ctx₁.slot := by
    cases hb : cs₁.blocks with
    | nil => simp [latestContext, hb] at hctx₁
    | cons b0 rest =>
        have hmem0 : b0 ∈ cs₁.blocks := by rw [hb]; simp
        have hslot0 : first₁ = b0.slot := by simp [firstIndexedSlot, hb] at hfirst₁; exact hfirst₁.symm
        rw [hslot0]; exact all_blocks_le_latestContext hwf₁ hctx₁ b0 hmem0
  unfold checkContextAndResume
  rw [hctx₂, hfirst₂, hfirst₁]
  have hcf : contextFloor none none (SlotFilter.afterSlot ctx₁.slot) = some ctx₁.slot := by
    simp [contextFloor, SlotFilter.afterSlot, SlotFilter.floor, optMax]
  have hres : resumeRequiredSlot none (SlotFilter.afterSlot ctx₁.slot) = some (ctx₁.slot + 1) := by
    simp [resumeRequiredSlot, SlotFilter.afterSlot, SlotFilter.floor, optMax]
  have hnotlt : ¬(ctx₂.slot < ctx₁.slot) := Nat.not_lt_of_ge hle
  have hge : ctx₁.slot + 1 ≥ first₁ := Nat.le_trans hfirst_le_ctx1 (Nat.le_succ _)
  have hup : upperBoundExceedsI64 (SlotFilter.afterSlot ctx₁.slot) = false := by
    simp [upperBoundExceedsI64, SlotFilter.afterSlot]
  rw [hcf]; simp only [hnotlt, ↓reduceIte]; rw [hres]; simp [hge, hup]

/-- **End-to-End Theorem 2 (Checkpoint Safety — Tags)**:
Running the actual two-phase wallet protocol (`walletTwoPhaseTagSync`, calling
`evalQueryByTags` on every page, extracting `lastCtx₁.slot` from Phase 1's final
response, and resuming with `afterSlot lastCtx₁.slot` on `cs₂`) succeeds with
`.ok (canonicalByTags cs₂ req₁.tags req₁.ringFilter {})`. -/
theorem theorem2_checkpoint_safety_tags
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (req₁ : TagsQuery)
    (hsf : req₁.slotFilter = {})
    (hmin : req₁.minContextSlot = none)
    (hraw : req₁.rawPaginationToken = none) (htok : req₁.paginationToken = none)
    (hval : validateTagsRequest req₁ = none) :
    walletTwoPhaseTagSync s₁.committed cs₂ req₁ =
      .ok (canonicalByTags cs₂ req₁.tags req₁.ringFilter {}) := by
  have hwf₁ := reachable_committedStateWF hr₁
  have hreq0 : { req₁ with paginationToken := none, rawPaginationToken := none } = req₁ := by
    cases req₁; simp_all
  have hval0 : validateTagsRequest { req₁ with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have hchk₁ : checkContextAndResume s₁.committed req₁.minContextSlot none req₁.slotFilter = .ok ctx₁ := by
    rw [hmin, hsf]; exact checkContextAndResume_unbounded hctx₁
  have hp1 := collectPagesByTagsWithCtx_eq_remaining hwf₁ hctx₁ hval0 none hchk₁
  rcases appendOnly_preserves_first_and_advances_latest hwf₂ hctx₁ hext with ⟨hfirst₂, ctx₂, hctx₂, hle⟩
  have hfirst₁ : ∃ f, firstIndexedSlot s₁.committed = some f := by
    cases hb : s₁.committed.blocks with
    | nil => simp [latestContext, hb] at hctx₁
    | cons b0 _ => exact ⟨b0.slot, by simp [firstIndexedSlot, hb]⟩
  rcases hfirst₁ with ⟨first₁, hfirst₁⟩
  let req₂ : TagsQuery :=
    { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                paginationToken := none, rawPaginationToken := none, minContextSlot := none }
  have hval₂ : validateTagsRequest { req₂ with paginationToken := none, rawPaginationToken := none } = none := by
    simpa [req₂, validateTagsRequest, resolveRequestToken] using hval0
  have hchk₂ : checkContextAndResume cs₂ req₂.minContextSlot none req₂.slotFilter = .ok ctx₂ :=
    checkContextAndResume_afterSlot hwf₁ hctx₁ hfirst₁ hfirst₂ hctx₂ hle
  have hp2 := collectPagesByTagsWithCtx_eq_remaining hwf₂ hctx₂ hval₂ none hchk₂
  unfold walletTwoPhaseTagSync
  rw [hp1]
  dsimp only
  rw [show collectPagesByTagsWithCtx cs₂
        { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                    paginationToken := none, rawPaginationToken := none, minContextSlot := none } none =
      .ok (remainingAfter txEventsPos (canonicalByTags cs₂ req₁.tags req₁.ringFilter (SlotFilter.afterSlot ctx₁.slot)) none, ctx₂) from hp2]
  simp only [remainingAfter, hsf]
  rw [canonicalByTags_append_split hwf₁ hwf₂ hctx₁ hext req₁.tags req₁.ringFilter]

/-- **End-to-End Theorem 2 (Checkpoint Safety — Nullifiers)**. -/
theorem theorem2_checkpoint_safety_nullifiers
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (req₁ : NullifiersQuery)
    (hsf : req₁.slotFilter = {})
    (hmin : req₁.minContextSlot = none)
    (hraw : req₁.rawPaginationToken = none) (htok : req₁.paginationToken = none)
    (hval : validateNullifiersRequest req₁ = none) :
    walletTwoPhaseNullifierSync s₁.committed cs₂ req₁ =
      .ok (canonicalByNullifiers cs₂ req₁.nullifiers {}) := by
  have hwf₁ := reachable_committedStateWF hr₁
  have hreq0 : { req₁ with paginationToken := none, rawPaginationToken := none } = req₁ := by
    cases req₁; simp_all
  have hval0 : validateNullifiersRequest { req₁ with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have hchk₁ : checkContextAndResume s₁.committed req₁.minContextSlot none req₁.slotFilter = .ok ctx₁ := by
    rw [hmin, hsf]; exact checkContextAndResume_unbounded hctx₁
  have hp1 := collectPagesByNullifiersWithCtx_eq_remaining hwf₁ hctx₁ hval0 none hchk₁
  rcases appendOnly_preserves_first_and_advances_latest hwf₂ hctx₁ hext with ⟨hfirst₂, ctx₂, hctx₂, hle⟩
  have hfirst₁ : ∃ f, firstIndexedSlot s₁.committed = some f := by
    cases hb : s₁.committed.blocks with
    | nil => simp [latestContext, hb] at hctx₁
    | cons b0 _ => exact ⟨b0.slot, by simp [firstIndexedSlot, hb]⟩
  rcases hfirst₁ with ⟨first₁, hfirst₁⟩
  let req₂ : NullifiersQuery :=
    { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                paginationToken := none, rawPaginationToken := none, minContextSlot := none }
  have hval₂ : validateNullifiersRequest { req₂ with paginationToken := none, rawPaginationToken := none } = none := by
    simpa [req₂, validateNullifiersRequest, resolveRequestToken] using hval0
  have hchk₂ : checkContextAndResume cs₂ req₂.minContextSlot none req₂.slotFilter = .ok ctx₂ :=
    checkContextAndResume_afterSlot hwf₁ hctx₁ hfirst₁ hfirst₂ hctx₂ hle
  have hp2 := collectPagesByNullifiersWithCtx_eq_remaining hwf₂ hctx₂ hval₂ none hchk₂
  unfold walletTwoPhaseNullifierSync
  rw [hp1]
  dsimp only
  rw [show collectPagesByNullifiersWithCtx cs₂
        { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                    paginationToken := none, rawPaginationToken := none, minContextSlot := none } none =
      .ok (remainingAfter txEventsPos (canonicalByNullifiers cs₂ req₁.nullifiers (SlotFilter.afterSlot ctx₁.slot)) none, ctx₂) from hp2]
  simp only [remainingAfter, hsf]
  rw [canonicalByNullifiers_append_split hwf₁ hwf₂ hctx₁ hext req₁.nullifiers]

/-- **End-to-End Theorem 2 (Checkpoint Safety — Encrypted UTXOs)**. -/
theorem theorem2_checkpoint_safety_encrypted_utxos
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (req₁ : TagsQuery)
    (hsf : req₁.slotFilter = {})
    (hmin : req₁.minContextSlot = none)
    (hraw : req₁.rawPaginationToken = none) (htok : req₁.paginationToken = none)
    (hval : validateTagsRequest req₁ = none) :
    walletTwoPhaseEncryptedUtxoSync s₁.committed cs₂ req₁ =
      .ok (canonicalEncryptedUtxos cs₂ req₁.tags req₁.ringFilter {}) := by
  have hwf₁ := reachable_committedStateWF hr₁
  have hreq0 : { req₁ with paginationToken := none, rawPaginationToken := none } = req₁ := by
    cases req₁; simp_all
  have hval0 : validateTagsRequest { req₁ with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have hchk₁ : checkContextAndResume s₁.committed req₁.minContextSlot none req₁.slotFilter = .ok ctx₁ := by
    rw [hmin, hsf]; exact checkContextAndResume_unbounded hctx₁
  have hp1 := collectPagesEncryptedUtxosWithCtx_eq_remaining hwf₁ hctx₁ hval0 none hchk₁
  rcases appendOnly_preserves_first_and_advances_latest hwf₂ hctx₁ hext with ⟨hfirst₂, ctx₂, hctx₂, hle⟩
  have hfirst₁ : ∃ f, firstIndexedSlot s₁.committed = some f := by
    cases hb : s₁.committed.blocks with
    | nil => simp [latestContext, hb] at hctx₁
    | cons b0 _ => exact ⟨b0.slot, by simp [firstIndexedSlot, hb]⟩
  rcases hfirst₁ with ⟨first₁, hfirst₁⟩
  let req₂ : TagsQuery :=
    { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                paginationToken := none, rawPaginationToken := none, minContextSlot := none }
  have hval₂ : validateTagsRequest { req₂ with paginationToken := none, rawPaginationToken := none } = none := by
    simpa [req₂, validateTagsRequest, resolveRequestToken] using hval0
  have hchk₂ : checkContextAndResume cs₂ req₂.minContextSlot none req₂.slotFilter = .ok ctx₂ :=
    checkContextAndResume_afterSlot hwf₁ hctx₁ hfirst₁ hfirst₂ hctx₂ hle
  have hp2 := collectPagesEncryptedUtxosWithCtx_eq_remaining hwf₂ hctx₂ hval₂ none hchk₂
  unfold walletTwoPhaseEncryptedUtxoSync
  rw [hp1]
  dsimp only
  rw [show collectPagesEncryptedUtxosWithCtx cs₂
        { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                    paginationToken := none, rawPaginationToken := none, minContextSlot := none } none =
      .ok (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs₂ req₁.tags req₁.ringFilter (SlotFilter.afterSlot ctx₁.slot)) none, ctx₂) from hp2]
  simp only [remainingAfter, hsf]
  rw [canonicalEncryptedUtxos_append_split hwf₁ hwf₂ hctx₁ hext req₁.tags req₁.ringFilter]

/-- **Concurrent-Ingestion Pagination Safety**:
Executing Page 1 via `evalQueryByTags` on `s₁` and continuing via
`collectPagesByTagsWithCtx` on an append-only extension `cs₂` from the returned
continuation token produces `.ok (canonicalByTags cs₂ ... {})` with no skipped
or duplicate transactions. -/
theorem theorem_concurrent_ingestion_pagination_safety
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (req₁ : TagsQuery)
    (hsf : req₁.slotFilter = {})
    (hmin : req₁.minContextSlot = none)
    (hraw : req₁.rawPaginationToken = none) (htok : req₁.paginationToken = none)
    (hval : validateTagsRequest req₁ = none)
    (hmore : (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).length > req₁.limit) :
    walletConcurrentSplitTagScan s₁.committed cs₂ req₁ =
      .ok (canonicalByTags cs₂ req₁.tags req₁.ringFilter {}) := by
  have hwf₁ := reachable_committedStateWF hr₁
  have hlim : 0 < req₁.limit := validateTagsRequest_limit_pos hval
  have hsplit := canonicalByTags_append_split hwf₁ hwf₂ hctx₁ hext req₁.tags req₁.ringFilter
  have hsorted1 := canonicalByTags_strictlySorted hwf₁ req₁.tags req₁.ringFilter {}
  have hreq0 : { req₁ with paginationToken := none, rawPaginationToken := none } = req₁ := by
    cases req₁; simp_all
  have hval0 : validateTagsRequest { req₁ with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have hchk₁ : checkContextAndResume s₁.committed req₁.minContextSlot none req₁.slotFilter = .ok ctx₁ := by
    rw [hmin, hsf]; exact checkContextAndResume_unbounded hctx₁
  rcases appendOnly_preserves_first_and_advances_latest hwf₂ hctx₁ hext with ⟨hfirst₂, ctx₂, hctx₂, hle⟩
  have hfirst₁ : ∃ f, firstIndexedSlot s₁.committed = some f := by
    cases hb : s₁.committed.blocks with
    | nil => simp [latestContext, hb] at hctx₁
    | cons b0 _ => exact ⟨b0.slot, by simp [firstIndexedSlot, hb]⟩
  rcases hfirst₁ with ⟨first₁, hfirst₁⟩
  unfold walletConcurrentSplitTagScan
  have hp1_eval : evalQueryByTags s₁.committed { req₁ with paginationToken := none, rawPaginationToken := none } =
      .ok { context := ctx₁
            outputTreeId := newestUnpausedTreeId s₁.committed.knownTrees
            data := (paginate txEventsPos (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}) none req₁.limit).1
            paginationToken := (paginate txEventsPos (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}) none req₁.limit).2 } := by
    unfold evalQueryByTags
    rw [hval0]; dsimp only
    have heff : effectiveTagsToken { req₁ with paginationToken := none, rawPaginationToken := none } = none := rfl
    rw [heff, hchk₁, hsf]
  rw [hp1_eval]
  dsimp only [paginate, remainingAfter]
  have htake_ne : (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).take req₁.limit ≠ [] := by
    intro hnil
    have hl : ((canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).take req₁.limit).length = 0 := by
      rw [hnil]; rfl
    rw [List.length_take] at hl; omega
  cases hgl : ((canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).take req₁.limit).getLast? with
  | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
  | some last =>
      simp only [hmore, ↓reduceIte, Option.map_some]
      have hlast_in_h1 : last ∈ canonicalByTags s₁.committed req₁.tags req₁.ringFilter {} :=
        List.mem_of_mem_take (List.mem_of_getLast? hgl)
      have hlast_bounds : first₁ ≤ last.slot ∧ last.slot ≤ ctx₁.slot := by
        rcases List.mem_filterMap.mp hlast_in_h1 with ⟨tx, htx, hsome⟩
        rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
        have hvslot : last.slot = tx.slot := by
          split at hsome
          · cases hsome
          · split at hsome
            · cases hsome; rfl
            · cases hsome
        rw [hvslot, tx_slot_eq_block_slot hwf₁ hb htxb]
        exact ⟨firstIndexedSlot_le_all_blocks hwf₁ hfirst₁ b hb, all_blocks_le_latestContext hwf₁ hctx₁ b hb⟩
      have hchk₂ : checkContextAndResume cs₂ none (some (txEventsPos last)) req₁.slotFilter = .ok ctx₂ := by
        rw [hsf]
        have hchk2_base := checkContextAndResume_unbounded hctx₂
        have hfirst₂' : firstIndexedSlot cs₂ = some first₁ := by rw [hfirst₂, hfirst₁]
        exact checkContextAndResume_next_token hctx₂ hfirst₂' hchk2_base
          hlast_bounds.1 (Nat.le_trans hlast_bounds.2 hle)
      let req₂ : TagsQuery := { req₁ with minContextSlot := none }
      have hval₂ : validateTagsRequest { req₂ with paginationToken := none, rawPaginationToken := none } = none := by
        simpa [req₂, validateTagsRequest, resolveRequestToken] using hval0
      have hp2 := collectPagesByTagsWithCtx_eq_remaining hwf₂ hctx₂ hval₂ (some (txEventsPos last)) hchk₂
      rw [show collectPagesByTagsWithCtx cs₂ { req₁ with minContextSlot := none } (some (txEventsPos last)) =
            .ok (remainingAfter txEventsPos (canonicalByTags cs₂ req₁.tags req₁.ringFilter req₁.slotFilter) (some (txEventsPos last)), ctx₂) from hp2]
      dsimp only [remainingAfter]
      rw [hsf, ← hsplit, List.filter_append]
      have h1_tail :
          (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).filter
              (fun x => txPosLt (txEventsPos last) (txEventsPos x)) =
            (canonicalByTags s₁.committed req₁.tags req₁.ringFilter {}).drop req₁.limit :=
        filter_gt_last_of_take txEventsPos _ req₁.limit last hsorted1 hgl
      have h_extra_all :
          (canonicalByTags cs₂ req₁.tags req₁.ringFilter (SlotFilter.afterSlot ctx₁.slot)).filter
              (fun x => txPosLt (txEventsPos last) (txEventsPos x)) =
            canonicalByTags cs₂ req₁.tags req₁.ringFilter (SlotFilter.afterSlot ctx₁.slot) := by
        rw [List.filter_eq_self]
        intro x hx
        have hx_gt : ctx₁.slot < x.slot := by
          rcases List.mem_filterMap.mp hx with ⟨tx, _, hsome⟩
          split at hsome
          · cases hsome
          · split at hsome
            · cases hsome
              have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
                cases hc : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot <;> simp_all
              simp [SlotFilter.afterSlot, SlotFilter.contains] at hcont; exact hcont
            · cases hsome
        have hlt_slot : last.slot < x.slot := Nat.lt_of_le_of_lt hlast_bounds.2 hx_gt
        simp [txPosLt, txEventsPos, hlt_slot]
      rw [h1_tail, h_extra_all, ← List.append_assoc, List.take_append_drop]

/-! ## Properties 30, 33, 34 & Counterexamples 31, 32, 35 -/

theorem prop30_empty_result_safe_checkpoint_advance
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (req₁ : TagsQuery)
    (hsf : req₁.slotFilter = {})
    (hmin : req₁.minContextSlot = none)
    (hraw : req₁.rawPaginationToken = none) (htok : req₁.paginationToken = none)
    (hval : validateTagsRequest req₁ = none)
    (hempty : canonicalByTags s₁.committed req₁.tags req₁.ringFilter {} = []) :
    let req₂ := { req₁ with slotFilter := SlotFilter.afterSlot ctx₁.slot,
                            paginationToken := none, rawPaginationToken := none, minContextSlot := none }
    collectPagesByTags cs₂ req₂ = .ok (canonicalByTags cs₂ req₁.tags req₁.ringFilter {}) := by
  have hwf₁ := reachable_committedStateWF hr₁
  have h := theorem2_checkpoint_safety_tags s₁ hr₁ cs₂ hwf₂ ctx₁ hctx₁ hext req₁ hsf hmin hraw htok hval
  have hreq0 : { req₁ with paginationToken := none, rawPaginationToken := none } = req₁ := by
    cases req₁; simp_all
  have hval0 : validateTagsRequest { req₁ with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have hchk₁ : checkContextAndResume s₁.committed req₁.minContextSlot none req₁.slotFilter = .ok ctx₁ := by
    rw [hmin, hsf]; exact checkContextAndResume_unbounded hctx₁
  have hp1 := collectPagesByTagsWithCtx_eq_remaining hwf₁ hctx₁ hval0 none hchk₁
  rw [hsf, hempty] at hp1
  unfold walletTwoPhaseTagSync at h
  rw [hp1] at h
  dsimp only [remainingAfter, List.nil_append] at h
  unfold collectPagesByTags
  exact h

theorem prop33_min_context_slot_independent
    (cs : CommittedState) (ctx : Context) (hctx : latestContext cs = some ctx)
    (req : TagsQuery) (hval : validateTagsRequest req = none)
    (m : Slot) (hm : req.minContextSlot = some m) (hlt : ctx.slot < m) :
    evalQueryByTags cs req = .err (.minimumContextSlot ctx.slot) := by
  unfold evalQueryByTags; rw [hval]; dsimp only; unfold checkContextAndResume; rw [hctx]
  have ⟨r1, hr1, hm1⟩ := optMax_ge_left (y := (effectiveTagsToken req).map (·.slot)) hm
  have ⟨r2, hr2, hm2⟩ := optMax_ge_left (y := req.slotFilter.floor) hr1
  have hfl : contextFloor req.minContextSlot (effectiveTagsToken req) req.slotFilter = some r2 := hr2
  rw [hfl]
  have hlt2 : ctx.slot < r2 := Nat.lt_of_lt_of_le hlt (Nat.le_trans hm1 hm2)
  simp [hlt2]

theorem prop34_no_silent_resume_below_first_indexed_slot
    (cs : CommittedState) (ctx : Context) (first needed : Slot)
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    (req : TagsQuery) (hval : validateTagsRequest req = none)
    (hfresh : ∀ fl, contextFloor req.minContextSlot (effectiveTagsToken req) req.slotFilter = some fl → ¬(ctx.slot < fl))
    (hneed : resumeRequiredSlot (effectiveTagsToken req) req.slotFilter = some needed)
    (hgap : needed < first) :
    evalQueryByTags cs req = .err .historyPrecedesIndexed := by
  unfold evalQueryByTags; rw [hval]; dsimp only; unfold checkContextAndResume; rw [hctx]
  cases hcf : contextFloor req.minContextSlot (effectiveTagsToken req) req.slotFilter with
  | none =>
      rw [hneed, hfirst]
      have hnotge : ¬(needed ≥ first) := Nat.not_le_of_gt hgap
      simp [hnotge]
  | some fl =>
      have hnotlt := hfresh fl hcf
      simp only [hnotlt, ↓reduceIte]
      rw [hneed, hfirst]
      have hnotge : ¬(needed ≥ first) := Nat.not_le_of_gt hgap
      simp [hnotge]

/-! ## Counterexamples (Properties 31, 32, and Out-of-Order Ingestion) -/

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

theorem prop31_capped_scan_cannot_cover_past_cap :
    ∃ cs : CommittedState, ∃ ctx : Context,
      committedStateWF cs = true ∧
      latestContext cs = some ctx ∧
      (canonicalByTags cs [tagA] none { lte := some 5 } ++
        canonicalByTags cs [tagA] none (SlotFilter.afterSlot ctx.slot)) ≠
      canonicalByTags cs [tagA] none {} := by
  let b1 := mkBlock 5 [mkSimpleTx sig1 tagA 0]
  let b2 := mkBlock 10 [mkSimpleTx sig2 tagA 1]
  let cs : CommittedState :=
    { knownTrees := [sampleTree]
      blocks := [projectBlock [sampleTree] b1, projectBlock [sampleTree] b2] }
  refine ⟨cs, { slot := 10, blockTime := 10 }, by decide, by decide, by decide⟩

theorem prop32_checkpoint_does_not_cover_new_tags :
    ∃ cs : CommittedState, ∃ ctx : Context,
      committedStateWF cs = true ∧
      latestContext cs = some ctx ∧
      (canonicalByTags cs [tagA] none {} ++
        canonicalByTags cs [tagA, tagB] none (SlotFilter.afterSlot ctx.slot)) ≠
      canonicalByTags cs [tagA, tagB] none {} := by
  let b1 := mkBlock 10 [mkSimpleTx sig1 tagA 0, mkSimpleTx sig2 tagB 1]
  let cs : CommittedState :=
    { knownTrees := [sampleTree], blocks := [projectBlock [sampleTree] b1] }
  refine ⟨cs, { slot := 10, blockTime := 10 }, by decide, by decide, by decide⟩

theorem prop35_out_of_order_ingestion_breaks_pagination :
    ∃ (cs₁ cs₂ : CommittedState) (tok : TxPos),
      (paginate txEventsPos (canonicalByTags cs₁ [tagA] none {}) none 1).2 = some tok ∧
      (paginate txEventsPos (canonicalByTags cs₁ [tagA] none {}) none 1).1 ++
        collectAllPages txEventsPos (canonicalByTags cs₂ [tagA] none {}) 1 (some tok) ≠
      canonicalByTags cs₂ [tagA] none {} := by
  let b10 := mkBlock 10 [mkSimpleTx sig1 tagA 0, mkSimpleTx sig2 tagA 1]
  let b5 := mkBlock 5 [mkSimpleTx sig3 tagA 2]
  let cs₁ : CommittedState := { knownTrees := [sampleTree], blocks := [projectBlock [sampleTree] b10] }
  let cs₂ : CommittedState := { knownTrees := [sampleTree], blocks := [projectBlock [sampleTree] b5, projectBlock [sampleTree] b10] }
  refine ⟨cs₁, cs₂, { slot := 10, signature := sig1 }, by decide, by decide⟩

end Photon.CheckpointProofs

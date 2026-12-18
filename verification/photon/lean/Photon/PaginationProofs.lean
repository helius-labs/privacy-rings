import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Order
import Photon.Reachability

/-!
# Pagination Proofs & Evaluator-Coupled End-to-End Theorem 1

Proves pagination completeness DIRECTLY through the actual query evaluators
(`evalQueryByTags`, `evalQueryByNullifiers`, `evalQueryEncryptedUtxos`) via
`collectPagesByTagsWithCtx`, `collectPagesByNullifiersWithCtx`, and
`collectPagesEncryptedUtxosWithCtx` (Finding #1).

Suppressing `paginationToken` on a non-final page in any evaluator breaks
these proofs. Also proves Properties 19–22 and 24–28, including independent
canonical Base58 64-byte token validation (rejecting 47-byte decodes such as
64 repeated `'2'`s).
-/

namespace Photon.PaginationProofs

open Photon
open Photon.Order
open Photon.Reachability

/-! ## Helper Lemmas for Request Validation & Token-Preserved Freshness -/

theorem validateLimit_pos {limit : Nat} (h : validateLimit limit = none) :
    0 < limit := by
  unfold validateLimit at h
  by_cases hc : (MIN_PAGE_LIMIT ≤ limit && limit ≤ PAGE_LIMIT) = true
  · simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
    exact Nat.lt_of_lt_of_le (by decide : 0 < MIN_PAGE_LIMIT) hc.1
  · simp [hc] at h

theorem validateTagsRequest_limit_pos {req : TagsQuery}
    (h : validateTagsRequest req = none) : 0 < req.limit := by
  unfold validateTagsRequest at h
  cases hres : resolveRequestToken req.paginationToken req.rawPaginationToken with
  | error _ => rw [hres] at h; cases h
  | ok _ =>
      rw [hres] at h
      cases hlim : validateLimit req.limit with
      | some _ => rw [hlim] at h; cases h
      | none => exact validateLimit_pos hlim

theorem validateNullifiersRequest_limit_pos {req : NullifiersQuery}
    (h : validateNullifiersRequest req = none) : 0 < req.limit := by
  unfold validateNullifiersRequest at h
  cases hres : resolveRequestToken req.paginationToken req.rawPaginationToken with
  | error _ => rw [hres] at h; cases h
  | ok _ =>
      rw [hres] at h
      cases hlim : validateLimit req.limit with
      | some _ => rw [hlim] at h; cases h
      | none => exact validateLimit_pos hlim

theorem validateTagsRequest_with_token (req : TagsQuery) (tok : Option TxPos)
    (h : validateTagsRequest { req with paginationToken := none, rawPaginationToken := none } = none) :
    validateTagsRequest { req with paginationToken := tok, rawPaginationToken := none } = none := by
  simpa [validateTagsRequest, resolveRequestToken] using h

theorem validateNullifiersRequest_with_token (req : NullifiersQuery) (tok : Option TxPos)
    (h : validateNullifiersRequest { req with paginationToken := none, rawPaginationToken := none } = none) :
    validateNullifiersRequest { req with paginationToken := tok, rawPaginationToken := none } = none := by
  simpa [validateNullifiersRequest, resolveRequestToken] using h

private theorem optMax_le_of_le {x y : Option Nat} {bound : Nat}
    (hx : ∀ a, x = some a → a ≤ bound)
    (hy : ∀ b, y = some b → b ≤ bound) :
    ∀ r, optMax x y = some r → r ≤ bound := by
  cases x <;> cases y <;> simp [optMax]
  · exact hy _ rfl
  · exact hx _ rfl
  · exact Nat.max_le.mpr ⟨hx _ rfl, hy _ rfl⟩

private theorem optMax_ge_of_some_ge {x y : Option Nat} {low a : Nat}
    (hx : x = some a) (hle : low ≤ a) :
    ∃ r, optMax x y = some r ∧ low ≤ r := by
  rcases optMax_ge_left (y := y) hx with ⟨r, hr, hle'⟩
  exact ⟨r, hr, Nat.le_trans hle hle'⟩

theorem checkContextAndResume_next_token
    {cs : CommittedState} {ctx : Context} {first : Slot}
    {minCtx : Option Slot} {tok : Option TxPos} {sf : SlotFilter}
    {nextTok : TxPos}
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    (hchk : checkContextAndResume cs minCtx tok sf = .ok ctx)
    (hfirst_le : first ≤ nextTok.slot)
    (hle_ctx : nextTok.slot ≤ ctx.slot) :
    checkContextAndResume cs minCtx (some nextTok) sf = .ok ctx := by
  -- Extract bounds that already passed for `tok`:
  have hupper : upperBoundExceedsI64 sf = false := by
    unfold checkContextAndResume at hchk
    rw [hctx] at hchk
    dsimp only at hchk
    cases hcf : contextFloor minCtx tok sf with
    | none =>
        rw [hcf] at hchk
        cases hres : resumeRequiredSlot tok sf with
        | none =>
            rw [hres] at hchk
            cases hu : upperBoundExceedsI64 sf <;> simp [hu] at hchk; rfl
        | some needed =>
            rw [hres, hfirst] at hchk
            by_cases hg : needed ≥ first
            · simp only [hg, ↓reduceIte] at hchk
              cases hu : upperBoundExceedsI64 sf <;> simp [hu] at hchk; rfl
            · simp [hg] at hchk
    | some fl =>
        rw [hcf] at hchk
        by_cases hlt : ctx.slot < fl
        · simp [hlt] at hchk
        · simp only [hlt, ↓reduceIte] at hchk
          cases hres : resumeRequiredSlot tok sf with
          | none =>
              rw [hres] at hchk
              cases hu : upperBoundExceedsI64 sf <;> simp [hu] at hchk; rfl
          | some needed =>
              rw [hres, hfirst] at hchk
              by_cases hg : needed ≥ first
              · simp only [hg, ↓reduceIte] at hchk
                cases hu : upperBoundExceedsI64 sf <;> simp [hu] at hchk; rfl
              · simp [hg] at hchk
  have hmin_le : ∀ m, minCtx = some m → m ≤ ctx.slot := by
    intro m hm
    have ⟨r1, hr1, hm1⟩ := optMax_ge_left (y := tok.map (·.slot)) hm
    have ⟨r2, hr2, hm2⟩ := optMax_ge_left (y := sf.floor) hr1
    have hcf : contextFloor minCtx tok sf = some r2 := hr2
    unfold checkContextAndResume at hchk
    rw [hctx, hcf] at hchk
    by_cases hlt : ctx.slot < r2
    · simp [hlt] at hchk
    · have hle : r2 ≤ ctx.slot := Nat.le_of_not_lt hlt
      exact Nat.le_trans hm1 (Nat.le_trans hm2 hle)
  have hfloor_le : ∀ f, sf.floor = some f → f ≤ ctx.slot := by
    intro f hf
    have ⟨r2, hr2, hf2⟩ := optMax_ge_right (x := optMax minCtx (tok.map (·.slot))) hf
    have hcf : contextFloor minCtx tok sf = some r2 := hr2
    unfold checkContextAndResume at hchk
    rw [hctx, hcf] at hchk
    by_cases hlt : ctx.slot < r2
    · simp [hlt] at hchk
    · have hle : r2 ≤ ctx.slot := Nat.le_of_not_lt hlt
      exact Nat.le_trans hf2 hle
  have hcf_next_le : ∀ fl, contextFloor minCtx (some nextTok) sf = some fl → fl ≤ ctx.slot := by
    unfold contextFloor
    apply optMax_le_of_le
    · apply optMax_le_of_le hmin_le
      intro a ha; simp at ha; rw [← ha]; exact hle_ctx
    · exact hfloor_le
  have hres_next : ∃ r, resumeRequiredSlot (some nextTok) sf = some r ∧ first ≤ r := by
    unfold resumeRequiredSlot
    exact optMax_ge_of_some_ge (a := nextTok.slot) (by simp) hfirst_le
  rcases hres_next with ⟨r, hr, hfr⟩
  unfold checkContextAndResume
  rw [hctx]
  dsimp only
  cases hcf2 : contextFloor minCtx (some nextTok) sf with
  | none =>
      rw [hr, hfirst]
      simp [hfr, hupper]
  | some fl =>
      have hfl_le : fl ≤ ctx.slot := hcf_next_le fl hcf2
      have hnotlt : ¬(ctx.slot < fl) := Nat.not_lt_of_ge hfl_le
      simp only [hnotlt, ↓reduceIte]
      rw [hr, hfirst]
      simp [hfr, hupper]

private theorem canonicalByTags_slot_bounds {cs : CommittedState} {ctx : Context} {first : Slot}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    {tags : List Hash32} {rf : Option RingFilter} {sf : SlotFilter}
    {v : TransactionEventsView} (hv : v ∈ canonicalByTags cs tags rf sf) :
    first ≤ v.slot ∧ v.slot ≤ ctx.slot := by
  rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
  rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
  have hvslot : v.slot = tx.slot := by
    split at hsome
    · cases hsome
    · split at hsome
      · cases hsome; rfl
      · cases hsome
  rw [hvslot, tx_slot_eq_block_slot hwf hb htxb]
  exact ⟨firstIndexedSlot_le_all_blocks hwf hfirst b hb, all_blocks_le_latestContext hwf hctx b hb⟩

private theorem canonicalByNullifiers_slot_bounds {cs : CommittedState} {ctx : Context} {first : Slot}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    {nullifiers : List Hash32} {sf : SlotFilter}
    {v : TransactionEventsView} (hv : v ∈ canonicalByNullifiers cs nullifiers sf) :
    first ≤ v.slot ∧ v.slot ≤ ctx.slot := by
  rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
  rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
  have hvslot : v.slot = tx.slot := by
    split at hsome
    · cases hsome
    · split at hsome
      · cases hsome; rfl
      · cases hsome
  rw [hvslot, tx_slot_eq_block_slot hwf hb htxb]
  exact ⟨firstIndexedSlot_le_all_blocks hwf hfirst b hb, all_blocks_le_latestContext hwf hctx b hb⟩

private theorem canonicalEncryptedUtxos_slot_bounds {cs : CommittedState} {ctx : Context} {first : Slot}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    {tags : List Hash32} {rf : Option RingFilter} {sf : SlotFilter}
    {v : TransactionOutputsView} (hv : v ∈ canonicalEncryptedUtxos cs tags rf sf) :
    first ≤ v.slot ∧ v.slot ≤ ctx.slot := by
  rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
  rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
  have hpos := utxo_entry_pos cs.knownTrees tags rf sf tx v hsome
  have hvslot : v.slot = tx.slot := congrArg TxPos.slot hpos
  rw [hvslot, tx_slot_eq_block_slot hwf hb htxb]
  exact ⟨firstIndexedSlot_le_all_blocks hwf hfirst b hb, all_blocks_le_latestContext hwf hctx b hb⟩

private theorem firstIndexedSlot_of_latestContext {cs : CommittedState} {ctx : Context}
    (hctx : latestContext cs = some ctx) :
    ∃ first, firstIndexedSlot cs = some first := by
  cases hb : cs.blocks with
  | nil => simp [latestContext, hb] at hctx
  | cons b0 _ => exact ⟨b0.slot, by simp [firstIndexedSlot, hb]⟩

private theorem remainingAfter_next_drop {α : Type} (posOf : α → TxPos)
    (items : List α) (tok : Option TxPos) (limit : Nat) (last : α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true)
    (hgl : ((remainingAfter posOf items tok).take limit).getLast? = some last) :
    remainingAfter posOf items (some (posOf last)) =
      (remainingAfter posOf items tok).drop limit := by
  have hrem_sorted :
      listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b))
        (remainingAfter posOf items tok) = true := by
    cases tok with
    | none => exact hsorted
    | some t =>
        exact listStrictlySorted_filter
          (fun a b => txPosLt (posOf a) (posOf b)) (fun _ _ _ => txPosLt_trans) _ hsorted
  have hfilter_eq :
      remainingAfter posOf items (some (posOf last)) =
        (remainingAfter posOf items tok).filter (fun x => txPosLt (posOf last) (posOf x)) := by
    cases tok with
    | none => rfl
    | some t =>
        simp only [remainingAfter, List.filter_filter]
        have hlast_mem : last ∈ items.filter (fun x => txPosLt t (posOf x)) :=
          List.mem_of_mem_take (List.mem_of_getLast? hgl)
        have ht_lt : txPosLt t (posOf last) = true := (List.mem_filter.mp hlast_mem).2
        congr 1; funext x
        cases hnx : txPosLt (posOf last) (posOf x) with
        | false => simp
        | true => simp [txPosLt_trans ht_lt hnx]
  rw [hfilter_eq]
  exact filter_gt_last_of_take posOf (remainingAfter posOf items tok) limit last hrem_sorted hgl

/-! ## Evaluator-Coupled Completeness Lemmas -/

theorem collectPagesByTagsWithCtx_eq_remaining
    {cs : CommittedState} {ctx : Context} {req : TagsQuery}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hval : validateTagsRequest { req with paginationToken := none, rawPaginationToken := none } = none)
    (tok : Option TxPos)
    (hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter = .ok ctx) :
    collectPagesByTagsWithCtx cs req tok =
      .ok (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) tok, ctx) := by
  have hlim : 0 < req.limit :=
    validateTagsRequest_limit_pos (req := { req with paginationToken := none, rawPaginationToken := none }) hval
  have hsorted := canonicalByTags_strictlySorted hwf req.tags req.ringFilter req.slotFilter
  rcases firstIndexedSlot_of_latestContext hctx with ⟨first, hfirst⟩
  suffices h : ∀ (n : Nat) (t : Option TxPos),
      (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).length = n →
      checkContextAndResume cs req.minContextSlot t req.slotFilter = .ok ctx →
      collectPagesByTagsWithCtx cs req t =
        .ok (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t, ctx) from
    h _ tok rfl hchk
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
      intro t hlen hchk_t
      rw [collectPagesByTagsWithCtx.eq_def]
      have hval_t := validateTagsRequest_with_token req t hval
      have heval : evalQueryByTags cs { req with paginationToken := t, rawPaginationToken := none } =
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := (paginate txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t req.limit).1
                paginationToken := (paginate txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t req.limit).2 } := by
        unfold evalQueryByTags
        rw [hval_t]; dsimp only
        have heff : effectiveTagsToken { req with paginationToken := t, rawPaginationToken := none } = t := rfl
        rw [heff, hchk_t]
      split
      · rename_i e hres; rw [heval] at hres; cases hres
      · rename_i page hres; rw [heval] at hres; cases hres
        split
        · rename_i hnone
          unfold paginate at hnone; dsimp only at hnone
          by_cases hmore : (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).length > req.limit
          · exfalso
            simp only [hmore, ↓reduceIte] at hnone
            have htake_ne : ((remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).take req.limit) ≠ [] := by
              intro hnil
              have hl : ((remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).take req.limit).length = 0 := by rw [hnil]; rfl
              rw [List.length_take] at hl; omega
            cases hgl : ((remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).take req.limit).getLast? with
            | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
            | some _ => rw [hgl] at hnone; cases hnone
          · simp only [paginate, List.take_of_length_le (Nat.not_lt.mp hmore)]
        · rename_i nextTok hsome
          unfold paginate at hsome; dsimp only at hsome
          by_cases hmore : (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).length > req.limit
          · simp only [hmore, ↓reduceIte] at hsome
            cases hgl : ((remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) t).take req.limit).getLast? with
            | none => rw [hgl] at hsome; cases hsome
            | some last =>
                rw [hgl] at hsome; simp only [Option.map_some, Option.some.injEq] at hsome; subst hsome
                have hlast_in_canon : last ∈ canonicalByTags cs req.tags req.ringFilter req.slotFilter := by
                  have hmem := List.mem_of_mem_take (List.mem_of_getLast? hgl)
                  cases t with | none => exact hmem | some _ => exact (List.mem_filter.mp hmem).1
                have ⟨hfirst_le, hle_ctx⟩ := canonicalByTags_slot_bounds hwf hctx hfirst hlast_in_canon
                have hchk_next := checkContextAndResume_next_token (nextTok := txEventsPos last) hctx hfirst hchk_t hfirst_le hle_ctx
                have hnext_eq := remainingAfter_next_drop txEventsPos _ t req.limit last hsorted hgl
                have hnext_len : (remainingAfter txEventsPos (canonicalByTags cs req.tags req.ringFilter req.slotFilter) (some (txEventsPos last))).length < n := by
                  rw [← hlen, hnext_eq, List.length_drop]; omega
                rw [ih _ hnext_len (some (txEventsPos last)) rfl hchk_next]
                simp only [paginate, hnext_eq, List.take_append_drop]
          · simp [hmore] at hsome

theorem collectPagesByNullifiersWithCtx_eq_remaining
    {cs : CommittedState} {ctx : Context} {req : NullifiersQuery}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hval : validateNullifiersRequest { req with paginationToken := none, rawPaginationToken := none } = none)
    (tok : Option TxPos)
    (hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter = .ok ctx) :
    collectPagesByNullifiersWithCtx cs req tok =
      .ok (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) tok, ctx) := by
  have hlim : 0 < req.limit :=
    validateNullifiersRequest_limit_pos (req := { req with paginationToken := none, rawPaginationToken := none }) hval
  have hsorted := canonicalByNullifiers_strictlySorted hwf req.nullifiers req.slotFilter
  rcases firstIndexedSlot_of_latestContext hctx with ⟨first, hfirst⟩
  suffices h : ∀ (n : Nat) (t : Option TxPos),
      (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).length = n →
      checkContextAndResume cs req.minContextSlot t req.slotFilter = .ok ctx →
      collectPagesByNullifiersWithCtx cs req t =
        .ok (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t, ctx) from
    h _ tok rfl hchk
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
      intro t hlen hchk_t
      rw [collectPagesByNullifiersWithCtx.eq_def]
      have hval_t := validateNullifiersRequest_with_token req t hval
      have heval : evalQueryByNullifiers cs { req with paginationToken := t, rawPaginationToken := none } =
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := (paginate txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t req.limit).1
                paginationToken := (paginate txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t req.limit).2 } := by
        unfold evalQueryByNullifiers
        rw [hval_t]; dsimp only
        have heff : effectiveNullifiersToken { req with paginationToken := t, rawPaginationToken := none } = t := rfl
        rw [heff, hchk_t]
      split
      · rename_i e hres; rw [heval] at hres; cases hres
      · rename_i page hres; rw [heval] at hres; cases hres
        split
        · rename_i hnone
          unfold paginate at hnone; dsimp only at hnone
          by_cases hmore : (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).length > req.limit
          · exfalso
            simp only [hmore, ↓reduceIte] at hnone
            have htake_ne : ((remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).take req.limit) ≠ [] := by
              intro hnil
              have hl : ((remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).take req.limit).length = 0 := by rw [hnil]; rfl
              rw [List.length_take] at hl; omega
            cases hgl : ((remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).take req.limit).getLast? with
            | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
            | some _ => rw [hgl] at hnone; cases hnone
          · simp only [paginate, List.take_of_length_le (Nat.not_lt.mp hmore)]
        · rename_i nextTok hsome
          unfold paginate at hsome; dsimp only at hsome
          by_cases hmore : (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).length > req.limit
          · simp only [hmore, ↓reduceIte] at hsome
            cases hgl : ((remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) t).take req.limit).getLast? with
            | none => rw [hgl] at hsome; cases hsome
            | some last =>
                rw [hgl] at hsome; simp only [Option.map_some, Option.some.injEq] at hsome; subst hsome
                have hlast_in_canon : last ∈ canonicalByNullifiers cs req.nullifiers req.slotFilter := by
                  have hmem := List.mem_of_mem_take (List.mem_of_getLast? hgl)
                  cases t with | none => exact hmem | some _ => exact (List.mem_filter.mp hmem).1
                have ⟨hfirst_le, hle_ctx⟩ := canonicalByNullifiers_slot_bounds hwf hctx hfirst hlast_in_canon
                have hchk_next := checkContextAndResume_next_token (nextTok := txEventsPos last) hctx hfirst hchk_t hfirst_le hle_ctx
                have hnext_eq := remainingAfter_next_drop txEventsPos _ t req.limit last hsorted hgl
                have hnext_len : (remainingAfter txEventsPos (canonicalByNullifiers cs req.nullifiers req.slotFilter) (some (txEventsPos last))).length < n := by
                  rw [← hlen, hnext_eq, List.length_drop]; omega
                rw [ih _ hnext_len (some (txEventsPos last)) rfl hchk_next]
                simp only [paginate, hnext_eq, List.take_append_drop]
          · simp [hmore] at hsome

theorem collectPagesEncryptedUtxosWithCtx_eq_remaining
    {cs : CommittedState} {ctx : Context} {req : TagsQuery}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx)
    (hval : validateTagsRequest { req with paginationToken := none, rawPaginationToken := none } = none)
    (tok : Option TxPos)
    (hchk : checkContextAndResume cs req.minContextSlot tok req.slotFilter = .ok ctx) :
    collectPagesEncryptedUtxosWithCtx cs req tok =
      .ok (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) tok, ctx) := by
  have hlim : 0 < req.limit :=
    validateTagsRequest_limit_pos (req := { req with paginationToken := none, rawPaginationToken := none }) hval
  have hsorted := canonicalEncryptedUtxos_strictlySorted hwf req.tags req.ringFilter req.slotFilter
  rcases firstIndexedSlot_of_latestContext hctx with ⟨first, hfirst⟩
  suffices h : ∀ (n : Nat) (t : Option TxPos),
      (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).length = n →
      checkContextAndResume cs req.minContextSlot t req.slotFilter = .ok ctx →
      collectPagesEncryptedUtxosWithCtx cs req t =
        .ok (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t, ctx) from
    h _ tok rfl hchk
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
      intro t hlen hchk_t
      rw [collectPagesEncryptedUtxosWithCtx.eq_def]
      have hval_t := validateTagsRequest_with_token req t hval
      have heval : evalQueryEncryptedUtxos cs { req with paginationToken := t, rawPaginationToken := none } =
          .ok { context := ctx
                outputTreeId := newestUnpausedTreeId cs.knownTrees
                data := (paginate txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t req.limit).1
                paginationToken := (paginate txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t req.limit).2 } := by
        unfold evalQueryEncryptedUtxos
        rw [hval_t]; dsimp only
        have heff : effectiveTagsToken { req with paginationToken := t, rawPaginationToken := none } = t := rfl
        rw [heff, hchk_t]
      split
      · rename_i e hres; rw [heval] at hres; cases hres
      · rename_i page hres; rw [heval] at hres; cases hres
        split
        · rename_i hnone
          unfold paginate at hnone; dsimp only at hnone
          by_cases hmore : (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).length > req.limit
          · exfalso
            simp only [hmore, ↓reduceIte] at hnone
            have htake_ne : ((remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).take req.limit) ≠ [] := by
              intro hnil
              have hl : ((remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).take req.limit).length = 0 := by rw [hnil]; rfl
              rw [List.length_take] at hl; omega
            cases hgl : ((remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).take req.limit).getLast? with
            | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
            | some _ => rw [hgl] at hnone; cases hnone
          · simp only [paginate, List.take_of_length_le (Nat.not_lt.mp hmore)]
        · rename_i nextTok hsome
          unfold paginate at hsome; dsimp only at hsome
          by_cases hmore : (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).length > req.limit
          · simp only [hmore, ↓reduceIte] at hsome
            cases hgl : ((remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) t).take req.limit).getLast? with
            | none => rw [hgl] at hsome; cases hsome
            | some last =>
                rw [hgl] at hsome; simp only [Option.map_some, Option.some.injEq] at hsome; subst hsome
                have hlast_in_canon : last ∈ canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter := by
                  have hmem := List.mem_of_mem_take (List.mem_of_getLast? hgl)
                  cases t with | none => exact hmem | some _ => exact (List.mem_filter.mp hmem).1
                have ⟨hfirst_le, hle_ctx⟩ := canonicalEncryptedUtxos_slot_bounds hwf hctx hfirst hlast_in_canon
                have hchk_next := checkContextAndResume_next_token (nextTok := txOutputsPos last) hctx hfirst hchk_t hfirst_le hle_ctx
                have hnext_eq := remainingAfter_next_drop txOutputsPos _ t req.limit last hsorted hgl
                have hnext_len : (remainingAfter txOutputsPos (canonicalEncryptedUtxos cs req.tags req.ringFilter req.slotFilter) (some (txOutputsPos last))).length < n := by
                  rw [← hlen, hnext_eq, List.length_drop]; omega
                rw [ih _ hnext_len (some (txOutputsPos last)) rfl hchk_next]
                simp only [paginate, hnext_eq, List.take_append_drop]
          · simp [hmore] at hsome

/-! ## Evaluator-Coupled End-to-End Theorem 1 -/

/-- **End-to-End Theorem 1 (Pagination Completeness — Tags)**:
Repeatedly invoking the actual `evalQueryByTags` evaluator and following every
returned `paginationToken` until `none` yields `.ok (canonicalByTags ...)` in
strictly ascending `(slot, signature)` order with zero omissions and zero
duplicates. -/
theorem theorem1_pagination_completeness_tags
    (s : IndexerState) (hr : Reachable photonSTS s)
    (ctx : Context) (hctx : latestContext s.committed = some ctx)
    (req : TagsQuery)
    (hraw : req.rawPaginationToken = none) (htok : req.paginationToken = none)
    (hval : validateTagsRequest req = none)
    (hchk : checkContextAndResume s.committed req.minContextSlot none req.slotFilter = .ok ctx) :
    let full := canonicalByTags s.committed req.tags req.ringFilter req.slotFilter
    collectPagesByTags s.committed req = .ok full ∧
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b)) full = true ∧
    (full.map txEventsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalByTags_strictlySorted hwf req.tags req.ringFilter req.slotFilter
  have hreq0 : { req with paginationToken := none, rawPaginationToken := none } = req := by
    cases req; simp_all
  have hval0 : validateTagsRequest { req with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have heff : effectiveTagsToken req = none := by
    simp [effectiveTagsToken, resolveRequestToken, hraw, htok]
  refine ⟨?_, hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txEventsPos hsorted⟩
  unfold collectPagesByTags
  rw [heff, collectPagesByTagsWithCtx_eq_remaining hwf hctx hval0 none hchk]
  rfl

/-- **End-to-End Theorem 1 (Pagination Completeness — Nullifiers)**. -/
theorem theorem1_pagination_completeness_nullifiers
    (s : IndexerState) (hr : Reachable photonSTS s)
    (ctx : Context) (hctx : latestContext s.committed = some ctx)
    (req : NullifiersQuery)
    (hraw : req.rawPaginationToken = none) (htok : req.paginationToken = none)
    (hval : validateNullifiersRequest req = none)
    (hchk : checkContextAndResume s.committed req.minContextSlot none req.slotFilter = .ok ctx) :
    let full := canonicalByNullifiers s.committed req.nullifiers req.slotFilter
    collectPagesByNullifiers s.committed req = .ok full ∧
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b)) full = true ∧
    (full.map txEventsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalByNullifiers_strictlySorted hwf req.nullifiers req.slotFilter
  have hreq0 : { req with paginationToken := none, rawPaginationToken := none } = req := by
    cases req; simp_all
  have hval0 : validateNullifiersRequest { req with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have heff : effectiveNullifiersToken req = none := by
    simp [effectiveNullifiersToken, resolveRequestToken, hraw, htok]
  refine ⟨?_, hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txEventsPos hsorted⟩
  unfold collectPagesByNullifiers
  rw [heff, collectPagesByNullifiersWithCtx_eq_remaining hwf hctx hval0 none hchk]
  rfl

/-- **End-to-End Theorem 1 (Pagination Completeness — Encrypted UTXOs)**. -/
theorem theorem1_pagination_completeness_encrypted_utxos
    (s : IndexerState) (hr : Reachable photonSTS s)
    (ctx : Context) (hctx : latestContext s.committed = some ctx)
    (req : TagsQuery)
    (hraw : req.rawPaginationToken = none) (htok : req.paginationToken = none)
    (hval : validateTagsRequest req = none)
    (hchk : checkContextAndResume s.committed req.minContextSlot none req.slotFilter = .ok ctx) :
    let full := canonicalEncryptedUtxos s.committed req.tags req.ringFilter req.slotFilter
    collectPagesEncryptedUtxos s.committed req = .ok full ∧
    listStrictlySorted (fun a b => txPosLt (txOutputsPos a) (txOutputsPos b)) full = true ∧
    (full.map txOutputsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalEncryptedUtxos_strictlySorted hwf req.tags req.ringFilter req.slotFilter
  have hreq0 : { req with paginationToken := none, rawPaginationToken := none } = req := by
    cases req; simp_all
  have hval0 : validateTagsRequest { req with paginationToken := none, rawPaginationToken := none } = none := by
    rwa [hreq0]
  have heff : effectiveTagsToken req = none := by
    simp [effectiveTagsToken, resolveRequestToken, hraw, htok]
  refine ⟨?_, hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txOutputsPos hsorted⟩
  unfold collectPagesEncryptedUtxos
  rw [heff, collectPagesEncryptedUtxosWithCtx_eq_remaining hwf hctx hval0 none hchk]
  rfl

/-! ## Pagination Properties (19–22, 24–28) -/

theorem prop19_page_strictly_ordered
    {α : Type} (posOf : α → TxPos) (items : List α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true)
    (tok : Option TxPos) (limit : Nat) :
    listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b))
      (paginate posOf items tok limit).1 = true := by
  unfold paginate
  apply listStrictlySorted_take limit
  cases tok with
  | none => exact hsorted
  | some _ =>
      exact listStrictlySorted_filter
        (fun a b => txPosLt (posOf a) (posOf b)) (fun _ _ _ => txPosLt_trans) _ hsorted

theorem prop20_page_respects_limit
    {α : Type} (posOf : α → TxPos) (items : List α) (tok : Option TxPos) (limit : Nat) :
    (paginate posOf items tok limit).1.length ≤ limit := by
  unfold paginate; exact List.length_take_le limit _

theorem prop21_no_tx_split_across_pages
    (cs : CommittedState) (req : TagsQuery) (page : PageView TransactionEventsView)
    (hok : evalQueryByTags cs req = .ok page)
    (v : TransactionEventsView) (hv : v ∈ page.data) :
    v ∈ canonicalByTags cs req.tags req.ringFilter req.slotFilter := by
  unfold evalQueryByTags at hok; dsimp only at hok
  cases hval : validateTagsRequest req with
  | some _ => rw [hval] at hok; cases hok
  | none =>
      rw [hval] at hok; dsimp only at hok
      cases hchk : checkContextAndResume cs req.minContextSlot (effectiveTagsToken req) req.slotFilter with
      | err _ => rw [hchk] at hok; cases hok
      | ok _ =>
          rw [hchk] at hok; cases hok
          have hrem := List.mem_of_mem_take hv
          cases htok : effectiveTagsToken req with
          | none => simpa [remainingAfter, htok] using hrem
          | some _ => rw [htok] at hrem; exact (List.mem_filter.mp hrem).1

theorem prop22_consecutive_pages_disjoint
    {α : Type} (posOf : α → TxPos) (items : List α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : (paginate posOf items tok limit).2 = some nextTok) :
    ∀ x ∈ (paginate posOf items tok limit).1,
    ∀ y ∈ (paginate posOf items (some nextTok) limit).1,
      posOf x ≠ posOf y := by
  intro x hx y hy heq
  unfold paginate at hnext hx hy; dsimp only at hnext hx hy
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte] at hnext
    cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
    | none => rw [hgl] at hnext; cases hnext
    | some last =>
        rw [hgl] at hnext; simp only [Option.map_some, Option.some.injEq] at hnext; subst hnext
        have hrem_sorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b))
            (remainingAfter posOf items tok) = true := by
          cases tok with
          | none => exact hsorted
          | some _ =>
              exact listStrictlySorted_filter
                (fun a b => txPosLt (posOf a) (posOf b)) (fun _ _ _ => txPosLt_trans) _ hsorted
        have hx_le := prefix_le_last posOf ((remainingAfter posOf items tok).take limit) last
          (listStrictlySorted_take limit hrem_sorted) hgl x hx
        have hy_gt : txPosLt (posOf last) (posOf y) = true :=
          (List.mem_filter.mp (List.mem_of_mem_take hy)).2
        rw [← heq, hx_le] at hy_gt; cases hy_gt
  · simp [hmore] at hnext

theorem prop24_token_identifies_last_item
    {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : (paginate posOf items tok limit).2 = some nextTok) :
    (paginate posOf items tok limit).1.getLast?.map posOf = some nextTok := by
  unfold paginate at hnext ⊢; dsimp only at hnext ⊢
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte] at hnext; exact hnext
  · simp [hmore] at hnext

theorem prop25_token_iff_more_matches
    {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (hlim : 0 < limit) :
    (paginate posOf items tok limit).2.isSome = true ↔
      (remainingAfter posOf items tok).length > limit := by
  unfold paginate; dsimp only
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte, iff_true]
    have hne : (remainingAfter posOf items tok).take limit ≠ [] := by
      intro hnil
      have hl : ((remainingAfter posOf items tok).take limit).length = 0 := by rw [hnil]; rfl
      rw [List.length_take] at hl; omega
    cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
    | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) hne
    | some _ => rfl
  · simp [hmore]

theorem prop26_slot_filter_boundaries (sf : SlotFilter) (slot : Slot) :
    sf.contains slot = true ↔
      (∀ b, sf.gt = some b → b < slot) ∧
      (∀ b, sf.gte = some b → b ≤ slot) ∧
      (∀ b, sf.lt = some b → slot < b) ∧
      (∀ b, sf.lte = some b → slot ≤ b) := by
  cases sf with | mk gt gte lt lte =>
  unfold SlotFilter.contains
  cases gt <;> cases gte <;> cases lt <;> cases lte <;> simp [and_assoc]

set_option maxRecDepth 2000 in
/-- **Property 27**: Independent canonical Base58 64-byte token parser rejects
leading zeros, wrong versions, u64 overflow, short decodes (including 64
repeated `'2'`s which decode to only 47 bytes!), and non-Base58 characters,
and accepts valid canonical 64-byte tokens; passing an invalid `rawPaginationToken`
causes `evalQueryByTags` to return `.err .invalidPaginationToken`. -/
theorem prop27_noncanonical_tokens_rejected :
    isValidTokenFormat ("1:07:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat ("2:7:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat ("1:18446744073709551616:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat "1:7:invalid" = false ∧
    isValidTokenFormat ("1:7:" ++ String.ofList (List.replicate 64 '0')) = false ∧
    isValidTokenFormat ("1:7:" ++ String.ofList (List.replicate 64 '2')) = false ∧
    isValidTokenFormat ("1:7:" ++ String.ofList (List.replicate 64 '1')) = true ∧
    (∀ cs req raw, req.rawPaginationToken = some raw → parsePaginationToken raw = none →
      evalQueryByTags cs req = .err .invalidPaginationToken) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide, by decide, by decide, ?_⟩
  intro cs req raw hraw hbad
  simp [evalQueryByTags, validateTagsRequest, resolveRequestToken, hraw, hbad]

theorem prop28_pagination_makes_progress
    {α : Type} (posOf : α → TxPos) (items : List α)
    (prevTok nextTok : TxPos) (limit : Nat)
    (hnext : (paginate posOf items (some prevTok) limit).2 = some nextTok) :
    txPosLt prevTok nextTok = true ∧
    (remainingAfter posOf items (some nextTok)).length <
      (remainingAfter posOf items (some prevTok)).length := by
  have hgl : ((remainingAfter posOf items (some prevTok)).take limit).getLast?.map posOf = some nextTok :=
    prop24_token_identifies_last_item posOf items (some prevTok) limit nextTok hnext
  have hshrink := remaining_shrinks_step posOf items (some prevTok) limit nextTok hgl
  cases hlast : ((remainingAfter posOf items (some prevTok)).take limit).getLast? with
  | none => rw [hlast] at hgl; cases hgl
  | some last =>
      rw [hlast] at hgl; simp only [Option.map_some, Option.some.injEq] at hgl
      have hmem : last ∈ remainingAfter posOf items (some prevTok) :=
        List.mem_of_mem_take (List.mem_of_getLast? hlast)
      have hlt : txPosLt prevTok (posOf last) = true := (List.mem_filter.mp hmem).2
      rw [hgl] at hlt
      exact ⟨hlt, hshrink⟩

end Photon.PaginationProofs

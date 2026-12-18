import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Order
import Photon.Reachability

/-!
# History Query & Ring-Selection Proofs (Properties 9–18)

Includes all strengthened review guarantees:
- **Property 15 (Finding #13)**: proves BOTH event visibility AND non-selection
  of a transaction whose matching tag appears exclusively in another ring.
- **Property 16 (Finding #14)**: proves signature lookup agrees with BOTH
  `canonicalByTags` (`ringFilter = none`) AND `canonicalByNullifiers`, AND
  preserves wrapper vs nested `eventIndex` equality (`some e.wrapperEventIndex = e.transaction.eventIndex`).
- **Property 18 (Finding #15)**: proves full `↔` exact output inclusion,
  completeness, non-matching sibling exclusion, and ring filtering for
  `canonicalEncryptedUtxos`.
-/

namespace Photon.HistoryProofs

open Photon
open Photon.Order
open Photon.Reachability

theorem prop09_returned_satisfies_criteria
    (cs : CommittedState) :
    (∀ req page v,
      evalQueryByTags cs req = .ok page →
      v ∈ page.data →
      req.slotFilter.contains v.slot = true ∧
      (∀ tok, effectiveTagsToken req = some tok → txPosLt tok (txEventsPos v) = true) ∧
      ∃ tx ∈ allCommittedTxs cs,
        tx.slot = v.slot ∧ tx.signature = v.signature ∧
        tx.events.any (eventMatchesTags req.tags req.ringFilter) = true) ∧
    (∀ req page v,
      evalQueryByNullifiers cs req = .ok page →
      v ∈ page.data →
      req.slotFilter.contains v.slot = true ∧
      (∀ tok, effectiveNullifiersToken req = some tok → txPosLt tok (txEventsPos v) = true) ∧
      ∃ tx ∈ allCommittedTxs cs,
        tx.slot = v.slot ∧ tx.signature = v.signature ∧
        tx.events.any (eventMatchesNullifiers req.nullifiers) = true) := by
  constructor
  · intro req page v hok hv
    unfold evalQueryByTags at hok
    dsimp only at hok
    cases hval : validateTagsRequest req with
    | some _ => rw [hval] at hok; cases hok
    | none =>
        rw [hval] at hok; dsimp only at hok
        cases hchk : checkContextAndResume cs req.minContextSlot (effectiveTagsToken req) req.slotFilter with
        | err _ => rw [hchk] at hok; cases hok
        | ok _ =>
            rw [hchk] at hok; cases hok
            have hv_rem := List.mem_of_mem_take hv
            have hv_canon : v ∈ canonicalByTags cs req.tags req.ringFilter req.slotFilter := by
              cases htok : effectiveTagsToken req with
              | none => simpa [remainingAfter, htok] using hv_rem
              | some _ => rw [htok] at hv_rem; exact (List.mem_filter.mp hv_rem).1
            have hv_after : ∀ tok, effectiveTagsToken req = some tok → txPosLt tok (txEventsPos v) = true := by
              intro tok htok; rw [htok] at hv_rem; exact (List.mem_filter.mp hv_rem).2
            rcases List.mem_filterMap.mp hv_canon with ⟨tx, htx, hsome⟩
            by_cases hsf : req.slotFilter.contains tx.slot = true
            · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
              by_cases hm : tx.events.any (eventMatchesTags req.tags req.ringFilter) = true
              · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
                rw [← hsome]
                exact ⟨hsf, fun tok htok => by rw [hsome]; exact hv_after tok htok, ⟨tx, htx, rfl, rfl, hm⟩⟩
              · simp [hm] at hsome
            · have hsf' : req.slotFilter.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
              simp [hsf'] at hsome
  · intro req page v hok hv
    unfold evalQueryByNullifiers at hok
    dsimp only at hok
    cases hval : validateNullifiersRequest req with
    | some _ => rw [hval] at hok; cases hok
    | none =>
        rw [hval] at hok; dsimp only at hok
        cases hchk : checkContextAndResume cs req.minContextSlot (effectiveNullifiersToken req) req.slotFilter with
        | err _ => rw [hchk] at hok; cases hok
        | ok _ =>
            rw [hchk] at hok; cases hok
            have hv_rem := List.mem_of_mem_take hv
            have hv_canon : v ∈ canonicalByNullifiers cs req.nullifiers req.slotFilter := by
              cases htok : effectiveNullifiersToken req with
              | none => simpa [remainingAfter, htok] using hv_rem
              | some _ => rw [htok] at hv_rem; exact (List.mem_filter.mp hv_rem).1
            have hv_after : ∀ tok, effectiveNullifiersToken req = some tok → txPosLt tok (txEventsPos v) = true := by
              intro tok htok; rw [htok] at hv_rem; exact (List.mem_filter.mp hv_rem).2
            rcases List.mem_filterMap.mp hv_canon with ⟨tx, htx, hsome⟩
            by_cases hsf : req.slotFilter.contains tx.slot = true
            · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
              by_cases hm : tx.events.any (eventMatchesNullifiers req.nullifiers) = true
              · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
                rw [← hsome]
                exact ⟨hsf, fun tok htok => by rw [hsome]; exact hv_after tok htok, ⟨tx, htx, rfl, rfl, hm⟩⟩
              · simp [hm] at hsome
            · have hsf' : req.slotFilter.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
              simp [hsf'] at hsome

theorem prop10_complete_matching_history
    (cs : CommittedState) (tx : IndexedTx) (htx : tx ∈ allCommittedTxs cs)
    (sf : SlotFilter) (hsf : sf.contains tx.slot = true) :
    (∀ tags rf, tx.events.any (eventMatchesTags tags rf) = true →
      ∃ v ∈ canonicalByTags cs tags rf sf, v.slot = tx.slot ∧ v.signature = tx.signature) ∧
    (∀ nullifiers, tx.events.any (eventMatchesNullifiers nullifiers) = true →
      ∃ v ∈ canonicalByNullifiers cs nullifiers sf, v.slot = tx.slot ∧ v.signature = tx.signature) := by
  constructor
  · intro tags rf hm
    refine ⟨{ slot := tx.slot, signature := tx.signature,
              events := (tx.events.filter (ringMatches rf)).map (hydrateEvent cs tx.slot tx.signature) }, ?_, rfl, rfl⟩
    unfold canonicalByTags
    exact List.mem_filterMap.mpr ⟨tx, htx, by simp [hsf, hm]⟩
  · intro nullifiers hm
    refine ⟨{ slot := tx.slot, signature := tx.signature,
              events := tx.events.map (hydrateEvent cs tx.slot tx.signature) }, ?_, rfl, rfl⟩
    unfold canonicalByNullifiers
    exact List.mem_filterMap.mpr ⟨tx, htx, by simp [hsf, hm]⟩

theorem prop11_multi_tag_no_duplicate
    (s : IndexerState) (hr : Reachable photonSTS s)
    (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter) :
    ((canonicalByTags s.committed tags rf sf).map txEventsPos).Nodup :=
  listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
    txEventsPos (canonicalByTags_strictlySorted (reachable_committedStateWF hr) tags rf sf)

theorem prop12_shared_tag_multi_tx_discoverable
    (cs : CommittedState) (tx₁ tx₂ : IndexedTx) (tag : Hash32)
    (h1 : tx₁ ∈ allCommittedTxs cs) (h2 : tx₂ ∈ allCommittedTxs cs)
    (hne : indexedTxPos tx₁ ≠ indexedTxPos tx₂)
    (he1 : ∃ e ∈ tx₁.events, ∃ o ∈ e.outputs, o.viewTag = tag)
    (he2 : ∃ e ∈ tx₂.events, ∃ o ∈ e.outputs, o.viewTag = tag) :
    ∃ v₁ ∈ canonicalByTags cs [tag] none {},
    ∃ v₂ ∈ canonicalByTags cs [tag] none {},
      txEventsPos v₁ = indexedTxPos tx₁ ∧
      txEventsPos v₂ = indexedTxPos tx₂ ∧
      v₁ ≠ v₂ := by
  have hm1 : tx₁.events.any (eventMatchesTags [tag] none) = true := by
    rcases he1 with ⟨e, he, o, ho, htag⟩
    apply List.any_eq_true.mpr; refine ⟨e, he, ?_⟩
    simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
    apply Bool.or_eq_true_iff.mpr; left; exact List.any_eq_true.mpr ⟨o, ho, by simp [htag]⟩
  have hm2 : tx₂.events.any (eventMatchesTags [tag] none) = true := by
    rcases he2 with ⟨e, he, o, ho, htag⟩
    apply List.any_eq_true.mpr; refine ⟨e, he, ?_⟩
    simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
    apply Bool.or_eq_true_iff.mpr; left; exact List.any_eq_true.mpr ⟨o, ho, by simp [htag]⟩
  rcases (prop10_complete_matching_history cs tx₁ h1 {} (by simp [SlotFilter.contains])).1 [tag] none hm1 with ⟨v₁, hv₁, hs1, hsg1⟩
  rcases (prop10_complete_matching_history cs tx₂ h2 {} (by simp [SlotFilter.contains])).1 [tag] none hm2 with ⟨v₂, hv₂, hs2, hsg2⟩
  refine ⟨v₁, hv₁, v₂, hv₂, by simp [txEventsPos, indexedTxPos, hs1, hsg1], by simp [txEventsPos, indexedTxPos, hs2, hsg2], ?_⟩
  intro heq; apply hne
  have hpos_eq : txEventsPos v₁ = txEventsPos v₂ := by rw [heq]
  have hs : tx₁.slot = tx₂.slot := by have := congrArg TxPos.slot hpos_eq; simp only [txEventsPos, hs1, hs2] at this; exact this
  have hsg : tx₁.signature = tx₂.signature := by have := congrArg TxPos.signature hpos_eq; simp only [txEventsPos, hsg1, hsg2] at this; exact this
  simp [indexedTxPos, hs, hsg]

theorem prop13_message_vs_output_tag_semantics
    (cs : CommittedState) (tx : IndexedTx) (tag : Hash32)
    (htx : tx ∈ allCommittedTxs cs)
    (hmsg : ∃ e ∈ tx.events, ∃ m ∈ e.messages, m.viewTag = tag)
    (_hno_out : ∀ e ∈ tx.events, ∀ o ∈ e.outputs, o.viewTag ≠ tag) :
    (∃ v ∈ canonicalByTags cs [tag] none {}, v.slot = tx.slot ∧ v.signature = tx.signature) ∧
    (∀ tx' ∈ allCommittedTxs cs,
      (∀ e ∈ tx'.events, ∀ o ∈ e.outputs, o.viewTag ≠ tag) →
      ∀ v ∈ canonicalEncryptedUtxos cs [tag] none {},
        txOutputsPos v ≠ indexedTxPos tx' ∨ ∃ tx'' ∈ allCommittedTxs cs, indexedTxPos tx'' = indexedTxPos tx' ∧ ∃ e ∈ tx''.events, ∃ o ∈ e.outputs, o.viewTag = tag) := by
  constructor
  · have hm : tx.events.any (eventMatchesTags [tag] none) = true := by
      rcases hmsg with ⟨e, he, m, hm, htag⟩
      apply List.any_eq_true.mpr; refine ⟨e, he, ?_⟩
      simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
      apply Bool.or_eq_true_iff.mpr; right; exact List.any_eq_true.mpr ⟨m, hm, by simp [htag]⟩
    exact (prop10_complete_matching_history cs tx htx {} (by simp [SlotFilter.contains])).1 [tag] none hm
  · intro tx' _ hno v hv
    rcases List.mem_filterMap.mp hv with ⟨tx'', htx'', hsome⟩
    have hpos := utxo_entry_pos cs.knownTrees [tag] none {} tx'' v hsome
    by_cases hpeq : indexedTxPos tx'' = indexedTxPos tx'
    · right
      refine ⟨tx'', htx'', hpeq, ?_⟩
      simp only [SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      generalize hm : (tx''.events.flatMap _) = m at hsome
      cases hem : m.isEmpty with
      | true => simp [hem] at hsome
      | false =>
          cases m with
          | nil => cases hem
          | cons head _ =>
              have hhead : head ∈ tx''.events.flatMap (fun e =>
                  if !ringMatches none e then []
                  else (if ([tag] : List Hash32).isEmpty && (none : Option RingFilter).isSome then e.outputs
                        else e.outputs.filter (fun o => ([tag] : List Hash32).contains o.viewTag)).map (fun o =>
                          ({ slot := tx''.slot, signature := tx''.signature,
                             outputSlot := hydrateOutputSlot cs.knownTrees o,
                             txViewingPk := e.txViewingPk, salt := e.salt } : EncryptedUtxoView))) := by
                rw [hm]; simp
              rcases List.mem_flatMap.mp hhead with ⟨e, he, hmem_e⟩
              simp only [ringMatches, Bool.not_true, Bool.false_eq_true, ↓reduceIte, List.isEmpty_cons,
                Option.isSome_none, Bool.and_self, List.mem_map, List.mem_filter] at hmem_e
              rcases hmem_e with ⟨o, ⟨ho, hcont⟩, _⟩
              exact ⟨e, he, o, ho, by simpa using hcont⟩
    · left; rw [hpos]; exact hpeq

theorem prop14_sibling_events_preserved
    (cs : CommittedState) (tx : IndexedTx) (htx : tx ∈ allCommittedTxs cs) :
    (∀ tags, tx.events.any (eventMatchesTags tags none) = true →
      { slot := tx.slot, signature := tx.signature,
        events := tx.events.map (hydrateEvent cs tx.slot tx.signature) } ∈
        canonicalByTags cs tags none {}) ∧
    (∀ nullifiers, tx.events.any (eventMatchesNullifiers nullifiers) = true →
      { slot := tx.slot, signature := tx.signature,
        events := tx.events.map (hydrateEvent cs tx.slot tx.signature) } ∈
        canonicalByNullifiers cs nullifiers {}) := by
  constructor
  · intro tags hm
    unfold canonicalByTags
    refine List.mem_filterMap.mpr ⟨tx, htx, ?_⟩
    simp only [SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hm]
    have hfilt : tx.events.filter (ringMatches none) = tx.events := by
      rw [List.filter_eq_self]; intro _ _; rfl
    rw [hfilt]
  · intro nullifiers hm
    unfold canonicalByNullifiers
    exact List.mem_filterMap.mpr ⟨tx, htx, by simp [SlotFilter.contains, hm]⟩

/-- **Property 15 (Strengthened — Finding #13)**: Ring filters enforce
validation, event visibility, AND ring-scoped transaction selection:
(a) `tags = []` without a ring filter is rejected;
(b) `tags = []` with an explicit ring filter passes validation;
(c) every returned event carries `ringConfig = some rf.derivedConfig`;
(d) a transaction whose matching tag appears ONLY in other rings (no event in
    `rf` matches `tags`) is NEVER selected in `canonicalByTags cs tags (some rf) sf`
    even if it has sibling events in `rf` without matching tags. -/
theorem prop15_ring_filter_selection_and_visibility
    (s : IndexerState) (hr : Reachable photonSTS s) (rf : RingFilter) :
    (∀ limit, validateTagsRequest { tags := [], ringFilter := none, limit := limit } ≠ none) ∧
    (validateTagsRequest { tags := [], ringFilter := some rf, limit := 10 } = none) ∧
    (∀ tags sf v, v ∈ canonicalByTags s.committed tags (some rf) sf →
      ∀ ev ∈ v.events, ev.ringConfig = some rf.derivedConfig) ∧
    (∀ tags sf tx, tx ∈ allCommittedTxs s.committed →
      (∀ e ∈ tx.events, e.ringConfig = some rf.derivedConfig →
        (tags.isEmpty = false ∧
         (∀ o ∈ e.outputs, o.viewTag ∉ tags) ∧
         (∀ m ∈ e.messages, m.viewTag ∉ tags))) →
      ∀ v ∈ canonicalByTags s.committed tags (some rf) sf,
        txEventsPos v ≠ indexedTxPos tx) := by
  have hwf := reachable_committedStateWF hr
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro limit
    unfold validateTagsRequest resolveRequestToken validateLimit
    by_cases hlim : (MIN_PAGE_LIMIT ≤ limit && limit ≤ PAGE_LIMIT) = true
    · simp [hlim]
    · simp [hlim]
  · rfl
  · intro tags sf v hv ev hev
    rcases List.mem_filterMap.mp hv with ⟨tx, _, hsome⟩
    by_cases hsf : sf.contains tx.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      by_cases hm : tx.events.any (eventMatchesTags tags (some rf)) = true
      · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
        rw [← hsome] at hev
        rcases List.mem_map.mp hev with ⟨e, he, rfl⟩
        have hrm := (List.mem_filter.mp he).2
        simp only [ringMatches, beq_iff_eq] at hrm; exact hrm
      · simp [hm] at hsome
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome
  · intro tags sf tx htx hno_rf_match v hv hpos_eq
    rcases List.mem_filterMap.mp hv with ⟨tx', htx', hsome⟩
    by_cases hsf : sf.contains tx'.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      by_cases hm : tx'.events.any (eventMatchesTags tags (some rf)) = true
      · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
        have htx'_pos : indexedTxPos tx' = indexedTxPos tx := by
          rw [← hpos_eq, ← hsome]; rfl
        -- Strict sortedness of allCommittedTxs implies equal TxPos -> equal IndexedTx!
        have htx_eq : tx' = tx := by
          have hall := allCommittedTxs_strictlySorted hwf
          have hgo : ∀ (ls : List IndexedTx),
              listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b)) ls = true →
              ∀ a ∈ ls, ∀ b ∈ ls, indexedTxPos a = indexedTxPos b → a = b := by
            intro ls; induction ls with
            | nil => intro _ _ ha; cases ha
            | cons x xs ih =>
                intro hls a ha b hb hp
                rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
                · rfl
                · have hlt := listStrictlySorted_head_lt_mem
                    (fun u v => txPosLt (indexedTxPos u) (indexedTxPos v))
                    (fun _ _ _ => txPosLt_trans) hls b hb'
                  rw [hp, txPosLt_irrefl] at hlt; cases hlt
                · have hlt := listStrictlySorted_head_lt_mem
                    (fun u v => txPosLt (indexedTxPos u) (indexedTxPos v))
                    (fun _ _ _ => txPosLt_trans) hls a ha'
                  rw [← hp, txPosLt_irrefl] at hlt; cases hlt
                · exact ih (listStrictlySorted_tail hls) a ha' b hb' hp
          exact hgo (allCommittedTxs s.committed) hall tx' htx' tx htx htx'_pos
        subst htx_eq
        rcases List.any_eq_true.mp hm with ⟨e, he, hem⟩
        simp only [eventMatchesTags, ringMatches, Bool.and_eq_true, beq_iff_eq] at hem
        rcases hem with ⟨hrc, htag_or⟩
        rcases hno_rf_match e he hrc with ⟨hne_tags, hno_out, hno_msg⟩
        simp only [hne_tags, Bool.false_eq_true, ↓reduceIte, Bool.or_eq_true] at htag_or
        rcases htag_or with hout | hmsg
        · rcases List.any_eq_true.mp hout with ⟨o, ho, hcont⟩
          exact hno_out o ho (List.contains_iff_mem.mp hcont)
        · rcases List.any_eq_true.mp hmsg with ⟨m, hm', hcont⟩
          exact hno_msg m hm' (List.contains_iff_mem.mp hcont)
      · simp [hm] at hsome
    · have hsf' : sf.contains tx'.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome

private theorem signature_lookup_exact_for_tx
    {s : IndexerState} (hr : Reachable photonSTS s)
    {ctx : Context} (hctx : latestContext s.committed = some ctx)
    {tx : IndexedTx} (htx : tx ∈ allCommittedTxs s.committed) :
    ∃ view, evalQueryBySignature s.committed tx.signature = .ok view ∧
      view.events.map (·.transaction) = tx.events.map (hydrateEvent s.committed tx.slot tx.signature) ∧
      (∀ entry ∈ view.events, entry.transaction.eventIndex = some entry.wrapperEventIndex) := by
  have hwf := reachable_committedStateWF hr
  have huniq := reachable_uniqueSigs hr
  have hglobal_uniq_tx : ∀ t₁ ∈ allCommittedTxs s.committed, ∀ t₂ ∈ allCommittedTxs s.committed,
      t₁.signature = t₂.signature → t₁ = t₂ := by
    intro t₁ ht₁ t₂ ht₂ hsig_eq
    rcases List.mem_flatMap.mp ht₁ with ⟨b₁, hb₁, ht₁b⟩
    rcases List.mem_flatMap.mp ht₂ with ⟨b₂, hb₂, ht₂b⟩
    have hslot_eq := huniq b₁ hb₁ b₂ hb₂ t₁ ht₁b t₂ ht₂b hsig_eq
    have hpos_eq : indexedTxPos t₁ = indexedTxPos t₂ := by
      simp only [indexedTxPos, tx_slot_eq_block_slot hwf hb₁ ht₁b,
        tx_slot_eq_block_slot hwf hb₂ ht₂b, hslot_eq, hsig_eq]
    have hgo : ∀ (ls : List IndexedTx),
        listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b)) ls = true →
        ∀ a ∈ ls, ∀ b ∈ ls, indexedTxPos a = indexedTxPos b → a = b := by
      intro ls; induction ls with
      | nil => intro _ _ ha; cases ha
      | cons x xs ih =>
          intro hls a ha b hb hp
          rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
          · rfl
          · have hlt := listStrictlySorted_head_lt_mem
              (fun u v => txPosLt (indexedTxPos u) (indexedTxPos v))
              (fun _ _ _ => txPosLt_trans) hls b hb'
            rw [hp, txPosLt_irrefl] at hlt; cases hlt
          · have hlt := listStrictlySorted_head_lt_mem
              (fun u v => txPosLt (indexedTxPos u) (indexedTxPos v))
              (fun _ _ _ => txPosLt_trans) hls a ha'
            rw [← hp, txPosLt_irrefl] at hlt; cases hlt
          · exact ih (listStrictlySorted_tail hls) a ha' b hb' hp
    exact hgo (allCommittedTxs s.committed) (allCommittedTxs_strictlySorted hwf) t₁ ht₁ t₂ ht₂ hpos_eq
  have hflat_eq :
      (allCommittedTxs s.committed).flatMap (fun t =>
        if t.signature == tx.signature then
          t.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed t.slot t.signature e : IndexedEventEntry })
        else []) =
      tx.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed tx.slot tx.signature e : IndexedEventEntry }) := by
    have hgo2 : ∀ (ls : List IndexedTx),
        tx ∈ ls →
        (∀ a ∈ ls, a.signature = tx.signature → a = tx) →
        ls.Nodup →
        ls.flatMap (fun t =>
          if t.signature == tx.signature then
            t.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed t.slot t.signature e : IndexedEventEntry })
          else []) =
        tx.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed tx.slot tx.signature e : IndexedEventEntry }) := by
      intro ls; induction ls with
      | nil => intro hmem; cases hmem
      | cons a rest ih =>
          intro hmem honly hnd
          rw [List.nodup_cons] at hnd
          simp only [List.flatMap_cons]
          rcases List.mem_cons.mp hmem with rfl | hmem'
          · have hrest_nil :
                rest.flatMap (fun t =>
                  if t.signature == tx.signature then
                    t.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed t.slot t.signature e : IndexedEventEntry })
                  else []) = [] := by
              rw [List.flatMap_eq_nil_iff]; intro t ht
              by_cases hteq : (t.signature == tx.signature) = true
              · have := honly t (List.mem_cons_of_mem tx ht) (beq_iff_eq.mp hteq)
                subst this; exact absurd ht hnd.1
              · simp [hteq]
            rw [hrest_nil]; simp
          · by_cases haeq : (a.signature == tx.signature) = true
            · have := honly a (by simp) (beq_iff_eq.mp haeq)
              subst this; exact absurd hmem' hnd.1
            · simp only [haeq]
              exact ih hmem' (fun u hu => honly u (List.mem_cons_of_mem a hu)) hnd.2
    exact hgo2 (allCommittedTxs s.committed) htx
      (fun a ha hseq => hglobal_uniq_tx a ha tx htx hseq)
      (listStrictlySorted_nodup (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
        (fun _ => txPosLt_irrefl _) (fun _ _ _ => txPosLt_trans)
        (allCommittedTxs_strictlySorted hwf))
  refine ⟨{ context := ctx, outputTreeId := newestUnpausedTreeId s.committed.knownTrees,
            events := tx.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed tx.slot tx.signature e }) },
          ?_, ?_, ?_⟩
  · unfold evalQueryBySignature; rw [hctx, hflat_eq]
  · simp [List.map_map]
  · intro entry hentry
    rcases List.mem_map.mp hentry with ⟨e, _, rfl⟩
    rfl

/-- **Property 16 (Strengthened — Finding #14)**: Signature lookup agrees with
BOTH unfiltered tag history (`canonicalByTags ... none`) AND nullifier history
(`canonicalByNullifiers`), including `ringConfig`, `ringProgramId`, and wrapper
vs nested `eventIndex` equality. -/
theorem prop16_signature_lookup_agrees_with_history
    (s : IndexerState) (hr : Reachable photonSTS s)
    (ctx : Context) (hctx : latestContext s.committed = some ctx) :
    (∀ tags sf v, v ∈ canonicalByTags s.committed tags none sf →
      ∃ view, evalQueryBySignature s.committed v.signature = .ok view ∧
        view.events.map (·.transaction) = v.events ∧
        (∀ entry ∈ view.events, entry.transaction.eventIndex = some entry.wrapperEventIndex)) ∧
    (∀ nullifiers sf v, v ∈ canonicalByNullifiers s.committed nullifiers sf →
      ∃ view, evalQueryBySignature s.committed v.signature = .ok view ∧
        view.events.map (·.transaction) = v.events ∧
        (∀ entry ∈ view.events, entry.transaction.eventIndex = some entry.wrapperEventIndex)) := by
  constructor
  · intro tags sf v hv
    rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
    by_cases hsf : sf.contains tx.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      by_cases hm : tx.events.any (eventMatchesTags tags none) = true
      · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
        have hfilt : tx.events.filter (ringMatches none) = tx.events := by
          rw [List.filter_eq_self]; intro _ _; rfl
        rw [hfilt] at hsome
        rcases signature_lookup_exact_for_tx hr hctx htx with ⟨view, hok, hev, hidx⟩
        refine ⟨view, ?_, ?_, hidx⟩
        · rw [← hsome]; exact hok
        · rw [← hsome]; exact hev
      · simp [hm] at hsome
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome
  · intro nullifiers sf v hv
    rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
    by_cases hsf : sf.contains tx.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      by_cases hm : tx.events.any (eventMatchesNullifiers nullifiers) = true
      · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
        rcases signature_lookup_exact_for_tx hr hctx htx with ⟨view, hok, hev, hidx⟩
        refine ⟨view, ?_, ?_, hidx⟩
        · rw [← hsome]; exact hok
        · rw [← hsome]; exact hev
      · simp [hm] at hsome
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome

theorem prop17_nullifier_lookup_exact
    (cs : CommittedState) (nullifiers : List Hash32) (sf : SlotFilter)
    (v : TransactionEventsView) :
    v ∈ canonicalByNullifiers cs nullifiers sf ↔
      ∃ tx ∈ allCommittedTxs cs,
        sf.contains tx.slot = true ∧
        (∃ e ∈ tx.events, ∃ n ∈ e.nullifiers, n.nullifier ∈ nullifiers) ∧
        v = { slot := tx.slot, signature := tx.signature,
              events := tx.events.map (hydrateEvent cs tx.slot tx.signature) } := by
  unfold canonicalByNullifiers; rw [List.mem_filterMap]
  constructor
  · rintro ⟨tx, htx, hsome⟩
    by_cases hsf : sf.contains tx.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      by_cases hm : tx.events.any (eventMatchesNullifiers nullifiers) = true
      · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
        rcases List.any_eq_true.mp hm with ⟨e, he, hen⟩
        rcases List.any_eq_true.mp hen with ⟨n, hn, hnin⟩
        exact ⟨tx, htx, hsf, ⟨e, he, n, hn, List.contains_iff_mem.mp hnin⟩, hsome.symm⟩
      · simp [hm] at hsome
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome
  · rintro ⟨tx, htx, hsf, ⟨e, he, n, hn, hnin⟩, rfl⟩
    refine ⟨tx, htx, ?_⟩
    have hm : tx.events.any (eventMatchesNullifiers nullifiers) = true :=
      List.any_eq_true.mpr ⟨e, he, List.any_eq_true.mpr ⟨n, hn, by simpa using hnin⟩⟩
    simp [hsf, hm]

/-- **Property 18 (Strengthened — Finding #15)**: Exact `↔` characterization of
`canonicalEncryptedUtxos` establishing soundness, completeness, ring filtering,
and non-matching sibling output exclusion. -/
theorem prop18_encrypted_utxos_exact_outputs
    (cs : CommittedState) (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter) :
    (∀ out : EncryptedUtxoView,
      (∃ v ∈ canonicalEncryptedUtxos cs tags rf sf, out ∈ v.outputs) ↔
      ∃ tx ∈ allCommittedTxs cs,
        sf.contains tx.slot = true ∧
        ∃ e ∈ tx.events,
          ringMatches rf e = true ∧
          ∃ o ∈ e.outputs,
            ((tags.isEmpty && rf.isSome) = true ∨ o.viewTag ∈ tags) ∧
            out = { slot := tx.slot
                    signature := tx.signature
                    outputSlot := hydrateOutputSlot cs.knownTrees o
                    txViewingPk := e.txViewingPk
                    salt := e.salt }) := by
  intro out
  constructor
  · rintro ⟨v, hv, hout⟩
    rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
    by_cases hsf : sf.contains tx.slot = true
    · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
      generalize hm : (tx.events.flatMap _) = m at hsome
      cases hem : m.isEmpty with
      | true => simp [hem] at hsome
      | false =>
          simp only [hem, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hsome
          rw [← hsome] at hout; rw [← hm] at hout
          rcases List.mem_flatMap.mp hout with ⟨e, he, he_out⟩
          by_cases hrm : ringMatches rf e = true
          · simp only [hrm, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at he_out
            by_cases hemp : (tags.isEmpty && rf.isSome) = true
            · simp only [hemp, ↓reduceIte, List.mem_map] at he_out
              rcases he_out with ⟨o, ho, rfl⟩
              exact ⟨tx, htx, hsf, e, he, hrm, o, ho, Or.inl hemp, rfl⟩
            · simp only [hemp, Bool.false_eq_true, ↓reduceIte, List.mem_map, List.mem_filter] at he_out
              rcases he_out with ⟨o, ⟨ho, hcont⟩, rfl⟩
              exact ⟨tx, htx, hsf, e, he, hrm, o, ho, Or.inr (List.contains_iff_mem.mp hcont), rfl⟩
          · have hrm' : ringMatches rf e = false := Bool.eq_false_iff.mpr hrm
            simp [hrm'] at he_out
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf; simp [hsf'] at hsome
  · rintro ⟨tx, htx, hsf, e, he, hrm, o, ho, hmatch, rfl⟩
    let matched :=
      tx.events.flatMap (fun e' =>
        if !ringMatches rf e' then []
        else
          let outs := if tags.isEmpty && rf.isSome then e'.outputs
                      else e'.outputs.filter (fun o' => tags.contains o'.viewTag)
          outs.map (fun o' =>
            ({ slot := tx.slot, signature := tx.signature,
               outputSlot := hydrateOutputSlot cs.knownTrees o',
               txViewingPk := e'.txViewingPk, salt := e'.salt } : EncryptedUtxoView)))
    have hout_mem :
        ({ slot := tx.slot, signature := tx.signature,
           outputSlot := hydrateOutputSlot cs.knownTrees o,
           txViewingPk := e.txViewingPk, salt := e.salt } : EncryptedUtxoView) ∈ matched := by
      apply List.mem_flatMap.mpr
      refine ⟨e, he, ?_⟩
      simp only [hrm, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rcases hmatch with hemp | hmem_tag
      · simp only [hemp, ↓reduceIte, List.mem_map]
        exact ⟨o, ho, rfl⟩
      · by_cases hemp : (tags.isEmpty && rf.isSome) = true
        · simp only [hemp, ↓reduceIte, List.mem_map]; exact ⟨o, ho, rfl⟩
        · simp only [hemp, Bool.false_eq_true, ↓reduceIte, List.mem_map, List.mem_filter]
          exact ⟨o, ⟨ho, List.contains_iff_mem.mpr hmem_tag⟩, rfl⟩
    have hne : matched.isEmpty = false := by
      cases hm : matched with
      | nil => rw [hm] at hout_mem; cases hout_mem
      | cons _ _ => rfl
    refine ⟨{ slot := tx.slot, signature := tx.signature, outputs := matched }, ?_, hout_mem⟩
    unfold canonicalEncryptedUtxos
    refine List.mem_filterMap.mpr ⟨tx, htx, ?_⟩
    simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    change (if matched.isEmpty then none else some ({ slot := tx.slot, signature := tx.signature, outputs := matched } : TransactionOutputsView)) = _
    simp [hne]

end Photon.HistoryProofs

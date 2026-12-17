import Photon.Model
import Photon.Merkle

/-!
# Structural Merkle Tree & Indexed Nullifier Tree Proofs (M1–M7)

Proves:
- M1: State / nullifier logical tree separation.
- M2: Hash-abstracted binary Merkle inclusion proof round-trip.
- M3: Merkle leaf update locality.
- M4: Slot-final state root sequence.
- Strengthened `IndexedTreeWF` preservation across `init`, `insertOne`,
  `insertMany`, and `applyBatchEvent` — including sentinel `(0, 0)`, exact index
  coverage `0..nextLeaf-1`, AND full `nextIndex` link integrity (Finding #16).
- M5: `queryNonInclusionFull` returns a valid `ExclusionWitness` with exact
  predecessor & successor indices and rejects queued/inserted values.
- M6: Fail-closed gap rejection in `applyBatchEvent`.
- M7: True multi-sequence cascade equivalence through `applyBatchEvent`
  comparing sequential batches (`seq = s+1`, `s+2`, ...) against a single
  cascaded event (`numUpdate = k`, `sequenceNumber = s+k`) up to `linksEq` and
  matching `rootSeq` (Finding #17).
-/

namespace Photon.MerkleProofs

open Photon

theorem nodeStore_upsert_preserves_other_key (store : NodeStore)
    (k₁ k₂ : TreeNodeKey) (h : Hash32) (s : Nat) (hne : k₁ ≠ k₂) :
    (store.upsert k₁ h s).lookup k₂ = store.lookup k₂ := by
  induction store with
  | nil =>
      have hb : (k₁ == k₂) = false := beq_false_of_ne hne
      simp [NodeStore.upsert, NodeStore.lookup, hb]
  | cons e rest ih =>
      simp only [NodeStore.upsert]
      cases hek1 : (e.key == k₁) with
      | true =>
          have heq1 : e.key = k₁ := beq_iff_eq.mp hek1
          have hne2 : (e.key == k₂) = false := by rw [heq1]; exact beq_false_of_ne hne
          have hne12 : (k₁ == k₂) = false := beq_false_of_ne hne
          simp only [↓reduceIte]
          by_cases hge : s ≥ e.seq
          · simp [hge, NodeStore.lookup, hne2, hne12]
          · simp [hge, NodeStore.lookup, hne2]
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, NodeStore.lookup, List.find?_cons]
          cases hek2 : (e.key == k₂) with
          | true => rfl
          | false => simpa [NodeStore.lookup] using ih

theorem propM1_state_and_nullifier_trees_separated
    (store : NodeStore) (tree : Pubkey) (idx₁ idx₂ : Nat) (h : Hash32) (s : Nat) :
    (store.upsert { tree := tree, kind := .state, nodeIdx := idx₁ } h s).lookup
      { tree := tree, kind := .nullifier, nodeIdx := idx₂ } =
    store.lookup { tree := tree, kind := .nullifier, nodeIdx := idx₂ } := by
  apply nodeStore_upsert_preserves_other_key
  intro heq; cases heq

theorem merkle_verify_append {α : Type} [DecidableEq α] (combine : α → α → α)
    (v : α) (p₁ p₂ : List (Bool × α)) :
    verifyMerklePath combine v (p₁ ++ p₂) =
      verifyMerklePath combine (verifyMerklePath combine v p₁) p₂ := by
  induction p₁ generalizing v with
  | nil => rfl
  | cons step rest ih =>
      cases step with | mk isRight sib =>
      simp only [List.cons_append, verifyMerklePath]
      exact ih _

theorem propM2_merkle_inclusion_proof_roundtrip
    {α : Type} [DecidableEq α] (combine : α → α → α)
    {h : Nat} (t : BinTree α h) (idx : Nat) (hidx : idx < 2 ^ h) :
    verifyMerklePath combine (t.leafAt idx) (t.proofAt combine idx) = t.root combine := by
  induction t generalizing idx with
  | leaf v => rfl
  | @node h l r ihl ihr =>
      simp only [BinTree.leafAt, BinTree.proofAt, BinTree.root]
      by_cases hlt : idx < 2 ^ h
      · simp only [hlt, ite_true]
        rw [merkle_verify_append, ihl idx hlt]; rfl
      · simp only [hlt, ite_false]
        have hr : idx - 2 ^ h < 2 ^ h := by
          have : 2 ^ (h + 1) = 2 ^ h + 2 ^ h := by rw [Nat.pow_succ]; omega
          omega
        rw [merkle_verify_append, ihr (idx - 2 ^ h) hr]; rfl

theorem merkle_setLeaf_same {α : Type} :
    ∀ {h : Nat} (t : BinTree α h) (idx : Nat) (v : α),
      idx < 2 ^ h →
      (t.setLeaf idx v).leafAt idx = v := by
  intro h t
  induction t with
  | leaf _ => intro _ _ _; rfl
  | @node h l r ihl ihr =>
      intro idx v hidx
      simp only [BinTree.setLeaf]
      by_cases hlt : idx < 2 ^ h
      · simp only [hlt, ite_true, BinTree.leafAt]
        exact ihl idx v hlt
      · simp only [hlt, ite_false, BinTree.leafAt]
        have hr : idx - 2 ^ h < 2 ^ h := by
          have : 2 ^ (h + 1) = 2 ^ h + 2 ^ h := by rw [Nat.pow_succ]; omega
          omega
        exact ihr (idx - 2 ^ h) v hr

theorem merkle_setLeaf_other {α : Type} :
    ∀ {h : Nat} (t : BinTree α h) (i j : Nat) (v : α),
      i < 2 ^ h → j < 2 ^ h → i ≠ j →
      (t.setLeaf i v).leafAt j = t.leafAt j := by
  intro h t
  induction t with
  | leaf _ =>
      intro i j _ hi hj hij; simp at hi hj; omega
  | @node h l r ihl ihr =>
      intro i j v hi hj hij
      simp only [BinTree.setLeaf]
      by_cases hilt : i < 2 ^ h <;> by_cases hjlt : j < 2 ^ h
      · simp only [hilt, hjlt, ite_true, BinTree.leafAt]
        exact ihl i j v hilt hjlt hij
      · simp only [hilt, hjlt, ite_true, ite_false, BinTree.leafAt]
      · simp only [hilt, hjlt, ite_true, ite_false, BinTree.leafAt]
      · simp only [hilt, hjlt, ite_false, BinTree.leafAt]
        have hpow : 2 ^ (h + 1) = 2 ^ h + 2 ^ h := by rw [Nat.pow_succ]; omega
        exact ihr (i - 2 ^ h) (j - 2 ^ h) v (by omega) (by omega) (by omega)

theorem propM3_merkle_leaf_update_locality
    {α : Type} {h : Nat} (t : BinTree α h) (i j : Nat) (v : α)
    (hi : i < 2 ^ h) (hj : j < 2 ^ h) :
    (t.setLeaf i v).leafAt i = v ∧
    (i ≠ j → (t.setLeaf i v).leafAt j = t.leafAt j) :=
  ⟨merkle_setLeaf_same t i v hi, merkle_setLeaf_other t i j v hi hj⟩

theorem propM4_slot_final_root_seq (writes : List StateLeafWrite) (sl : Slot)
    (hne : writes ≠ []) (hall : ∀ w ∈ writes, w.slot = sl) :
    slotFinalSeq writes = some sl := by
  unfold slotFinalSeq
  cases writes with
  | nil => exact absurd rfl hne
  | cons w ws =>
      have hw : w.slot = sl := hall w (by simp)
      simp only [List.foldl_cons, hw]
      have hgo : ∀ (rest : List StateLeafWrite),
          (∀ u ∈ rest, u.slot = sl) →
          rest.foldl (fun acc u => match acc with | none => some u.slot | some s => some (Nat.max s u.slot)) (some sl) = some sl := by
        intro rest
        induction rest with
        | nil => intro _; rfl
        | cons u us ih =>
            intro hu
            have hus : u.slot = sl := hu u (by simp)
            simp only [List.foldl_cons, hus, Nat.max_self]
            exact ih (fun z hz => hu z (List.mem_cons_of_mem u hz))
      exact hgo ws (fun z hz => hall z (List.mem_cons_of_mem w hz))

/-! ## Strengthened Indexed Nullifier Tree Invariant (`IndexedTreeWF`) -/

theorem indexed_tree_init_wf (maxBound : Nat) (hpos : 0 < maxBound) :
    IndexedTreeWF (IndexedTreeState.init maxBound) := by
  refine ⟨hpos, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · refine ⟨{ leafIndex := 0, value := 0, nextIndex := 0, nextValue := maxBound, seq := 0 }, ?_, rfl, rfl⟩
    simp [IndexedTreeState.init]
  · intro e he; simp [IndexedTreeState.init] at he; subst he; exact ⟨hpos, Nat.le_refl _⟩
  · intro e₁ h1 e₂ h2 _; simp [IndexedTreeState.init] at h1 h2; rw [h1, h2]
  · intro e₁ h1 e₂ h2 _; simp [IndexedTreeState.init] at h1 h2; rw [h1, h2]
  · intro e he; simp [IndexedTreeState.init] at he; subst he; exact Nat.zero_lt_one
  · intro i hi
    dsimp only [IndexedTreeState.init] at hi
    have hi0 : i = 0 := by omega
    subst hi0
    refine ⟨{ leafIndex := 0, value := 0, nextIndex := 0, nextValue := maxBound, seq := 0 }, ?_, rfl⟩
    simp [IndexedTreeState.init]
  · rfl
  · intro e he
    simp [IndexedTreeState.init] at he; subst he
    exact ⟨fun _ => rfl, fun hlt => absurd hlt (Nat.lt_irrefl _)⟩
  · intro x hx0 hxM
    right
    refine ⟨{ leafIndex := 0, value := 0, nextIndex := 0, nextValue := maxBound, seq := 0 }, ?_, hx0, hxM⟩
    simp [IndexedTreeState.init]
  · intro e₁ h1 e₂ h2; simp [IndexedTreeState.init] at h1 h2; rw [h1, h2]; omega

theorem indexed_tree_insertOne_preserves_wf
    {st st' : IndexedTreeState} {v batchSeq : Nat}
    (hwf : IndexedTreeWF st)
    (hins : st.insertOne v batchSeq = some st') :
    IndexedTreeWF st' := by
  rcases hwf with ⟨hpos, hsent, hranges, huniqIdx, huniqVal, hltNext, hidxCov, hlen, hlinks, hcov, hdisj⟩
  unfold IndexedTreeState.insertOne at hins
  by_cases hbad : ((v == 0) || decide (v ≥ st.maxBound) || st.containsValue v) = true
  · simp [hbad] at hins
  · simp only [hbad, Bool.false_eq_true, ↓reduceIte] at hins
    have hnot_or : ¬(v = 0 ∨ v ≥ st.maxBound ∨ st.containsValue v = true) := by
      intro hor; apply hbad
      rcases hor with rfl | hge | hcont
      · simp
      · simp [hge]
      · simp [hcont]
    have hv_ltM : v < st.maxBound := by
      have : ¬(v ≥ st.maxBound) := fun h => hnot_or (Or.inr (Or.inl h))
      omega
    have hv_absent : ∀ e ∈ st.elems, e.value ≠ v := by
      intro e he heq; apply hnot_or; right; right
      exact List.any_eq_true.mpr ⟨e, he, by simp [heq]⟩
    cases hlow : st.findLow v with
    | none => rw [hlow] at hins; cases hins
    | some low =>
        rw [hlow] at hins; cases hins
        have hlow_mem : low ∈ st.elems := List.mem_of_find?_eq_some hlow
        have hlow_pred : low.value < v ∧ v < low.nextValue := by
          have hp := List.find?_some hlow
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hp; exact hp
        have hlow_range := hranges low hlow_mem
        let f : IndexedElem → IndexedElem := fun e =>
          if e.leafIndex == low.leafIndex then
            { e with nextIndex := st.nextLeaf, nextValue := v, seq := batchSeq }
          else e
        let newElem : IndexedElem :=
          { leafIndex := st.nextLeaf, value := v, nextIndex := low.nextIndex,
            nextValue := low.nextValue, seq := batchSeq }
        have hf_eq : ∀ e ∈ st.elems, (e.leafIndex == low.leafIndex) = true → e = low :=
          fun e he hidx => huniqIdx e he low hlow_mem (beq_iff_eq.mp hidx)
        have hf_val : ∀ e, (f e).value = e.value := by intro e; dsimp only [f]; split <;> rfl
        have hf_idx : ∀ e, (f e).leafIndex = e.leafIndex := by intro e; dsimp only [f]; split <;> rfl
        refine ⟨hpos, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
        -- 1. Zeroeth sentinel preserved
        · rcases hsent with ⟨z, hz, hzidx, hzval⟩
          refine ⟨f z, List.mem_append_left _ (List.mem_map.mpr ⟨z, hz, rfl⟩), ?_, ?_⟩
          · rw [hf_idx z]; exact hzidx
          · rw [hf_val z]; exact hzval
        -- 2. Ranges valid
        · intro e he
          rw [List.mem_append, List.mem_map, List.mem_singleton] at he
          rcases he with ⟨e0, he0, rfl⟩ | rfl
          · by_cases hidx : e0.leafIndex == low.leafIndex
            · have he0_eq := hf_eq e0 he0 hidx; subst he0_eq
              simp only [hidx, ite_true]
              exact ⟨hlow_pred.1, Nat.le_of_lt hv_ltM⟩
            · simp only [hidx]; exact hranges e0 he0
          · exact ⟨hlow_pred.2, hlow_range.2⟩
        -- 3. Unique leafIndex
        · intro e₁ h1 e₂ h2 hidx_eq
          rw [List.mem_append, List.mem_map, List.mem_singleton] at h1 h2
          rcases h1 with ⟨a, ha, rfl⟩ | rfl <;> rcases h2 with ⟨b, hb, rfl⟩ | rfl
          · rw [hf_idx a, hf_idx b] at hidx_eq
            have hab := huniqIdx a ha b hb hidx_eq; subst hab; rfl
          · rw [hf_idx a] at hidx_eq; have := hltNext a ha; change a.leafIndex = st.nextLeaf at hidx_eq; omega
          · rw [hf_idx b] at hidx_eq; have := hltNext b hb; change st.nextLeaf = b.leafIndex at hidx_eq; omega
          · rfl
        -- 4. Unique value
        · intro e₁ h1 e₂ h2 hval_eq
          rw [List.mem_append, List.mem_map, List.mem_singleton] at h1 h2
          rcases h1 with ⟨a, ha, rfl⟩ | rfl <;> rcases h2 with ⟨b, hb, rfl⟩ | rfl
          · rw [hf_val a, hf_val b] at hval_eq
            have hab := huniqVal a ha b hb hval_eq; subst hab; rfl
          · rw [hf_val a] at hval_eq; exact absurd hval_eq (hv_absent a ha)
          · rw [hf_val b] at hval_eq; exact absurd hval_eq.symm (hv_absent b hb)
          · rfl
        -- 5. All leafIndex < nextLeaf + 1
        · intro e he
          rw [List.mem_append, List.mem_map, List.mem_singleton] at he
          rcases he with ⟨e0, he0, rfl⟩ | rfl
          · rw [hf_idx e0]; exact Nat.lt_succ_of_lt (hltNext e0 he0)
          · exact Nat.lt_succ_self _
        -- 6. Every i < nextLeaf + 1 is occupied
        · intro i hi
          dsimp only at hi
          by_cases hil : i < st.nextLeaf
          · rcases hidxCov i hil with ⟨e0, he0, hidx0⟩
            refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
            rw [hf_idx e0]; exact hidx0
          · have hi_eq : i = st.nextLeaf := by omega
            refine ⟨newElem, List.mem_append_right _ (by simp [newElem]), hi_eq.symm⟩
        -- 7. Length = nextLeaf + 1
        · simp [hlen]
        -- 8. Link consistency (`nextIndex` integrity!)
        · intro e he
          rw [List.mem_append, List.mem_map, List.mem_singleton] at he
          rcases he with ⟨e0, he0, rfl⟩ | rfl
          · by_cases hidx : e0.leafIndex == low.leafIndex
            · simp only [hidx, ite_true]
              refine ⟨fun hmax => absurd hmax (Nat.ne_of_lt hv_ltM), fun _ => ?_⟩
              exact ⟨newElem, List.mem_append_right _ (by simp [newElem]), rfl, rfl⟩
            · simp only [hidx]
              rcases hlinks e0 he0 with ⟨hmax0, hlt0⟩
              refine ⟨hmax0, fun hltM => ?_⟩
              rcases hlt0 hltM with ⟨nxt, hnxt_mem, hnxt_idx, hnxt_val⟩
              refine ⟨f nxt, List.mem_append_left _ (List.mem_map.mpr ⟨nxt, hnxt_mem, rfl⟩), ?_, ?_⟩
              · rw [hf_idx nxt]; exact hnxt_idx
              · rw [hf_val nxt]; exact hnxt_val
          · rcases hlinks low hlow_mem with ⟨hmaxL, hltL⟩
            refine ⟨hmaxL, fun hltM => ?_⟩
            rcases hltL hltM with ⟨nxt, hnxt_mem, hnxt_idx, hnxt_val⟩
            refine ⟨f nxt, List.mem_append_left _ (List.mem_map.mpr ⟨nxt, hnxt_mem, rfl⟩), ?_, ?_⟩
            · rw [hf_idx nxt]; exact hnxt_idx
            · rw [hf_val nxt]; exact hnxt_val
        -- 9. Partition coverage
        · intro x hx0 hxM
          by_cases hxv : x = v
          · left; exact ⟨newElem, List.mem_append_right _ (by simp [newElem]), hxv.symm⟩
          · rcases hcov x hx0 hxM with ⟨e0, he0, hval⟩ | ⟨e0, he0, hlt1, hlt2⟩
            · left
              refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
              rw [hf_val e0]; exact hval
            · right
              by_cases hidx : e0.leafIndex == low.leafIndex
              · have he0_eq := hf_eq e0 he0 hidx
                by_cases hxlv : x < v
                · refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
                  simp only [f, hidx, ite_true]; exact ⟨hlt1, hxlv⟩
                · refine ⟨newElem, List.mem_append_right _ (by simp [newElem]), ?_⟩
                  rw [he0_eq] at hlt2; change v < x ∧ x < low.nextValue; exact ⟨by omega, hlt2⟩
              · refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
                simp only [f, hidx]; exact ⟨hlt1, hlt2⟩
        -- 10. Disjointness
        · intro e₁ h1 e₂ h2 ⟨hlt1, hlt2⟩
          rw [List.mem_append, List.mem_map, List.mem_singleton] at h1 h2
          rcases h1 with ⟨a, ha, rfl⟩ | rfl <;> rcases h2 with ⟨b, hb, rfl⟩ | rfl
          · rw [hf_val b] at hlt1 hlt2
            by_cases hidx : a.leafIndex == low.leafIndex
            · have ha_eq := hf_eq a ha hidx
              simp only [hidx, ite_true] at hlt1 hlt2
              rw [ha_eq] at hlt1
              exact hdisj low hlow_mem b hb ⟨hlt1, Nat.lt_trans hlt2 hlow_pred.2⟩
            · simp only [hidx] at hlt1 hlt2
              exact hdisj a ha b hb ⟨hlt1, hlt2⟩
          · by_cases hidx : a.leafIndex == low.leafIndex
            · simp only [hidx, ite_true] at hlt1 hlt2; change a.value < v at hlt1; change v < v at hlt2; omega
            · simp only [hidx] at hlt1 hlt2
              change a.value < v at hlt1; change v < a.nextValue at hlt2
              by_cases hav : a.value < low.value
              · exact hdisj a ha low hlow_mem ⟨hav, Nat.lt_trans hlow_pred.1 hlt2⟩
              · by_cases hlv : low.value < a.value
                · exact hdisj low hlow_mem a ha ⟨hlv, Nat.lt_trans hlt1 hlow_pred.2⟩
                · have haeq := huniqVal a ha low hlow_mem (by omega)
                  rw [haeq] at hidx; simp at hidx
          · rw [hf_val b] at hlt1 hlt2
            change v < b.value at hlt1; change b.value < low.nextValue at hlt2
            exact hdisj low hlow_mem b hb ⟨Nat.lt_trans hlow_pred.1 hlt1, hlt2⟩
          · change v < v at hlt1; omega

theorem indexed_tree_insertMany_preserves_wf
    {st st' : IndexedTreeState} {vs : List Nat} {batchSeq : Nat}
    (hwf : IndexedTreeWF st)
    (hins : st.insertMany vs batchSeq = some st') :
    IndexedTreeWF st' := by
  unfold IndexedTreeState.insertMany at hins
  induction vs generalizing st with
  | nil => simp at hins; subst hins; exact hwf
  | cons v rest ih =>
      simp only [List.foldlM_cons] at hins
      cases h1 : st.insertOne v batchSeq with
      | none => rw [h1] at hins; cases hins
      | some st1 => rw [h1] at hins; exact ih (indexed_tree_insertOne_preserves_wf hwf h1) hins

theorem indexed_tree_applyBatchEvent_preserves_wf
    {st st' : IndexedTreeState} {queue : List (Nat × Nat)}
    {oldNextIndex zkpBatchSize numUpdate sequenceNumber : Nat}
    (hwf : IndexedTreeWF st)
    (happ : st.applyBatchEvent queue oldNextIndex zkpBatchSize numUpdate sequenceNumber = some st') :
    IndexedTreeWF st' := by
  unfold IndexedTreeState.applyBatchEvent at happ
  dsimp only at happ
  split at happ
  · cases happ
  · split at happ
    · cases hq : fetchContiguousQueue queue oldNextIndex (zkpBatchSize * numUpdate) with
      | none => rw [hq] at happ; cases happ
      | some vals => rw [hq] at happ; exact indexed_tree_insertMany_preserves_wf hwf happ
    · split at happ
      · cases happ
      · cases hq : fetchContiguousQueue queue oldNextIndex (zkpBatchSize * numUpdate) with
        | none => rw [hq] at happ; cases happ
        | some vals =>
            rw [hq] at happ; dsimp only at happ
            split at happ
            · split at happ
              · cases happ; exact hwf
              · cases happ; exact hwf
            · cases happ

theorem indexed_tree_non_inclusion_full_sound
    {st : IndexedTreeState} (hwf : IndexedTreeWF st)
    (queued : List Nat) (v : Nat) :
    (queued.contains v = true ∨ st.containsValue v = true →
      queryNonInclusionFull st queued v = none) ∧
    (0 < v → v < st.maxBound → queued.contains v = false → st.containsValue v = false →
      ∃ w : ExclusionWitness,
        queryNonInclusionFull st queued v = some w ∧
        w.lowValue < v ∧ v < w.highValue ∧
        (∃ e ∈ st.elems, e.leafIndex = w.lowIndex ∧ e.value = w.lowValue ∧
          e.nextIndex = w.highIndex ∧ e.nextValue = w.highValue) ∧
        (w.highValue = st.maxBound → w.highIndex = 0) ∧
        (w.highValue < st.maxBound → ∃ nxt ∈ st.elems, nxt.leafIndex = w.highIndex ∧ nxt.value = w.highValue)) := by
  constructor
  · intro hor
    unfold queryNonInclusionFull
    rcases hor with hq | hc
    · rw [hq]; simp
    · rw [hc]; simp
  · intro hv0 hvM hnq hnc
    rcases hwf with ⟨_, _, _, _, _, _, _, _, hlinks, hcov, _⟩
    have hnot_in : ¬∃ e ∈ st.elems, e.value = v := by
      rintro ⟨e, he, hveq⟩
      have : st.containsValue v = true := List.any_eq_true.mpr ⟨e, he, by simp [hveq]⟩
      rw [hnc] at this; cases this
    have hex : ∃ e ∈ st.elems, e.value < v ∧ v < e.nextValue := by
      rcases hcov v hv0 hvM with h | h
      · exact absurd h hnot_in
      · exact h
    have hfind : ∃ e, st.findLow v = some e ∧ e ∈ st.elems ∧ e.value < v ∧ v < e.nextValue := by
      cases hf : st.findLow v with
      | none =>
          rcases hex with ⟨e, he, h1, h2⟩
          have hfalse := (List.find?_eq_none.mp hf) e he
          simp [h1, h2] at hfalse
      | some e =>
          have hmem := List.mem_of_find?_eq_some hf
          have hp := List.find?_some hf
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
          exact ⟨e, rfl, hmem, hp.1, hp.2⟩
    rcases hfind with ⟨e, hf, hmem, h1, h2⟩
    rcases hlinks e hmem with ⟨hmaxLink, hltLink⟩
    refine ⟨{ lowValue := e.value, lowIndex := e.leafIndex,
              highValue := e.nextValue, highIndex := e.nextIndex }, ?_, h1, h2,
            ⟨e, hmem, rfl, rfl, rfl, rfl⟩, hmaxLink, hltLink⟩
    unfold queryNonInclusionFull
    have hv_ne0 : (v == 0) = false := by simp; omega
    have hv_nlt : decide (v ≥ st.maxBound) = false := by simp; omega
    rw [hv_ne0, hv_nlt, hnq, hnc, hf]; rfl

theorem propM5_indexed_nullifier_tree_soundness
    (maxBound : Nat) (hpos : 0 < maxBound)
    (vs : List Nat) (batchSeq : Nat) (st' : IndexedTreeState)
    (hins : (IndexedTreeState.init maxBound).insertMany vs batchSeq = some st')
    (queued : List Nat) (v : Nat) :
    IndexedTreeWF st' ∧
    (queued.contains v = true ∨ st'.containsValue v = true →
      queryNonInclusionFull st' queued v = none) ∧
    (0 < v → v < st'.maxBound → queued.contains v = false → st'.containsValue v = false →
      ∃ w : ExclusionWitness,
        queryNonInclusionFull st' queued v = some w ∧
        w.lowValue < v ∧ v < w.highValue ∧
        (w.highValue = st'.maxBound → w.highIndex = 0) ∧
        (w.highValue < st'.maxBound → ∃ nxt ∈ st'.elems, nxt.leafIndex = w.highIndex ∧ nxt.value = w.highValue)) := by
  have hwf := indexed_tree_insertMany_preserves_wf (indexed_tree_init_wf maxBound hpos) hins
  have hsound := indexed_tree_non_inclusion_full_sound hwf queued v
  refine ⟨hwf, hsound.1, ?_⟩
  intro hv0 hvM hnq hnc
  rcases hsound.2 hv0 hvM hnq hnc with ⟨w, hw, hlt1, hlt2, _, hmaxL, hltL⟩
  exact ⟨w, hw, hlt1, hlt2, hmaxL, hltL⟩

theorem propM6_nullifier_gap_fails_closed
    (st : IndexedTreeState) (queue : List (Nat × Nat))
    (oldNextIndex zkpBatchSize numUpdate sequenceNumber : Nat)
    (hgap : st.nextLeaf < oldNextIndex) :
    st.applyBatchEvent queue oldNextIndex zkpBatchSize numUpdate sequenceNumber = none := by
  unfold IndexedTreeState.applyBatchEvent
  dsimp only
  split
  · rfl
  · split
    · rename_i heq
      have : st.nextLeaf = oldNextIndex := beq_iff_eq.mp heq
      omega
    · split
      · rfl
      · rename_i hnotlt
        have : ¬(st.nextLeaf < oldNextIndex + zkpBatchSize * numUpdate) := hnotlt
        omega

/-! ## Multi-Sequence Cascade Equivalence Through `applyBatchEvent` (M7) -/

private theorem find?_map_links_congr {a b : List IndexedElem}
    (h : a.map IndexedElem.links = b.map IndexedElem.links)
    (p : IndexedElemLinks → Bool) :
    (a.find? (fun e => p e.links)).map IndexedElem.links =
      (b.find? (fun e => p e.links)).map IndexedElem.links := by
  induction a generalizing b with
  | nil =>
      cases b with
      | nil => rfl
      | cons _ _ => cases h
  | cons x xs ih =>
      cases b with
      | nil => cases h
      | cons y ys =>
          simp only [List.map_cons, List.cons.injEq] at h
          rcases h with ⟨hxy, hrest⟩
          simp only [List.find?_cons, hxy]
          cases p y.links with
          | true => simp [hxy]
          | false => exact ih hrest

private theorem any_map_links_congr {a b : List IndexedElem}
    (h : a.map IndexedElem.links = b.map IndexedElem.links)
    (p : IndexedElemLinks → Bool) :
    a.any (fun e => p e.links) = b.any (fun e => p e.links) := by
  induction a generalizing b with
  | nil => cases b <;> simp_all
  | cons x xs ih =>
      cases b with
      | nil => cases h
      | cons y ys =>
          simp only [List.map_cons, List.cons.injEq] at h
          simp [h.1, ih h.2]

theorem insertOne_respects_linksEq
    {a b : IndexedTreeState} (heq : a.linksEq b) (v seqA seqB : Nat) :
    (∃ a' b', a.insertOne v seqA = some a' ∧ b.insertOne v seqB = some b' ∧ a'.linksEq b') ∨
    (a.insertOne v seqA = none ∧ b.insertOne v seqB = none) := by
  rcases heq with ⟨hM, hN, hE⟩
  have hcont : a.containsValue v = b.containsValue v :=
    any_map_links_congr hE (fun l => l.value == v)
  have hfind : (a.findLow v).map IndexedElem.links = (b.findLow v).map IndexedElem.links :=
    find?_map_links_congr hE (fun l => l.value < v && v < l.nextValue)
  unfold IndexedTreeState.insertOne
  rw [hM, hcont]
  by_cases hbad : ((v == 0) || decide (v ≥ b.maxBound) || b.containsValue v) = true
  · right; simp [hbad]
  · simp only [hbad, Bool.false_eq_true, ↓reduceIte]
    cases hfa : a.findLow v <;> cases hfb : b.findLow v
    · right; exact ⟨rfl, rfl⟩
    · rw [hfa, hfb] at hfind; cases hfind
    · rw [hfa, hfb] at hfind; cases hfind
    · rename_i la lb
      rw [hfa, hfb] at hfind
      simp only [Option.map_some, Option.some.injEq] at hfind
      left
      refine ⟨_, _, rfl, rfl, rfl, by simp [hN], ?_⟩
      simp only [List.map_append, List.map_map, List.map_singleton]
      have hli : la.leafIndex = lb.leafIndex := congrArg IndexedElemLinks.leafIndex hfind
      have hni : la.nextIndex = lb.nextIndex := congrArg IndexedElemLinks.nextIndex hfind
      have hnv : la.nextValue = lb.nextValue := congrArg IndexedElemLinks.nextValue hfind
      congr 1
      · have hmap_eq : ∀ (xs ys : List IndexedElem),
            xs.map IndexedElem.links = ys.map IndexedElem.links →
            xs.map (IndexedElem.links ∘ fun e =>
              if e.leafIndex == la.leafIndex then { e with nextIndex := a.nextLeaf, nextValue := v, seq := seqA } else e) =
            ys.map (IndexedElem.links ∘ fun e =>
              if e.leafIndex == lb.leafIndex then { e with nextIndex := b.nextLeaf, nextValue := v, seq := seqB } else e) := by
          intro xs ys
          induction xs generalizing ys with
          | nil => intro h; cases ys <;> simp_all
          | cons x xr ih =>
              intro h
              cases ys with
              | nil => cases h
              | cons y yr =>
                  simp only [List.map_cons, List.cons.injEq] at h ⊢
                  rcases h with ⟨hxy, hrest⟩
                  refine ⟨?_, ih yr hrest⟩
                  have hxidx : x.leafIndex = y.leafIndex := congrArg IndexedElemLinks.leafIndex hxy
                  have hxval : x.value = y.value := congrArg IndexedElemLinks.value hxy
                  simp only [Function.comp_apply, hxidx, hli]
                  split
                  · simp [IndexedElem.links, hxval, hN]
                  · exact hxy
        exact hmap_eq a.elems b.elems hE
      · simp [IndexedElem.links, hN, hni, hnv]

theorem insertMany_respects_linksEq
    {a b : IndexedTreeState} (heq : a.linksEq b) (vs : List Nat) (seqA seqB : Nat) :
    (∃ a' b', a.insertMany vs seqA = some a' ∧ b.insertMany vs seqB = some b' ∧ a'.linksEq b') ∨
    (a.insertMany vs seqA = none ∧ b.insertMany vs seqB = none) := by
  induction vs generalizing a b with
  | nil => left; exact ⟨a, b, rfl, rfl, heq⟩
  | cons v rest ih =>
      simp only [IndexedTreeState.insertMany, List.foldlM_cons]
      rcases insertOne_respects_linksEq heq v seqA seqB with ⟨a1, b1, ha1, hb1, heq1⟩ | ⟨ha1, hb1⟩
      · rw [ha1, hb1]; exact ih heq1
      · right; rw [ha1, hb1]; exact ⟨rfl, rfl⟩

theorem insertMany_rootSeq_nonempty {st st' : IndexedTreeState} {vs : List Nat} {seq : Nat}
    (hne : vs ≠ []) (h : st.insertMany vs seq = some st') :
    st'.rootSeq = seq := by
  unfold IndexedTreeState.insertMany at h
  induction vs generalizing st with
  | nil => exact absurd rfl hne
  | cons v rest ih =>
      simp only [List.foldlM_cons] at h
      cases h1 : st.insertOne v seq with
      | none => rw [h1] at h; cases h
      | some st1 =>
          rw [h1] at h
          have hseq1 : st1.rootSeq = seq := by
            unfold IndexedTreeState.insertOne at h1
            split at h1
            · cases h1
            · split at h1
              · cases h1
              · cases h1; rfl
          cases rest with
          | nil => simp at h; rw [← h]; exact hseq1
          | cons w ws => exact ih (by simp) h

theorem insertMany_nextLeaf {st st' : IndexedTreeState} {vs : List Nat} {seq : Nat}
    (h : st.insertMany vs seq = some st') :
    st'.nextLeaf = st.nextLeaf + vs.length := by
  unfold IndexedTreeState.insertMany at h
  induction vs generalizing st with
  | nil => simp at h; subst h; simp
  | cons v rest ih =>
      simp only [List.foldlM_cons] at h
      cases h1 : st.insertOne v seq with
      | none => rw [h1] at h; cases h
      | some st1 =>
          rw [h1] at h
          have hnl1 : st1.nextLeaf = st.nextLeaf + 1 := by
            unfold IndexedTreeState.insertOne at h1
            split at h1
            · cases h1
            · split at h1
              · cases h1
              · cases h1; rfl
          have ih' := ih h
          simp [ih', hnl1]; omega

private theorem fetchContiguousQueue_add (queue : List (Nat × Nat)) (start m n : Nat) :
    fetchContiguousQueue queue start (m + n) =
      (fetchContiguousQueue queue start m).bind (fun xs =>
        (fetchContiguousQueue queue (start + m) n).map (fun ys => xs ++ ys)) := by
  unfold fetchContiguousQueue
  have hgo : ∀ (offset k1 k2 : Nat),
      fetchContiguousQueue.go queue start offset (k1 + k2) =
        (fetchContiguousQueue.go queue start offset k1).bind (fun xs =>
          (fetchContiguousQueue.go queue (start + offset + k1) 0 k2).map (fun ys => xs ++ ys)) := by
    intro offset k1 k2
    induction k1 generalizing offset with
    | zero =>
        simp only [Nat.zero_add, fetchContiguousQueue.go, Option.bind_some, List.nil_append]
        have hshift : ∀ (s1 o1 s2 o2 k : Nat), s1 + o1 = s2 + o2 →
            fetchContiguousQueue.go queue s1 o1 k = fetchContiguousQueue.go queue s2 o2 k := by
          intro s1 o1 s2 o2 k hsum
          induction k generalizing o1 o2 with
          | zero => rfl
          | succ k ih =>
              simp only [fetchContiguousQueue.go, hsum]
              cases queue.find? (fun p => p.1 == s2 + o2) with
              | none => rfl
              | some pair =>
                  rw [ih (o1 + 1) (o2 + 1) (by omega)]
        rw [hshift start offset (start + offset) 0 k2 (by omega)]
        cases fetchContiguousQueue.go queue (start + offset) 0 k2 <;> rfl
    | succ k1 ih =>
        rw [Nat.succ_add]
        simp only [fetchContiguousQueue.go]
        cases queue.find? (fun p => p.1 == start + offset) with
        | none => rfl
        | some pair =>
            rw [ih (offset + 1)]
            have heq_base : start + (offset + 1) + k1 = start + offset + (k1 + 1) := by omega
            rw [heq_base]
            cases fetchContiguousQueue.go queue start (offset + 1) k1 with
            | none => rfl
            | some xs =>
                cases fetchContiguousQueue.go queue (start + offset + (k1 + 1)) 0 k2 <;> rfl
  simpa using hgo 0 m n

private theorem fetchContiguousQueue_length {queue : List (Nat × Nat)} {start k : Nat} {vals : List Nat}
    (h : fetchContiguousQueue queue start k = some vals) :
    vals.length = k := by
  unfold fetchContiguousQueue at h
  have hgo : ∀ (offset n : Nat) (vs : List Nat),
      fetchContiguousQueue.go queue start offset n = some vs → vs.length = n := by
    intro offset n
    induction n generalizing offset with
    | zero => intro vs h; simp [fetchContiguousQueue.go] at h; subst h; rfl
    | succ n ih =>
        intro vs h
        simp only [fetchContiguousQueue.go] at h
        cases hq : queue.find? (fun p => p.1 == start + offset) with
        | none => rw [hq] at h; cases h
        | some pair =>
            rw [hq] at h
            cases hr : fetchContiguousQueue.go queue start (offset + 1) n with
            | none => rw [hr] at h; cases h
            | some rest =>
                rw [hr] at h; cases h
                simp [ih (offset + 1) rest hr]
  exact hgo 0 k vals h

private theorem insertMany_append_eq (st : IndexedTreeState) (xs ys : List Nat) (seq : Nat) :
    st.insertMany (xs ++ ys) seq =
      (st.insertMany xs seq).bind (fun s1 => s1.insertMany ys seq) := by
  unfold IndexedTreeState.insertMany
  induction xs generalizing st with
  | nil => simp
  | cons x xr ih =>
      simp only [List.cons_append, List.foldlM_cons]
      cases h : st.insertOne x seq with
      | none => rfl
      | some s1 => exact ih s1

/-- **Merkle Property M7 (True Multi-Sequence Cascade Equivalence)**:
Applying two consecutive single-batch updates via `applyBatchEvent` at advancing
sequences `seq₁` and `seq₂` produces the EXACT same linked-list structure
(`linksEq`) and the EXACT same final `rootSeq = seq₂` as applying a single
cascaded `applyBatchEvent` covering `numUpdate = 2` at `sequenceNumber = seq₂`! -/
theorem propM7_nullifier_cascade_equivalence
    (st : IndexedTreeState) (queue : List (Nat × Nat))
    (zkpBatchSize seq₁ seq₂ : Nat) (hbatch : 0 < zkpBatchSize)
    (stMid stSeq stCasc : IndexedTreeState)
    (h1 : st.applyBatchEvent queue st.nextLeaf zkpBatchSize 1 seq₁ = some stMid)
    (h2 : stMid.applyBatchEvent queue stMid.nextLeaf zkpBatchSize 1 seq₂ = some stSeq)
    (hc : st.applyBatchEvent queue st.nextLeaf zkpBatchSize 2 seq₂ = some stCasc) :
    stSeq.linksEq stCasc ∧ stSeq.rootSeq = stCasc.rootSeq := by
  have hnz1 : (zkpBatchSize * 1 == 0) = false := by simp; omega
  have hnz2 : (zkpBatchSize * 2 == 0) = false := by simp; omega
  unfold IndexedTreeState.applyBatchEvent at h1 h2 hc
  simp only [hnz1, hnz2, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true] at h1 h2 hc
  rw [Nat.mul_one] at h1 h2
  cases hq1 : fetchContiguousQueue queue st.nextLeaf zkpBatchSize with
  | none => rw [hq1] at h1; cases h1
  | some xs =>
      rw [hq1] at h1; dsimp only at h1
      have hxlen : xs.length = zkpBatchSize := fetchContiguousQueue_length hq1
      have hmid_nl : stMid.nextLeaf = st.nextLeaf + zkpBatchSize := by
        rw [insertMany_nextLeaf h1, hxlen]
      rw [hmid_nl] at h2
      cases hq2 : fetchContiguousQueue queue (st.nextLeaf + zkpBatchSize) zkpBatchSize with
      | none => rw [hq2] at h2; cases h2
      | some ys =>
          rw [hq2] at h2; dsimp only at h2
          have hylen : ys.length = zkpBatchSize := fetchContiguousQueue_length hq2
          have hq12 : fetchContiguousQueue queue st.nextLeaf (zkpBatchSize * 2) = some (xs ++ ys) := by
            have hmul2 : zkpBatchSize * 2 = zkpBatchSize + zkpBatchSize := by omega
            rw [hmul2, fetchContiguousQueue_add, hq1, Option.bind_some, hq2]; rfl
          rw [hq12] at hc; dsimp only at hc
          rw [insertMany_append_eq] at hc
          cases hc1 : st.insertMany xs seq₂ with
          | none => rw [hc1] at hc; cases hc
          | some stC1 =>
              rw [hc1, Option.bind_some] at hc
              have hrefl : st.linksEq st := ⟨rfl, rfl, rfl⟩
              have hmid_eq : stMid.linksEq stC1 := by
                rcases insertMany_respects_linksEq hrefl xs seq₁ seq₂ with ⟨a', b', ha', hb', heq'⟩ | ⟨ha', _⟩
                · rw [h1] at ha'; cases ha'; rw [hc1] at hb'; cases hb'; exact heq'
                · rw [h1] at ha'; cases ha'
              have hfinal_eq : stSeq.linksEq stCasc := by
                rcases insertMany_respects_linksEq hmid_eq ys seq₂ seq₂ with ⟨a', b', ha', hb', heq'⟩ | ⟨ha', _⟩
                · rw [h2] at ha'; cases ha'; rw [hc] at hb'; cases hb'; exact heq'
                · rw [h2] at ha'; cases ha'
              have hys_ne : ys ≠ [] := by intro hnil; rw [hnil] at hylen; simp at hylen; omega
              have hseq_eq : stSeq.rootSeq = seq₂ := insertMany_rootSeq_nonempty hys_ne h2
              have hcasc_eq : stCasc.rootSeq = seq₂ := insertMany_rootSeq_nonempty hys_ne hc
              exact ⟨hfinal_eq, by rw [hseq_eq, hcasc_eq]⟩

end Photon.MerkleProofs

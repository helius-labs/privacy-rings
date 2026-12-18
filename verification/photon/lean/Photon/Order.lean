import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination

/-!
# Strict Ordering & Canonical Sorting Lemmas

Shared list-level strict-sortedness, `Nodup`, page-slicing (`filter_gt_last_of_take`),
and canonical history sortedness lemmas reused across proof modules.
-/

namespace Photon.Order

open Photon

theorem listStrictlySorted_cons_iff {α : Type} (lt : α → α → Bool) (x : α) (xs : List α) :
    listStrictlySorted lt (x :: xs) = true ↔
      (match xs with | [] => true | y :: _ => lt x y) = true ∧
      listStrictlySorted lt xs = true := by
  cases xs with
  | nil => simp [listStrictlySorted]
  | cons y ys => simp [listStrictlySorted]

theorem listStrictlySorted_tail {α : Type} {lt : α → α → Bool} {x : α} {xs : List α}
    (h : listStrictlySorted lt (x :: xs) = true) :
    listStrictlySorted lt xs = true :=
  (listStrictlySorted_cons_iff lt x xs).mp h |>.2

theorem listStrictlySorted_head_lt_mem {α : Type} (lt : α → α → Bool)
    (htrans : ∀ a b c, lt a b = true → lt b c = true → lt a c = true) :
    ∀ {x : α} {xs : List α},
      listStrictlySorted lt (x :: xs) = true →
      ∀ y ∈ xs, lt x y = true := by
  intro x xs h y hy
  induction xs generalizing x with
  | nil => cases hy
  | cons z zs ih =>
      simp [listStrictlySorted] at h
      rcases h with ⟨hxz, hzs⟩
      rcases List.mem_cons.mp hy with rfl | hy'
      · exact hxz
      · exact htrans x z y hxz (ih hzs hy')

theorem listStrictlySorted_append {α : Type} (lt : α → α → Bool)
    (xs ys : List α)
    (hxs : listStrictlySorted lt xs = true)
    (hys : listStrictlySorted lt ys = true)
    (hcross : ∀ x ∈ xs, ∀ y ∈ ys, lt x y = true) :
    listStrictlySorted lt (xs ++ ys) = true := by
  induction xs with
  | nil => exact hys
  | cons x xs ih =>
      cases xs with
      | nil =>
          cases ys with
          | nil => simp [listStrictlySorted]
          | cons y ys =>
              simp only [List.cons_append, List.nil_append, listStrictlySorted, Bool.and_eq_true]
              exact ⟨hcross x (by simp) y (by simp), hys⟩
      | cons x2 rest =>
          simp only [List.cons_append, listStrictlySorted, Bool.and_eq_true] at hxs ⊢
          refine ⟨hxs.1, ih hxs.2 (fun a ha b hb => hcross a (List.mem_cons_of_mem x ha) b hb)⟩

theorem listStrictlySorted_filter {α : Type} (lt : α → α → Bool)
    (htrans : ∀ a b c, lt a b = true → lt b c = true → lt a c = true)
    (p : α → Bool) :
    ∀ {xs : List α},
      listStrictlySorted lt xs = true →
      listStrictlySorted lt (xs.filter p) = true := by
  intro xs h
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      have htail := listStrictlySorted_tail h
      have ih' := ih htail
      simp only [List.filter_cons]
      cases hpx : p x with
      | false => exact ih'
      | true =>
          simp only [ite_true]
          cases hf : xs.filter p with
          | nil => simp [listStrictlySorted]
          | cons y ys =>
              simp only [listStrictlySorted, Bool.and_eq_true]
              have hy_mem_f : y ∈ xs.filter p := by rw [hf]; simp
              have hy_mem : y ∈ xs := (List.mem_filter.mp hy_mem_f).1
              refine ⟨listStrictlySorted_head_lt_mem lt htrans h y hy_mem, ?_⟩
              rw [hf] at ih'
              exact ih'

theorem listStrictlySorted_filterMap {α β : Type}
    (lta : α → α → Bool) (ltb : β → β → Bool)
    (htrans : ∀ a b c, lta a b = true → lta b c = true → lta a c = true)
    (f : α → Option β)
    (hmono : ∀ a₁ a₂ b₁ b₂, f a₁ = some b₁ → f a₂ = some b₂ → lta a₁ a₂ = true → ltb b₁ b₂ = true) :
    ∀ {xs : List α},
      listStrictlySorted lta xs = true →
      listStrictlySorted ltb (xs.filterMap f) = true := by
  intro xs h
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      have htail := listStrictlySorted_tail h
      have ih' := ih htail
      simp only [List.filterMap_cons]
      cases hfx : f x with
      | none => exact ih'
      | some bx =>
          cases hfm : xs.filterMap f with
          | nil => simp [listStrictlySorted]
          | cons by_ ys =>
              simp only [listStrictlySorted, Bool.and_eq_true]
              have hby_mem : by_ ∈ xs.filterMap f := by rw [hfm]; simp
              rcases List.mem_filterMap.mp hby_mem with ⟨y, hy_mem, hfy⟩
              have hxy : lta x y = true := listStrictlySorted_head_lt_mem lta htrans h y hy_mem
              refine ⟨hmono x y bx by_ hfx hfy hxy, ?_⟩
              rw [hfm] at ih'
              exact ih'

theorem listStrictlySorted_take {α : Type} {lt : α → α → Bool} (n : Nat) :
    ∀ {xs : List α},
      listStrictlySorted lt xs = true →
      listStrictlySorted lt (xs.take n) = true := by
  induction n with
  | zero => intro xs _; simp [listStrictlySorted]
  | succ n ih =>
      intro xs h
      cases xs with
      | nil => rfl
      | cons x xs =>
          cases xs with
          | nil => simp [listStrictlySorted]
          | cons y ys =>
              simp only [List.take_succ_cons]
              cases n with
              | zero => simp [listStrictlySorted]
              | succ m =>
                  simp only [List.take_succ_cons, listStrictlySorted, Bool.and_eq_true] at h ⊢
                  exact ⟨h.1, ih h.2⟩

theorem listStrictlySorted_nodup {α : Type} (lt : α → α → Bool)
    (hirrefl : ∀ a, lt a a = false)
    (htrans : ∀ a b c, lt a b = true → lt b c = true → lt a c = true) :
    ∀ {xs : List α},
      listStrictlySorted lt xs = true →
      xs.Nodup := by
  intro xs h
  induction xs with
  | nil => exact List.nodup_nil
  | cons x xs ih =>
      rw [List.nodup_cons]
      refine ⟨?_, ih (listStrictlySorted_tail h)⟩
      intro hmem
      have hxx := listStrictlySorted_head_lt_mem lt htrans h x hmem
      rw [hirrefl x] at hxx
      cases hxx

theorem listStrictlySorted_map_nodup {α β : Type} (lt : β → β → Bool)
    (hirrefl : ∀ a, lt a a = false)
    (htrans : ∀ a b c, lt a b = true → lt b c = true → lt a c = true)
    (f : α → β) {xs : List α}
    (h : listStrictlySorted (fun a b => lt (f a) (f b)) xs = true) :
    (xs.map f).Nodup := by
  have hm : listStrictlySorted lt (xs.map f) = true := by
    induction xs with
    | nil => rfl
    | cons x xs ih =>
        cases xs with
        | nil => simp [listStrictlySorted]
        | cons y ys =>
            simp only [List.map_cons, listStrictlySorted, Bool.and_eq_true] at h ⊢
            exact ⟨h.1, ih h.2⟩
  exact listStrictlySorted_nodup lt hirrefl htrans hm

theorem list_filterMap_congr {α β : Type} {f g : α → Option β} {xs : List α}
    (h : ∀ x ∈ xs, f x = g x) : xs.filterMap f = xs.filterMap g := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
      simp only [List.filterMap_cons, h x (by simp), ih (fun y hy => h y (List.mem_cons_of_mem x hy))]

theorem prefix_le_last {α : Type} (posOf : α → TxPos) :
    ∀ (ys : List α) (last : α),
      listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) ys = true →
      ys.getLast? = some last →
      ∀ x ∈ ys, txPosLt (posOf last) (posOf x) = false := by
  intro ys
  induction ys with
  | nil => intro _ _ hlast; cases hlast
  | cons a as ih =>
      intro last hsorted hlast x hx
      cases as with
      | nil =>
          simp only [List.getLast?_singleton, Option.some.injEq, List.mem_singleton] at hlast hx
          rw [← hlast, hx]
          exact txPosLt_irrefl (posOf a)
      | cons b bs =>
          have hlast' : (b :: bs).getLast? = some last := by
            simpa [List.getLast?_cons_cons] using hlast
          rcases List.mem_cons.mp hx with rfl | hx'
          · have hmem_last : last ∈ b :: bs := List.mem_of_getLast? hlast'
            have halt : txPosLt (posOf x) (posOf last) = true :=
              listStrictlySorted_head_lt_mem (fun u v => txPosLt (posOf u) (posOf v))
                (fun _ _ _ => txPosLt_trans) hsorted last hmem_last
            exact txPosLt_asymm halt
          · exact ih last (listStrictlySorted_tail hsorted) hlast' x hx'

theorem sorted_append_cross {α : Type} (posOf : α → TxPos) :
    ∀ (a b : List α),
      listStrictlySorted (fun u v => txPosLt (posOf u) (posOf v)) (a ++ b) = true →
      ∀ u ∈ a, ∀ v ∈ b, txPosLt (posOf u) (posOf v) = true := by
  intro a
  induction a with
  | nil => intro _ _ _ hu; cases hu
  | cons a0 as ih =>
      intro b hab u hu v hv
      simp only [List.cons_append] at hab
      rcases List.mem_cons.mp hu with rfl | hu'
      · exact listStrictlySorted_head_lt_mem (fun x y => txPosLt (posOf x) (posOf y))
          (fun _ _ _ => txPosLt_trans) hab v (List.mem_append_right as hv)
      · exact ih b (listStrictlySorted_tail hab) u hu' v hv

theorem filter_gt_last_of_take {α : Type} (posOf : α → TxPos)
    (xs : List α) (limit : Nat) (last : α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) xs = true)
    (hlast : (xs.take limit).getLast? = some last) :
    xs.filter (fun x => txPosLt (posOf last) (posOf x)) = xs.drop limit := by
  have htake_le := prefix_le_last posOf (xs.take limit) last (listStrictlySorted_take limit hsorted) hlast
  have hdrop_gt : ∀ x ∈ xs.drop limit, txPosLt (posOf last) (posOf x) = true := by
    have hmem_take : last ∈ xs.take limit := List.mem_of_getLast? hlast
    have hsorted' : listStrictlySorted (fun u v => txPosLt (posOf u) (posOf v))
        (xs.take limit ++ xs.drop limit) = true := by
      rwa [List.take_append_drop]
    exact sorted_append_cross posOf (xs.take limit) (xs.drop limit) hsorted' last hmem_take
  have hf1 : (xs.take limit).filter (fun x => txPosLt (posOf last) (posOf x)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro x hx; simp [htake_le x hx]
  have hf2 : (xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) = xs.drop limit := by
    rw [List.filter_eq_self]
    intro x hx; exact hdrop_gt x hx
  calc xs.filter (fun x => txPosLt (posOf last) (posOf x))
      = (xs.take limit ++ xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) := by
          rw [List.take_append_drop]
    _ = (xs.take limit).filter (fun x => txPosLt (posOf last) (posOf x)) ++
          (xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) := List.filter_append ..
    _ = xs.drop limit := by rw [hf1, hf2, List.nil_append]

theorem slot_lt_trans (u v w : IndexedBlock)
    (h1 : decide (u.slot < v.slot) = true) (h2 : decide (v.slot < w.slot) = true) :
    decide (u.slot < w.slot) = true :=
  decide_eq_true (Nat.lt_trans (of_decide_eq_true h1) (of_decide_eq_true h2))

theorem blocks_le_last :
    ∀ (ls : List IndexedBlock) (last : IndexedBlock),
      listStrictlySorted (fun a b => decide (a.slot < b.slot)) ls = true →
      ls.getLast? = some last →
      ∀ x ∈ ls, x.slot ≤ last.slot := by
  intro ls
  induction ls with
  | nil => intro _ _ hgl; cases hgl
  | cons a as ih =>
      intro last hls hgl x hx
      cases as with
      | nil =>
          simp at hgl hx
          subst hgl; subst hx; exact Nat.le_refl _
      | cons a2 rest =>
          have hgl' : (a2 :: rest).getLast? = some last := by
            simpa [List.getLast?_cons_cons] using hgl
          rcases List.mem_cons.mp hx with rfl | hx'
          · have hmem_last : last ∈ a2 :: rest := List.mem_of_getLast? hgl'
            have hlt : decide (x.slot < last.slot) = true :=
              listStrictlySorted_head_lt_mem (fun u v => decide (u.slot < v.slot))
                slot_lt_trans hls last hmem_last
            exact Nat.le_of_lt (of_decide_eq_true hlt)
          · exact ih last (listStrictlySorted_tail hls) hgl' x hx'

def indexedTxPos (tx : IndexedTx) : TxPos :=
  { slot := tx.slot, signature := tx.signature }

theorem allCommittedTxs_strictlySorted {cs : CommittedState}
    (hwf : committedStateWF cs = true) :
    listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
      (allCommittedTxs cs) = true := by
  simp only [committedStateWF, Bool.and_eq_true] at hwf
  rcases hwf with ⟨hslots, hblocks⟩
  unfold allCommittedTxs
  generalize cs.blocks = blks at hslots hblocks
  induction blks with
  | nil => rfl
  | cons b bs ih =>
      simp only [List.flatMap_cons]
      have hbwf : indexedBlockWF b = true := (List.all_eq_true.mp hblocks) b (by simp)
      have hbswf : bs.all indexedBlockWF = true :=
        List.all_eq_true.mpr (fun x hx => (List.all_eq_true.mp hblocks) x (List.mem_cons_of_mem b hx))
      have ih' := ih (listStrictlySorted_tail hslots) hbswf
      simp only [indexedBlockWF, Bool.and_eq_true] at hbwf
      rcases hbwf with ⟨hbsigs, hbtxs⟩
      have hb_sorted :
          listStrictlySorted (fun x y => txPosLt (indexedTxPos x) (indexedTxPos y)) b.transactions = true := by
        have hgo : ∀ (ts : List IndexedTx),
            listStrictlySorted (fun x y => bytesLt x.signature y.signature) ts = true →
            ts.all (fun tx => tx.slot == b.slot && indexedTxWF tx) = true →
            listStrictlySorted (fun x y => txPosLt (indexedTxPos x) (indexedTxPos y)) ts = true := by
          intro ts
          induction ts with
          | nil => intro _ _; rfl
          | cons t1 rest ihr =>
              intro h1 h2
              cases rest with
              | nil => simp [listStrictlySorted]
              | cons t2 tail =>
                  simp only [listStrictlySorted, Bool.and_eq_true] at h1 ⊢
                  have ht1 : t1.slot = b.slot := by
                    have := (List.all_eq_true.mp h2) t1 (by simp)
                    simp only [Bool.and_eq_true, beq_iff_eq] at this; exact this.1
                  have ht2 : t2.slot = b.slot := by
                    have := (List.all_eq_true.mp h2) t2 (by simp)
                    simp only [Bool.and_eq_true, beq_iff_eq] at this; exact this.1
                  have hlt : txPosLt (indexedTxPos t1) (indexedTxPos t2) = true := by
                    simp [txPosLt, indexedTxPos, ht1, ht2, h1.1]
                  have h2' : (t2 :: tail).all (fun tx => tx.slot == b.slot && indexedTxWF tx) = true :=
                    List.all_eq_true.mpr (fun x hx => (List.all_eq_true.mp h2) x (List.mem_cons_of_mem t1 hx))
                  exact ⟨hlt, ihr h1.2 h2'⟩
        exact hgo b.transactions hbsigs hbtxs
      apply listStrictlySorted_append (fun x y => txPosLt (indexedTxPos x) (indexedTxPos y))
        b.transactions (bs.flatMap (·.transactions)) hb_sorted ih'
      intro t1 ht1 t2 ht2
      rcases List.mem_flatMap.mp ht2 with ⟨b2, hb2_mem, ht2_mem⟩
      have ht1_slot : t1.slot = b.slot := by
        have := (List.all_eq_true.mp hbtxs) t1 ht1
        simp only [Bool.and_eq_true, beq_iff_eq] at this; exact this.1
      have hb2_wf := (List.all_eq_true.mp hbswf) b2 hb2_mem
      simp only [indexedBlockWF, Bool.and_eq_true] at hb2_wf
      have ht2_slot : t2.slot = b2.slot := by
        have := (List.all_eq_true.mp hb2_wf.2) t2 ht2_mem
        simp only [Bool.and_eq_true, beq_iff_eq] at this; exact this.1
      have hslot_lt : b.slot < b2.slot :=
        of_decide_eq_true
          (listStrictlySorted_head_lt_mem (fun u v => decide (u.slot < v.slot))
            slot_lt_trans hslots b2 hb2_mem)
      simp [txPosLt, indexedTxPos, ht1_slot, ht2_slot, hslot_lt]

theorem canonicalByTags_strictlySorted {cs : CommittedState}
    (hwf : committedStateWF cs = true) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) :
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b))
      (canonicalByTags cs tags rf sf) = true := by
  unfold canonicalByTags
  apply listStrictlySorted_filterMap
    (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
    (fun a b => txPosLt (txEventsPos a) (txEventsPos b))
    (fun _ _ _ => txPosLt_trans) _ _ (allCommittedTxs_strictlySorted hwf)
  intro a₁ a₂ b₁ b₂ h1 h2 hlt
  split at h1
  · cases h1
  · split at h1
    · cases h1
      split at h2
      · cases h2
      · split at h2
        · cases h2; exact hlt
        · cases h2
    · cases h1

theorem canonicalByNullifiers_strictlySorted {cs : CommittedState}
    (hwf : committedStateWF cs = true) (nullifiers : List Hash32) (sf : SlotFilter) :
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b))
      (canonicalByNullifiers cs nullifiers sf) = true := by
  unfold canonicalByNullifiers
  apply listStrictlySorted_filterMap
    (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
    (fun a b => txPosLt (txEventsPos a) (txEventsPos b))
    (fun _ _ _ => txPosLt_trans) _ _ (allCommittedTxs_strictlySorted hwf)
  intro a₁ a₂ b₁ b₂ h1 h2 hlt
  split at h1
  · cases h1
  · split at h1
    · cases h1
      split at h2
      · cases h2
      · split at h2
        · cases h2; exact hlt
        · cases h2
    · cases h1

theorem utxo_entry_pos (trees : List TreeMeta) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) (tx : IndexedTx) (out : TransactionOutputsView)
    (h : (if !sf.contains tx.slot then none
          else
            let matchedOutputs :=
              tx.events.flatMap (fun e =>
                if !ringMatches rf e then []
                else
                  let outs := if tags.isEmpty && rf.isSome then e.outputs
                              else e.outputs.filter (fun o => tags.contains o.viewTag)
                  outs.map (fun o =>
                    ({ slot := tx.slot, signature := tx.signature,
                       outputSlot := hydrateOutputSlot trees o,
                       txViewingPk := e.txViewingPk, salt := e.salt } : EncryptedUtxoView)))
            if matchedOutputs.isEmpty then none
            else some { slot := tx.slot, signature := tx.signature, outputs := matchedOutputs }) = some out) :
    txOutputsPos out = indexedTxPos tx := by
  by_cases hc : sf.contains tx.slot = true
  · simp only [hc, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
    generalize hm : (tx.events.flatMap _) = m at h
    cases hem : m.isEmpty with
    | true => simp [hem] at h
    | false =>
        simp only [hem, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
        rw [← h]; rfl
  · have hcf : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hc
    simp [hcf] at h

theorem canonicalEncryptedUtxos_strictlySorted {cs : CommittedState}
    (hwf : committedStateWF cs = true) (tags : List Hash32)
    (rf : Option RingFilter) (sf : SlotFilter) :
    listStrictlySorted (fun a b => txPosLt (txOutputsPos a) (txOutputsPos b))
      (canonicalEncryptedUtxos cs tags rf sf) = true := by
  unfold canonicalEncryptedUtxos
  apply listStrictlySorted_filterMap
    (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
    (fun a b => txPosLt (txOutputsPos a) (txOutputsPos b))
    (fun _ _ _ => txPosLt_trans) _ _ (allCommittedTxs_strictlySorted hwf)
  intro a₁ a₂ b₁ b₂ h1 h2 hlt
  rw [utxo_entry_pos cs.knownTrees tags rf sf a₁ b₁ h1,
      utxo_entry_pos cs.knownTrees tags rf sf a₂ b₂ h2]
  exact hlt

end Photon.Order

import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Checkpoint
import Photon.Merkle

/-!
# Machine-Checked Proofs for the Photon Indexer Model

Zero `sorry`, zero `admit`, zero custom axioms.
Contains general inductive proofs over arbitrary reachable states of `photonSTS`,
strict-ordering invariants, pagination completeness, checkpoint safety,
ingestion batch-partition equivalence, concurrent-ingestion pagination safety,
hash-abstracted Merkle tree & indexed nullifier tree invariants, and snapshot
recovery equivalence.
-/

namespace Photon.Proofs

open Photon

/-! ## Section 1: Strict-Sortedness & List Helper Lemmas -/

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

private theorem prefix_le_last {α : Type} (posOf : α → TxPos) :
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

private theorem sorted_append_cross {α : Type} (posOf : α → TxPos) :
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

/-- For a strictly sorted list `xs`, filtering `(> last(take limit xs))` yields
EXACTLY `xs.drop limit`. -/
theorem filter_gt_last_of_take {α : Type} (posOf : α → TxPos)
    (xs : List α) (limit : Nat) (last : α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) xs = true)
    (hlast : (xs.take limit).getLast? = some last) :
    xs.filter (fun x => txPosLt (posOf last) (posOf x)) = xs.drop limit := by
  have htake_le : ∀ x ∈ xs.take limit, txPosLt (posOf last) (posOf x) = false :=
    prefix_le_last posOf (xs.take limit) last (listStrictlySorted_take limit hsorted) hlast
  have hdrop_gt : ∀ x ∈ xs.drop limit, txPosLt (posOf last) (posOf x) = true := by
    have hmem_take : last ∈ xs.take limit := List.mem_of_getLast? hlast
    have hsorted' : listStrictlySorted (fun u v => txPosLt (posOf u) (posOf v))
        (xs.take limit ++ xs.drop limit) = true := by
      rwa [List.take_append_drop]
    exact sorted_append_cross posOf (xs.take limit) (xs.drop limit) hsorted' last hmem_take
  have hf1 : (xs.take limit).filter (fun x => txPosLt (posOf last) (posOf x)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro x hx
    simp [htake_le x hx]
  have hf2 : (xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) = xs.drop limit := by
    rw [List.filter_eq_self]
    intro x hx
    exact hdrop_gt x hx
  calc xs.filter (fun x => txPosLt (posOf last) (posOf x))
      = (xs.take limit ++ xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) := by
          rw [List.take_append_drop]
    _ = (xs.take limit).filter (fun x => txPosLt (posOf last) (posOf x)) ++
          (xs.drop limit).filter (fun x => txPosLt (posOf last) (posOf x)) := List.filter_append ..
    _ = xs.drop limit := by rw [hf1, hf2, List.nil_append]

/-! ## Section 2: Reachability Invariants of `photonSTS` -/

private theorem slot_lt_trans (u v w : IndexedBlock)
    (h1 : decide (u.slot < v.slot) = true) (h2 : decide (v.slot < w.slot) = true) :
    decide (u.slot < w.slot) = true :=
  decide_eq_true (Nat.lt_trans (of_decide_eq_true h1) (of_decide_eq_true h2))

private theorem blocks_le_last :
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

theorem ingestBlock_preserves_wf {cs cs' : CommittedState} {b : SourceBlock}
    (hwf : committedStateWF cs = true)
    (hing : ingestBlock cs b = some cs') :
    committedStateWF cs' = true := by
  unfold ingestBlock at hing
  dsimp only at hing
  cases hproj : indexedBlockWF (projectBlock cs.knownTrees b) with
  | false => simp [hproj] at hing
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hing
      cases hfind : findBlockBySlot cs.blocks b.slot with
      | some existing =>
          rw [hfind] at hing
          dsimp only at hing
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp [heq] at hing; subst hing; exact hwf
          · simp [heq] at hing
      | none =>
          rw [hfind] at hing
          dsimp only at hing
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at hing
              dsimp only at hing
              have hnil : cs.blocks = [] := by
                unfold maxIndexedSlot at hmax
                cases hgl : cs.blocks.getLast? with
                | none => exact List.getLast?_eq_none_iff.mp hgl
                | some _ => rw [hgl] at hmax; cases hmax
              by_cases hcond : ((projectBlock cs.knownTrees b).transactions.all
                  (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature)) = true
              · simp [hcond] at hing
                subst hing
                simp [committedStateWF, hnil, listStrictlySorted, hproj]
              · simp [hcond] at hing
          | some lastSlot =>
              rw [hmax] at hing
              dsimp only at hing
              by_cases hcond : (decide (lastSlot < b.slot) &&
                  (projectBlock cs.knownTrees b).transactions.all
                    (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature)) = true
              · simp only [hcond, ↓reduceIte, Option.some.injEq] at hing
                subst hing
                simp only [Bool.and_eq_true] at hcond
                have hafter : lastSlot < b.slot := of_decide_eq_true hcond.1
                simp only [committedStateWF, Bool.and_eq_true] at hwf ⊢
                rcases hwf with ⟨hslots, hall⟩
                refine ⟨?_, ?_⟩
                · apply listStrictlySorted_append (fun u v => decide (u.slot < v.slot))
                    cs.blocks [projectBlock cs.knownTrees b] hslots (by simp [listStrictlySorted])
                  intro blk hblk y hy
                  simp at hy; subst hy
                  cases hgl : cs.blocks.getLast? with
                  | none =>
                      have hnil := List.getLast?_eq_none_iff.mp hgl
                      rw [hnil] at hblk; cases hblk
                  | some lastBlk =>
                      have hls : lastBlk.slot = lastSlot := by
                        simp [maxIndexedSlot, hgl] at hmax
                        exact hmax
                      have hle : blk.slot ≤ lastBlk.slot :=
                        blocks_le_last cs.blocks lastBlk hslots hgl blk hblk
                      rw [hls] at hle
                      exact decide_eq_true (Nat.lt_of_le_of_lt hle hafter)
                · rw [List.all_append]
                  simp [hall, hproj]
              · simp [hcond] at hing

theorem ingestBatch_preserves_wf {cs cs' : CommittedState} {bs : List SourceBlock}
    (hwf : committedStateWF cs = true)
    (hing : ingestBatch cs bs = some cs') :
    committedStateWF cs' = true := by
  induction bs generalizing cs with
  | nil =>
      simp [ingestBatch] at hing
      subst hing
      exact hwf
  | cons b bs ih =>
      simp only [ingestBatch] at hing
      cases hb : ingestBlock cs b with
      | none => rw [hb] at hing; cases hing
      | some cs1 =>
          rw [hb] at hing
          exact ih (ingestBlock_preserves_wf hwf hb) hing

theorem reachable_committedStateWF :
    ∀ {s : IndexerState}, Reachable photonSTS s → committedStateWF s.committed = true
  | _, .initial hinit => by
      rcases hinit with ⟨hblocks, _⟩
      simp [committedStateWF, hblocks, listStrictlySorted]
  | _, @Reachable.step _ s t a hr hstep => by
      have ih := reachable_committedStateWF hr
      change photonNext s a = some t at hstep
      cases a with
      | setTreeMeta trees =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · split at hstep
            · cases hstep; simpa [committedStateWF] using ih
            · split at hstep
              · cases hstep; simpa [committedStateWF] using ih
              · cases hstep
      | pauseTree pk flag =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hstep; simpa [committedStateWF] using ih
      | indexBlock b =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBlock s.committed b with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBlock_preserves_wf ih hb
      | indexBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed bs with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBatch_preserves_wf ih hb
      | retryBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · split at hstep
            · cases hstep; exact ih
            · cases hstep
      | beginBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hstep; exact ih
      | commitBatch =>
          simp only [photonNext] at hstep
          cases hp : s.pending with
          | none => rw [hp] at hstep; cases hstep
          | some bs =>
              rw [hp] at hstep; dsimp only at hstep
              cases hb : ingestBatch s.committed bs with
              | none => rw [hb] at hstep; cases hstep
              | some cs' =>
                  rw [hb] at hstep; cases hstep
                  exact ingestBatch_preserves_wf ih hb
      | abortBatch =>
          simp only [photonNext] at hstep
          cases hp : s.pending with
          | none => rw [hp] at hstep; cases hstep
          | some _ => rw [hp] at hstep; cases hstep; exact ih
      | restoreSnapshot bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed (bs.map trimBlockForSnapshot) with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBatch_preserves_wf ih hb
      | queryByTags _ => cases hstep; exact ih
      | queryByNullifiers _ => cases hstep; exact ih
      | queryBySignature _ => cases hstep; exact ih
      | queryEncryptedUtxos _ => cases hstep; exact ih
      | queryNextPageTags _ => cases hstep; exact ih
      | resumeFromCheckpointTags _ => cases hstep; exact ih

/-- Global signature uniqueness invariant: in every reachable state, no two
committed transactions in distinct slots share a signature. -/
def uniqueSigsAcrossBlocks (cs : CommittedState) : Prop :=
  ∀ b₁ ∈ cs.blocks, ∀ b₂ ∈ cs.blocks,
    ∀ tx₁ ∈ b₁.transactions, ∀ tx₂ ∈ b₂.transactions,
      tx₁.signature = tx₂.signature → b₁.slot = b₂.slot

private theorem append_block_uniqueSigs {cs : CommittedState} {b : SourceBlock}
    (hu : uniqueSigsAcrossBlocks cs)
    (hfresh : (projectBlock cs.knownTrees b).transactions.all
      (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature) = true) :
    uniqueSigsAcrossBlocks { cs with blocks := cs.blocks ++ [projectBlock cs.knownTrees b] } := by
  intro b₁ hb₁ b₂ hb₂ tx₁ htx₁ tx₂ htx₂ hsig
  rw [List.mem_append, List.mem_singleton] at hb₁ hb₂
  rcases hb₁ with hb₁ | rfl <;> rcases hb₂ with hb₂ | rfl
  · exact hu b₁ hb₁ b₂ hb₂ tx₁ htx₁ tx₂ htx₂ hsig
  · have hfresh_tx2 := (List.all_eq_true.mp hfresh) tx₂ htx₂
    simp only [Bool.not_eq_true', hasSignatureInOtherSlot, List.any_eq_false] at hfresh_tx2
    have h1 := hfresh_tx2 b₁ hb₁
    simp only [Bool.and_eq_true, not_and] at h1
    exact Decidable.byContradiction fun hne => by
      have hne' : b₁.slot ≠ b.slot := hne
      have hslot_ne : (b₁.slot != b.slot) = true := by simp [bne_iff_ne, hne']
      have hno_tx := h1 hslot_ne
      rw [List.any_eq_true] at hno_tx
      exact hno_tx ⟨tx₁, htx₁, by simp [hsig]⟩
  · have hfresh_tx1 := (List.all_eq_true.mp hfresh) tx₁ htx₁
    simp only [Bool.not_eq_true', hasSignatureInOtherSlot, List.any_eq_false] at hfresh_tx1
    have h2 := hfresh_tx1 b₂ hb₂
    simp only [Bool.and_eq_true, not_and] at h2
    exact Decidable.byContradiction fun hne => by
      have hne' : b₂.slot ≠ b.slot := fun heq => hne heq.symm
      have hslot_ne : (b₂.slot != b.slot) = true := by simp [bne_iff_ne, hne']
      have hno_tx := h2 hslot_ne
      rw [List.any_eq_true] at hno_tx
      exact hno_tx ⟨tx₂, htx₂, by simp [hsig]⟩
  · rfl

theorem ingestBlock_preserves_uniqueSigs {cs cs' : CommittedState} {b : SourceBlock}
    (hu : uniqueSigsAcrossBlocks cs)
    (hing : ingestBlock cs b = some cs') :
    uniqueSigsAcrossBlocks cs' := by
  unfold ingestBlock at hing
  dsimp only at hing
  cases hproj : indexedBlockWF (projectBlock cs.knownTrees b) with
  | false => simp [hproj] at hing
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hing
      cases hfind : findBlockBySlot cs.blocks b.slot with
      | some existing =>
          rw [hfind] at hing; dsimp only at hing
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp [heq] at hing; subst hing; exact hu
          · simp [heq] at hing
      | none =>
          rw [hfind] at hing; dsimp only at hing
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              by_cases hfresh : ((projectBlock cs.knownTrees b).transactions.all
                  (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature)) = true
              · simp [hfresh] at hing; subst hing
                exact append_block_uniqueSigs hu hfresh
              · simp [hfresh] at hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              by_cases hcond : (decide (lastSlot < b.slot) &&
                  (projectBlock cs.knownTrees b).transactions.all
                    (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature)) = true
              · simp only [hcond, ↓reduceIte, Option.some.injEq] at hing
                subst hing
                exact append_block_uniqueSigs hu (Bool.and_eq_true _ _ |>.mp hcond).2
              · simp [hcond] at hing

theorem ingestBatch_preserves_uniqueSigs {cs cs' : CommittedState} {bs : List SourceBlock}
    (hu : uniqueSigsAcrossBlocks cs)
    (hing : ingestBatch cs bs = some cs') :
    uniqueSigsAcrossBlocks cs' := by
  induction bs generalizing cs with
  | nil => simp [ingestBatch] at hing; subst hing; exact hu
  | cons b bs ih =>
      simp only [ingestBatch] at hing
      cases hb : ingestBlock cs b with
      | none => rw [hb] at hing; cases hing
      | some cs1 =>
          rw [hb] at hing
          exact ih (ingestBlock_preserves_uniqueSigs hu hb) hing

theorem reachable_uniqueSigs :
    ∀ {s : IndexerState}, Reachable photonSTS s → uniqueSigsAcrossBlocks s.committed
  | _, .initial hinit => by
      rcases hinit with ⟨hblocks, _⟩
      intro b₁ hb₁; rw [hblocks] at hb₁; cases hb₁
  | _, @Reachable.step _ s t a hr hstep => by
      have ih := reachable_uniqueSigs hr
      change photonNext s a = some t at hstep
      cases a with
      | setTreeMeta _ =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · split at hstep
            · cases hstep; exact ih
            · split at hstep
              · cases hstep; exact ih
              · cases hstep
      | pauseTree pk flag =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hstep; exact ih
      | indexBlock b =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBlock s.committed b with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBlock_preserves_uniqueSigs ih hb
      | indexBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed bs with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBatch_preserves_uniqueSigs ih hb
      | retryBatch _ =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · split at hstep
            · cases hstep; exact ih
            · cases hstep
      | beginBatch _ =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hstep; exact ih
      | commitBatch =>
          simp only [photonNext] at hstep
          cases hp : s.pending with
          | none => rw [hp] at hstep; cases hstep
          | some bs =>
              rw [hp] at hstep; dsimp only at hstep
              cases hb : ingestBatch s.committed bs with
              | none => rw [hb] at hstep; cases hstep
              | some cs' =>
                  rw [hb] at hstep; cases hstep
                  exact ingestBatch_preserves_uniqueSigs ih hb
      | abortBatch =>
          simp only [photonNext] at hstep
          cases hp : s.pending with
          | none => rw [hp] at hstep; cases hstep
          | some _ => rw [hp] at hstep; cases hstep; exact ih
      | restoreSnapshot bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed (bs.map trimBlockForSnapshot) with
            | none => rw [hb] at hstep; cases hstep
            | some cs' =>
                rw [hb] at hstep; cases hstep
                exact ingestBatch_preserves_uniqueSigs ih hb
      | queryByTags _ => cases hstep; exact ih
      | queryByNullifiers _ => cases hstep; exact ih
      | queryBySignature _ => cases hstep; exact ih
      | queryEncryptedUtxos _ => cases hstep; exact ih
      | queryNextPageTags _ => cases hstep; exact ih
      | resumeFromCheckpointTags _ => cases hstep; exact ih

/-! ## Section 3: Canonical Transaction & History Sortedness -/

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
                    simp only [Bool.and_eq_true, beq_iff_eq] at this
                    exact this.1
                  have ht2 : t2.slot = b.slot := by
                    have := (List.all_eq_true.mp h2) t2 (by simp)
                    simp only [Bool.and_eq_true, beq_iff_eq] at this
                    exact this.1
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
        simp only [Bool.and_eq_true, beq_iff_eq] at this
        exact this.1
      have hb2_wf := (List.all_eq_true.mp hbswf) b2 hb2_mem
      simp only [indexedBlockWF, Bool.and_eq_true] at hb2_wf
      have ht2_slot : t2.slot = b2.slot := by
        have := (List.all_eq_true.mp hb2_wf.2) t2 ht2_mem
        simp only [Bool.and_eq_true, beq_iff_eq] at this
        exact this.1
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
        · cases h2
          exact hlt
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
        · cases h2
          exact hlt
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

/-! ## Section 4: End-to-End Theorem 1 — Pagination Completeness -/

theorem collectAllPages_eq_remaining {α : Type} (posOf : α → TxPos)
    (items : List α) (limit : Nat) (hlim : 0 < limit)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true)
    (token : Option TxPos) :
    collectAllPages posOf items limit token = remainingAfter posOf items token := by
  suffices h : ∀ (n : Nat) (tok : Option TxPos),
      (remainingAfter posOf items tok).length = n →
      collectAllPages posOf items limit tok = remainingAfter posOf items tok from
    h _ token rfl
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
      intro tok hlen
      unfold collectAllPages
      dsimp only
      by_cases hmore : (remainingAfter posOf items tok).length > limit
      · simp only [hmore, ite_true]
        have htake_ne : (remainingAfter posOf items tok).take limit ≠ [] := by
          intro hnil
          have hlen_take : ((remainingAfter posOf items tok).take limit).length = 0 := by
            rw [hnil]; rfl
          rw [List.length_take] at hlen_take
          omega
        cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
        | none =>
            exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
        | some last =>
            simp only [Option.map_some]
            have hrem_sorted :
                listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b))
                  (remainingAfter posOf items tok) = true := by
              cases tok with
              | none => exact hsorted
              | some t =>
                  exact listStrictlySorted_filter
                    (fun a b => txPosLt (posOf a) (posOf b))
                    (fun _ _ _ => txPosLt_trans) _ hsorted
            have hnext_eq :
                remainingAfter posOf items (some (posOf last)) =
                  (remainingAfter posOf items tok).drop limit := by
              have hfilter_eq :
                  remainingAfter posOf items (some (posOf last)) =
                    (remainingAfter posOf items tok).filter (fun x => txPosLt (posOf last) (posOf x)) := by
                cases tok with
                | none => rfl
                | some t =>
                    simp only [remainingAfter, List.filter_filter]
                    have hlast_mem_take : last ∈ (items.filter (fun x => txPosLt t (posOf x))).take limit :=
                      List.mem_of_getLast? hgl
                    have hlast_mem : last ∈ items.filter (fun x => txPosLt t (posOf x)) :=
                      List.mem_of_mem_take hlast_mem_take
                    have ht_lt : txPosLt t (posOf last) = true := (List.mem_filter.mp hlast_mem).2
                    congr 1
                    funext x
                    cases hnx : txPosLt (posOf last) (posOf x) with
                    | false => simp
                    | true => simp [txPosLt_trans ht_lt hnx]
              rw [hfilter_eq]
              exact filter_gt_last_of_take posOf (remainingAfter posOf items tok) limit last hrem_sorted hgl
            have hnext_len : (remainingAfter posOf items (some (posOf last))).length < n := by
              rw [← hlen, hnext_eq, List.length_drop]
              omega
            have hrec := ih _ hnext_len (some (posOf last)) rfl
            rw [hrec, hnext_eq, List.take_append_drop]
      · simp only [hmore, ite_false]
        exact List.take_of_length_le (Nat.not_lt.mp hmore)

theorem collectAllPages_complete {α : Type} (posOf : α → TxPos)
    (items : List α) (limit : Nat) (hlim : 0 < limit)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true) :
    collectAllPages posOf items limit none = items :=
  collectAllPages_eq_remaining posOf items limit hlim hsorted none

/-! ## Section 5: End-to-End Theorem 3 — Ingestion Batch-Partition Equivalence -/

theorem ingestBatch_append (cs : CommittedState) (xs ys : List SourceBlock) :
    ingestBatch cs (xs ++ ys) = (ingestBatch cs xs).bind (fun cs' => ingestBatch cs' ys) := by
  induction xs generalizing cs with
  | nil => simp [ingestBatch]
  | cons b bs ih =>
      simp only [List.cons_append, ingestBatch]
      cases h : ingestBlock cs b with
      | none => rfl
      | some cs' => exact ih cs'

theorem ingestBatch_flatten (cs : CommittedState) (chunks : List (List SourceBlock)) :
    chunks.foldlM ingestBatch cs = ingestBatch cs chunks.flatten := by
  induction chunks generalizing cs with
  | nil => rfl
  | cons c cs_rest ih =>
      simp only [List.foldlM_cons, List.flatten_cons, ingestBatch_append]
      cases h : ingestBatch cs c with
      | none => rfl
      | some cs1 => exact ih cs1

theorem batch_partition_equivalence (cs : CommittedState)
    (chunks₁ chunks₂ : List (List SourceBlock))
    (hflat : chunks₁.flatten = chunks₂.flatten) :
    chunks₁.foldlM ingestBatch cs = chunks₂.foldlM ingestBatch cs := by
  rw [ingestBatch_flatten, ingestBatch_flatten, hflat]

theorem single_vs_batch_equivalence (cs : CommittedState) (bs : List SourceBlock) :
    bs.foldlM ingestBlock cs = ingestBatch cs bs := by
  induction bs generalizing cs with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.foldlM_cons, ingestBatch]
      cases h : ingestBlock cs b with
      | none => rfl
      | some cs1 => exact ih cs1

/-! ## Section 6: End-to-End Theorem 2 — Checkpoint Safety & Concurrent Pagination -/

theorem all_blocks_le_latestContext {cs : CommittedState} {ctx : Context}
    (hwf : committedStateWF cs = true)
    (hctx : latestContext cs = some ctx) :
    ∀ b ∈ cs.blocks, b.slot ≤ ctx.slot := by
  simp only [committedStateWF, Bool.and_eq_true] at hwf
  simp only [latestContext] at hctx
  cases hgl : cs.blocks.getLast? with
  | none => rw [hgl] at hctx; cases hctx
  | some lastBlk =>
      rw [hgl] at hctx; simp at hctx
      have hslot_eq : lastBlk.slot = ctx.slot := by rw [← hctx]
      rw [← hslot_eq]
      exact blocks_le_last cs.blocks lastBlk hwf.1 hgl

theorem tx_slot_eq_block_slot {cs : CommittedState}
    (hwf : committedStateWF cs = true) {b : IndexedBlock} {tx : IndexedTx}
    (hb : b ∈ cs.blocks) (htx : tx ∈ b.transactions) :
    tx.slot = b.slot := by
  simp only [committedStateWF, Bool.and_eq_true] at hwf
  have hbwf := (List.all_eq_true.mp hwf.2) b hb
  simp only [indexedBlockWF, Bool.and_eq_true] at hbwf
  have htxwf := (List.all_eq_true.mp hbwf.2) tx htx
  simp only [Bool.and_eq_true, beq_iff_eq] at htxwf
  exact htxwf.1

theorem canonicalByTags_append_split
    {cs₁ cs₂ : CommittedState} {ctx₁ : Context}
    (hwf₁ : committedStateWF cs₁ = true)
    (hwf₂ : committedStateWF cs₂ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hext : AppendOnlyExtension cs₁ cs₂)
    (tags : List Hash32) (rf : Option RingFilter) :
    canonicalByTags cs₁ tags rf {} ++
      canonicalByTags cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot) =
    canonicalByTags cs₂ tags rf {} := by
  rcases hext with ⟨htrees, extra, hblocks, hstrict, hrings⟩
  have hctx_blk : ∀ b ∈ cs₁.blocks, b.slot ≤ ctx₁.slot :=
    all_blocks_le_latestContext hwf₁ hctx₁
  have hlast_mem : ∃ lastBlk ∈ cs₁.blocks, lastBlk.slot = ctx₁.slot := by
    simp only [latestContext] at hctx₁
    cases hgl : cs₁.blocks.getLast? with
    | none => rw [hgl] at hctx₁; cases hctx₁
    | some lastBlk =>
        rw [hgl] at hctx₁; simp at hctx₁
        exact ⟨lastBlk, List.mem_of_getLast? hgl, by rw [← hctx₁]⟩
  rcases hlast_mem with ⟨lastBlk, hlast_in, hlast_slot⟩
  have hextra_gt : ∀ b₂ ∈ extra, ctx₁.slot < b₂.slot := fun b₂ hb₂ => by
    rw [← hlast_slot]; exact hstrict lastBlk hlast_in b₂ hb₂
  have hhydrate_eq : ∀ tx ∈ allCommittedTxs cs₁,
      ∀ e ∈ tx.events, hydrateEvent cs₁ tx.slot tx.signature e = hydrateEvent cs₂ tx.slot tx.signature e := by
    intro tx htx e he
    simp only [hydrateEvent, htrees, hrings tx htx e he]
  let f1 : IndexedTx → Option TransactionEventsView := fun tx =>
    if !({} : SlotFilter).contains tx.slot then none
    else if tx.events.any (eventMatchesTags tags rf) then
      some { slot := tx.slot, signature := tx.signature,
             events := (tx.events.filter (ringMatches rf)).map (hydrateEvent cs₁ tx.slot tx.signature) }
    else none
  let f2 : IndexedTx → Option TransactionEventsView := fun tx =>
    if !({} : SlotFilter).contains tx.slot then none
    else if tx.events.any (eventMatchesTags tags rf) then
      some { slot := tx.slot, signature := tx.signature,
             events := (tx.events.filter (ringMatches rf)).map (hydrateEvent cs₂ tx.slot tx.signature) }
    else none
  let fAfter : IndexedTx → Option TransactionEventsView := fun tx =>
    if !(SlotFilter.afterSlot ctx₁.slot).contains tx.slot then none
    else if tx.events.any (eventMatchesTags tags rf) then
      some { slot := tx.slot, signature := tx.signature,
             events := (tx.events.filter (ringMatches rf)).map (hydrateEvent cs₂ tx.slot tx.signature) }
    else none
  change (cs₁.blocks.flatMap (·.transactions)).filterMap f1 ++
    (cs₂.blocks.flatMap (·.transactions)).filterMap fAfter =
    (cs₂.blocks.flatMap (·.transactions)).filterMap f2
  rw [hblocks, List.flatMap_append, List.filterMap_append, List.filterMap_append]
  have hcs1_after_empty : (cs₁.blocks.flatMap (·.transactions)).filterMap fAfter = [] := by
    rw [List.filterMap_eq_nil_iff]
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    have hle : tx.slot ≤ ctx₁.slot := by rw [tx_slot_eq_block_slot hwf₁ hb htxb]; exact hctx_blk b hb
    have hnot : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = false := by
      simp [SlotFilter.afterSlot, SlotFilter.contains]; omega
    simp [fAfter, hnot]
  have hcs1_eq :
      (cs₁.blocks.flatMap (·.transactions)).filterMap f1 =
      (cs₁.blocks.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr
    intro tx htx
    simp only [f1, f2, SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split
    · congr 1; congr 1
      apply List.map_congr_left
      intro e he
      exact hhydrate_eq tx htx e (List.mem_filter.mp he).1
    · rfl
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by
      simp [SlotFilter.contains]
    dsimp only [fAfter, f2]
    rw [hcont, hcont0]
  rw [hcs1_after_empty, List.nil_append, hcs1_eq, hextra_eq]

theorem canonicalByNullifiers_append_split
    {cs₁ cs₂ : CommittedState} {ctx₁ : Context}
    (hwf₁ : committedStateWF cs₁ = true)
    (hwf₂ : committedStateWF cs₂ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hext : AppendOnlyExtension cs₁ cs₂)
    (nullifiers : List Hash32) :
    canonicalByNullifiers cs₁ nullifiers {} ++
      canonicalByNullifiers cs₂ nullifiers (SlotFilter.afterSlot ctx₁.slot) =
    canonicalByNullifiers cs₂ nullifiers {} := by
  rcases hext with ⟨htrees, extra, hblocks, hstrict, hrings⟩
  have hctx_blk := all_blocks_le_latestContext hwf₁ hctx₁
  have hlast_mem : ∃ lastBlk ∈ cs₁.blocks, lastBlk.slot = ctx₁.slot := by
    simp only [latestContext] at hctx₁
    cases hgl : cs₁.blocks.getLast? with
    | none => rw [hgl] at hctx₁; cases hctx₁
    | some lastBlk =>
        rw [hgl] at hctx₁; simp at hctx₁
        exact ⟨lastBlk, List.mem_of_getLast? hgl, by rw [← hctx₁]⟩
  rcases hlast_mem with ⟨lastBlk, hlast_in, hlast_slot⟩
  have hextra_gt : ∀ b₂ ∈ extra, ctx₁.slot < b₂.slot := fun b₂ hb₂ => by
    rw [← hlast_slot]; exact hstrict lastBlk hlast_in b₂ hb₂
  have hhydrate_eq : ∀ tx ∈ allCommittedTxs cs₁,
      ∀ e ∈ tx.events, hydrateEvent cs₁ tx.slot tx.signature e = hydrateEvent cs₂ tx.slot tx.signature e := by
    intro tx htx e he
    simp only [hydrateEvent, htrees, hrings tx htx e he]
  let f1 : IndexedTx → Option TransactionEventsView := fun tx =>
    if !({} : SlotFilter).contains tx.slot then none
    else if tx.events.any (eventMatchesNullifiers nullifiers) then
      some { slot := tx.slot, signature := tx.signature,
             events := tx.events.map (hydrateEvent cs₁ tx.slot tx.signature) }
    else none
  let f2 : IndexedTx → Option TransactionEventsView := fun tx =>
    if !({} : SlotFilter).contains tx.slot then none
    else if tx.events.any (eventMatchesNullifiers nullifiers) then
      some { slot := tx.slot, signature := tx.signature,
             events := tx.events.map (hydrateEvent cs₂ tx.slot tx.signature) }
    else none
  let fAfter : IndexedTx → Option TransactionEventsView := fun tx =>
    if !(SlotFilter.afterSlot ctx₁.slot).contains tx.slot then none
    else if tx.events.any (eventMatchesNullifiers nullifiers) then
      some { slot := tx.slot, signature := tx.signature,
             events := tx.events.map (hydrateEvent cs₂ tx.slot tx.signature) }
    else none
  change (cs₁.blocks.flatMap (·.transactions)).filterMap f1 ++
    (cs₂.blocks.flatMap (·.transactions)).filterMap fAfter =
    (cs₂.blocks.flatMap (·.transactions)).filterMap f2
  rw [hblocks, List.flatMap_append, List.filterMap_append, List.filterMap_append]
  have hcs1_after_empty : (cs₁.blocks.flatMap (·.transactions)).filterMap fAfter = [] := by
    rw [List.filterMap_eq_nil_iff]
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    have hle : tx.slot ≤ ctx₁.slot := by rw [tx_slot_eq_block_slot hwf₁ hb htxb]; exact hctx_blk b hb
    have hnot : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = false := by
      simp [SlotFilter.afterSlot, SlotFilter.contains]; omega
    simp [fAfter, hnot]
  have hcs1_eq :
      (cs₁.blocks.flatMap (·.transactions)).filterMap f1 =
      (cs₁.blocks.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr
    intro tx htx
    simp only [f1, f2, SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split
    · congr 1; congr 1
      apply List.map_congr_left
      intro e he; exact hhydrate_eq tx htx e he
    · rfl
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by
      simp [SlotFilter.contains]
    dsimp only [fAfter, f2]
    rw [hcont, hcont0]
  rw [hcs1_after_empty, List.nil_append, hcs1_eq, hextra_eq]

theorem canonicalEncryptedUtxos_append_split
    {cs₁ cs₂ : CommittedState} {ctx₁ : Context}
    (hwf₁ : committedStateWF cs₁ = true)
    (hwf₂ : committedStateWF cs₂ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hext : AppendOnlyExtension cs₁ cs₂)
    (tags : List Hash32) (rf : Option RingFilter) :
    canonicalEncryptedUtxos cs₁ tags rf {} ++
      canonicalEncryptedUtxos cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot) =
    canonicalEncryptedUtxos cs₂ tags rf {} := by
  rcases hext with ⟨htrees, extra, hblocks, hstrict, _⟩
  have hctx_blk := all_blocks_le_latestContext hwf₁ hctx₁
  have hlast_mem : ∃ lastBlk ∈ cs₁.blocks, lastBlk.slot = ctx₁.slot := by
    simp only [latestContext] at hctx₁
    cases hgl : cs₁.blocks.getLast? with
    | none => rw [hgl] at hctx₁; cases hctx₁
    | some lastBlk =>
        rw [hgl] at hctx₁; simp at hctx₁
        exact ⟨lastBlk, List.mem_of_getLast? hgl, by rw [← hctx₁]⟩
  rcases hlast_mem with ⟨lastBlk, hlast_in, hlast_slot⟩
  have hextra_gt : ∀ b₂ ∈ extra, ctx₁.slot < b₂.slot := fun b₂ hb₂ => by
    rw [← hlast_slot]; exact hstrict lastBlk hlast_in b₂ hb₂
  let mkOuts : List TreeMeta → IndexedTx → List EncryptedUtxoView := fun trees tx =>
    tx.events.flatMap (fun e =>
      if !ringMatches rf e then []
      else
        let outs := if tags.isEmpty && rf.isSome then e.outputs
                    else e.outputs.filter (fun o => tags.contains o.viewTag)
        outs.map (fun o =>
          { slot := tx.slot, signature := tx.signature,
            outputSlot := hydrateOutputSlot trees o,
            txViewingPk := e.txViewingPk, salt := e.salt }))
  let f2 : IndexedTx → Option TransactionOutputsView := fun tx =>
    if !({} : SlotFilter).contains tx.slot then none
    else
      let m := mkOuts cs₂.knownTrees tx
      if m.isEmpty then none else some { slot := tx.slot, signature := tx.signature, outputs := m }
  let fAfter : IndexedTx → Option TransactionOutputsView := fun tx =>
    if !(SlotFilter.afterSlot ctx₁.slot).contains tx.slot then none
    else
      let m := mkOuts cs₂.knownTrees tx
      if m.isEmpty then none else some { slot := tx.slot, signature := tx.signature, outputs := m }
  have hrew : canonicalEncryptedUtxos cs₁ tags rf {} =
      (cs₁.blocks.flatMap (·.transactions)).filterMap f2 := by
    unfold canonicalEncryptedUtxos allCommittedTxs
    rw [htrees]
  have hrew2 : canonicalEncryptedUtxos cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot) =
      (cs₂.blocks.flatMap (·.transactions)).filterMap fAfter := rfl
  have hrew3 : canonicalEncryptedUtxos cs₂ tags rf {} =
      (cs₂.blocks.flatMap (·.transactions)).filterMap f2 := rfl
  rw [hrew, hrew2, hrew3, hblocks, List.flatMap_append, List.filterMap_append, List.filterMap_append]
  have hcs1_after_empty : (cs₁.blocks.flatMap (·.transactions)).filterMap fAfter = [] := by
    rw [List.filterMap_eq_nil_iff]
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    have hle : tx.slot ≤ ctx₁.slot := by rw [tx_slot_eq_block_slot hwf₁ hb htxb]; exact hctx_blk b hb
    have hnot : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = false := by
      simp [SlotFilter.afterSlot, SlotFilter.contains]; omega
    simp [fAfter, hnot]
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by
      simp [SlotFilter.contains]
    dsimp only [fAfter, f2]
    rw [hcont, hcont0]
  rw [hcs1_after_empty, List.nil_append, hextra_eq]

theorem concurrent_split_tag_scan_complete
    {cs₁ cs₂ : CommittedState} {ctx₁ : Context}
    (hwf₁ : committedStateWF cs₁ = true)
    (hwf₂ : committedStateWF cs₂ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hext : AppendOnlyExtension cs₁ cs₂)
    (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (hlim : 0 < limit)
    (hmore : (canonicalByTags cs₁ tags rf {}).length > limit) :
    concurrentSplitTagScan cs₁ cs₂ tags rf limit = canonicalByTags cs₂ tags rf {} := by
  have hsplit := canonicalByTags_append_split hwf₁ hwf₂ hctx₁ hext tags rf
  have hsorted1 := canonicalByTags_strictlySorted hwf₁ tags rf {}
  have hsorted2 := canonicalByTags_strictlySorted hwf₂ tags rf {}
  unfold concurrentSplitTagScan
  dsimp only [paginate, remainingAfter]
  have htake_ne : (canonicalByTags cs₁ tags rf {}).take limit ≠ [] := by
    intro hnil
    have hl : ((canonicalByTags cs₁ tags rf {}).take limit).length = 0 := by rw [hnil]; rfl
    rw [List.length_take] at hl
    omega
  cases hgl : ((canonicalByTags cs₁ tags rf {}).take limit).getLast? with
  | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) htake_ne
  | some last =>
      simp only [hmore, ite_true, Option.map_some]
      rw [collectAllPages_eq_remaining txEventsPos (canonicalByTags cs₂ tags rf {}) limit hlim hsorted2 (some (txEventsPos last))]
      simp only [remainingAfter]
      rw [← hsplit, List.filter_append]
      have h1_tail :
          (canonicalByTags cs₁ tags rf {}).filter (fun x => txPosLt (txEventsPos last) (txEventsPos x)) =
            (canonicalByTags cs₁ tags rf {}).drop limit :=
        filter_gt_last_of_take txEventsPos (canonicalByTags cs₁ tags rf {}) limit last hsorted1 hgl
      have h_extra_all :
          (canonicalByTags cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot)).filter
              (fun x => txPosLt (txEventsPos last) (txEventsPos x)) =
            canonicalByTags cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot) := by
        rw [List.filter_eq_self]
        intro x hx
        have hlast_in_h1 : last ∈ canonicalByTags cs₁ tags rf {} :=
          List.mem_of_mem_take (List.mem_of_getLast? hgl)
        have hlast_le : last.slot ≤ ctx₁.slot := by
          rcases List.mem_filterMap.mp hlast_in_h1 with ⟨tx, htx, hsome⟩
          rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
          split at hsome
          · cases hsome
          · split at hsome
            · cases hsome
              rw [tx_slot_eq_block_slot hwf₁ hb htxb]
              exact all_blocks_le_latestContext hwf₁ hctx₁ b hb
            · cases hsome
        have hx_gt : ctx₁.slot < x.slot := by
          rcases List.mem_filterMap.mp hx with ⟨tx, _, hsome⟩
          split at hsome
          · cases hsome
          · rename_i hnot
            split at hsome
            · cases hsome
              have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
                cases hc : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot <;> simp_all
              simp [SlotFilter.afterSlot, SlotFilter.contains] at hcont
              exact hcont
            · cases hsome
        have hlt_slot : last.slot < x.slot := Nat.lt_of_le_of_lt hlast_le hx_gt
        simp [txPosLt, txEventsPos, hlt_slot]
      rw [h1_tail, h_extra_all, ← List.append_assoc, List.take_append_drop]

/-! ## Section 7: Phase 8 Proofs — Merkle State, Indexed Nullifier Tree & Snapshot Recovery -/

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

theorem merkle_proof_roundtrip {α : Type} [DecidableEq α] (combine : α → α → α) :
    ∀ {h : Nat} (t : BinTree α h) (idx : Nat),
      idx < 2 ^ h →
      verifyMerklePath combine (t.leafAt idx) (t.proofAt combine idx) = t.root combine := by
  intro h t
  induction t with
  | leaf v => intro _ _; rfl
  | @node h l r ihl ihr =>
      intro idx hidx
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
      intro i j _ hi hj hij
      simp at hi hj; omega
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

theorem slotFinalSeq_uniform (writes : List StateLeafWrite) (sl : Slot)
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

theorem indexed_tree_init_wf (maxBound : Nat) (hpos : 0 < maxBound) :
    IndexedTreeWF (IndexedTreeState.init maxBound) := by
  refine ⟨hpos, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e he; simp [IndexedTreeState.init] at he; subst he; exact ⟨hpos, Nat.le_refl _⟩
  · intro e₁ h1 e₂ h2 _; simp [IndexedTreeState.init] at h1 h2; rw [h1, h2]
  · intro e₁ h1 e₂ h2 _; simp [IndexedTreeState.init] at h1 h2; rw [h1, h2]
  · intro e he; simp [IndexedTreeState.init] at he; subst he; exact Nat.zero_lt_one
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
  rcases hwf with ⟨hpos, hranges, huniqIdx, huniqVal, hltNext, hcov, hdisj⟩
  unfold IndexedTreeState.insertOne at hins
  by_cases hbad : ((v == 0) || decide (v ≥ st.maxBound) || st.containsValue v) = true
  · simp [hbad] at hins
  · simp only [hbad, Bool.false_eq_true, ↓reduceIte] at hins
    have hnot_or : ¬(v = 0 ∨ v ≥ st.maxBound ∨ st.containsValue v = true) := by
      intro hor
      apply hbad
      rcases hor with rfl | hge | hcont
      · simp
      · simp [hge]
      · simp [hcont]
    have hv_ltM : v < st.maxBound := by
      have : ¬(v ≥ st.maxBound) := fun h => hnot_or (Or.inr (Or.inl h))
      omega
    have hv_absent : ∀ e ∈ st.elems, e.value ≠ v := by
      intro e he heq
      apply hnot_or
      right; right
      unfold IndexedTreeState.containsValue
      exact List.any_eq_true.mpr ⟨e, he, by simp [heq]⟩
    cases hlow : st.findLow v with
    | none => rw [hlow] at hins; cases hins
    | some low =>
        rw [hlow] at hins
        cases hins
        have hlow_mem : low ∈ st.elems := List.mem_of_find?_eq_some hlow
        have hlow_pred : low.value < v ∧ v < low.nextValue := by
          have hp := List.find?_some hlow
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
          exact hp
        have hlow_range := hranges low hlow_mem
        let f : IndexedElem → IndexedElem := fun e =>
          if e.leafIndex == low.leafIndex then
            { e with nextIndex := st.nextLeaf, nextValue := v, seq := batchSeq }
          else e
        let newElem : IndexedElem :=
          { leafIndex := st.nextLeaf
            value := v
            nextIndex := low.nextIndex
            nextValue := low.nextValue
            seq := batchSeq }
        have hf_eq : ∀ e ∈ st.elems,
            (e.leafIndex == low.leafIndex) = true → e = low :=
          fun e he hidx => huniqIdx e he low hlow_mem (beq_iff_eq.mp hidx)
        have hf_val : ∀ e, (f e).value = e.value := by intro e; dsimp only [f]; split <;> rfl
        have hf_idx : ∀ e, (f e).leafIndex = e.leafIndex := by intro e; dsimp only [f]; split <;> rfl
        refine ⟨hpos, ?_, ?_, ?_, ?_, ?_, ?_⟩
        · intro e he
          rw [List.mem_append, List.mem_map, List.mem_singleton] at he
          rcases he with ⟨e0, he0, rfl⟩ | rfl
          · by_cases hidx : e0.leafIndex == low.leafIndex
            · have he0_eq := hf_eq e0 he0 hidx
              subst he0_eq
              simp only [hidx, ite_true]
              exact ⟨hlow_pred.1, Nat.le_of_lt hv_ltM⟩
            · simp only [hidx]
              exact hranges e0 he0
          · exact ⟨hlow_pred.2, hlow_range.2⟩
        · intro e₁ h1 e₂ h2 hidx_eq
          rw [List.mem_append, List.mem_map, List.mem_singleton] at h1 h2
          rcases h1 with ⟨a, ha, rfl⟩ | rfl <;> rcases h2 with ⟨b, hb, rfl⟩ | rfl
          · rw [hf_idx a, hf_idx b] at hidx_eq
            have hab : a = b := huniqIdx a ha b hb hidx_eq
            subst hab; rfl
          · rw [hf_idx a] at hidx_eq
            change a.leafIndex = st.nextLeaf at hidx_eq
            have := hltNext a ha
            omega
          · rw [hf_idx b] at hidx_eq
            change st.nextLeaf = b.leafIndex at hidx_eq
            have := hltNext b hb
            omega
          · rfl
        · intro e₁ h1 e₂ h2 hval_eq
          rw [List.mem_append, List.mem_map, List.mem_singleton] at h1 h2
          rcases h1 with ⟨a, ha, rfl⟩ | rfl <;> rcases h2 with ⟨b, hb, rfl⟩ | rfl
          · rw [hf_val a, hf_val b] at hval_eq
            have hab : a = b := huniqVal a ha b hb hval_eq
            subst hab; rfl
          · rw [hf_val a] at hval_eq
            exact absurd hval_eq (hv_absent a ha)
          · rw [hf_val b] at hval_eq
            exact absurd hval_eq.symm (hv_absent b hb)
          · rfl
        · intro e he
          rw [List.mem_append, List.mem_map, List.mem_singleton] at he
          rcases he with ⟨e0, he0, rfl⟩ | rfl
          · rw [hf_idx e0]
            exact Nat.lt_succ_of_lt (hltNext e0 he0)
          · exact Nat.lt_succ_self _
        · intro x hx0 hxM
          by_cases hxv : x = v
          · left
            refine ⟨newElem, List.mem_append_right _ (by simp [newElem]), hxv.symm⟩
          · rcases hcov x hx0 hxM with ⟨e0, he0, hval⟩ | ⟨e0, he0, hlt1, hlt2⟩
            · left
              refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
              rw [hf_val e0]; exact hval
            · right
              by_cases hidx : e0.leafIndex == low.leafIndex
              · have he0_eq := hf_eq e0 he0 hidx
                by_cases hxlv : x < v
                · refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
                  simp only [f, hidx, ite_true]
                  exact ⟨hlt1, hxlv⟩
                · refine ⟨newElem, List.mem_append_right _ (by simp [newElem]), ?_⟩
                  rw [he0_eq] at hlt2
                  change v < x ∧ x < low.nextValue
                  exact ⟨by omega, hlt2⟩
              · refine ⟨f e0, List.mem_append_left _ (List.mem_map.mpr ⟨e0, he0, rfl⟩), ?_⟩
                simp only [f, hidx]
                exact ⟨hlt1, hlt2⟩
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
            · simp only [hidx, ite_true] at hlt1 hlt2
              change a.value < v at hlt1
              change v < v at hlt2
              omega
            · simp only [hidx] at hlt1 hlt2
              change a.value < v at hlt1
              change v < a.nextValue at hlt2
              by_cases hav : a.value < low.value
              · exact hdisj a ha low hlow_mem ⟨hav, Nat.lt_trans hlow_pred.1 hlt2⟩
              · by_cases hlv : low.value < a.value
                · exact hdisj low hlow_mem a ha ⟨hlv, Nat.lt_trans hlt1 hlow_pred.2⟩
                · have haeq : a = low := huniqVal a ha low hlow_mem (by omega)
                  rw [haeq] at hidx
                  simp at hidx
          · rw [hf_val b] at hlt1 hlt2
            change v < b.value at hlt1
            change b.value < low.nextValue at hlt2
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
      | some st1 =>
          rw [h1] at hins
          exact ih (indexed_tree_insertOne_preserves_wf hwf h1) hins

theorem indexed_tree_non_inclusion_sound
    {st : IndexedTreeState} (hwf : IndexedTreeWF st)
    (queued : List Nat) (v : Nat) :
    (queued.contains v = true ∨ st.containsValue v = true →
      queryNonInclusion st queued v = none) ∧
    (0 < v → v < st.maxBound → queued.contains v = false → st.containsValue v = false →
      ∃ lo hi, queryNonInclusion st queued v = some (lo, hi) ∧ lo < v ∧ v < hi) := by
  constructor
  · intro hor
    unfold queryNonInclusion
    rcases hor with hq | hc
    · rw [hq]; simp
    · rw [hc]; simp
  · intro hv0 hvM hnq hnc
    rcases hwf with ⟨_, _, _, _, _, hcov, _⟩
    have hnot_in : ¬∃ e ∈ st.elems, e.value = v := by
      rintro ⟨e, he, hveq⟩
      have : st.containsValue v = true :=
        List.any_eq_true.mpr ⟨e, he, by simp [hveq]⟩
      rw [hnc] at this; cases this
    have hex : ∃ e ∈ st.elems, e.value < v ∧ v < e.nextValue := by
      rcases hcov v hv0 hvM with h | h
      · exact absurd h hnot_in
      · exact h
    have hfind : ∃ e, st.findLow v = some e ∧ e.value < v ∧ v < e.nextValue := by
      cases hf : st.findLow v with
      | none =>
          rcases hex with ⟨e, he, h1, h2⟩
          have hfalse := (List.find?_eq_none.mp hf) e he
          simp [h1, h2] at hfalse
      | some e =>
          have hp := List.find?_some hf
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
          exact ⟨e, rfl, hp.1, hp.2⟩
    rcases hfind with ⟨e, hf, h1, h2⟩
    refine ⟨e.value, e.nextValue, ?_, h1, h2⟩
    unfold queryNonInclusion
    have hv_ne0 : (v == 0) = false := by simp; omega
    have hv_nlt : decide (v ≥ st.maxBound) = false := by simp; omega
    rw [hv_ne0, hv_nlt, hnq, hnc, hf]
    rfl

theorem indexed_tree_gap_fails_closed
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

theorem indexed_tree_insertMany_append
    (st : IndexedTreeState) (xs ys : List Nat) (seq : Nat) :
    st.insertMany (xs ++ ys) seq =
      (st.insertMany xs seq).bind (fun st1 => st1.insertMany ys seq) := by
  unfold IndexedTreeState.insertMany
  induction xs generalizing st with
  | nil => simp
  | cons x rest ih =>
      simp only [List.cons_append, List.foldlM_cons]
      cases st.insertOne x seq with
      | none => rfl
      | some st1 => exact ih st1

/-! ## Section 8: Snapshot Recovery Equivalence -/

private theorem eq_nil_of_isEmpty {α : Type} {xs : List α} (h : xs.isEmpty = true) : xs = [] := by
  cases xs with
  | nil => rfl
  | cons _ _ => cases h

theorem projectBlock_trimBlockForSnapshot (trees : List TreeMeta) (b : SourceBlock) :
    projectBlock trees (trimBlockForSnapshot b) = projectBlock trees b := by
  unfold projectBlock trimBlockForSnapshot projectRingRegistrations projectNullifierBatches
  dsimp only
  congr 1
  · congr 1
    induction b.transactions with
    | nil => rfl
    | cons tx rest ih =>
        simp only [List.filter_cons]
        by_cases hkeep : (!tx.events.isEmpty || !tx.ringRegistrations.isEmpty || !tx.nullifierBatches.isEmpty) = true
        · simp only [hkeep, ↓reduceIte, List.filterMap_cons, ih]
        · simp only [hkeep, Bool.false_eq_true, ↓reduceIte, List.filterMap_cons]
          have hev_empty : tx.events.isEmpty = true := by
            cases h : tx.events.isEmpty with
            | true => rfl
            | false => exfalso; apply hkeep; simp [h]
          have hempty : tx.events = [] := eq_nil_of_isEmpty hev_empty
          simp [projectTx, hempty, sortBy, ih]
  · induction b.transactions with
    | nil => rfl
    | cons tx rest ih =>
        simp only [List.filter_cons]
        by_cases hkeep : (!tx.events.isEmpty || !tx.ringRegistrations.isEmpty || !tx.nullifierBatches.isEmpty) = true
        · simp only [hkeep, ↓reduceIte, List.flatMap_cons, ih]
        · simp only [hkeep, Bool.false_eq_true, ↓reduceIte, List.flatMap_cons]
          have hreg_empty : tx.ringRegistrations.isEmpty = true := by
            cases h : tx.ringRegistrations.isEmpty with
            | true => rfl
            | false => exfalso; apply hkeep; simp [h]
          have hempty : tx.ringRegistrations = [] := eq_nil_of_isEmpty hreg_empty
          simp [hempty, ih]
  · induction b.transactions with
    | nil => rfl
    | cons tx rest ih =>
        simp only [List.filter_cons]
        by_cases hkeep : (!tx.events.isEmpty || !tx.ringRegistrations.isEmpty || !tx.nullifierBatches.isEmpty) = true
        · simp only [hkeep, ↓reduceIte, List.flatMap_cons, ih]
        · simp only [hkeep, Bool.false_eq_true, ↓reduceIte, List.flatMap_cons]
          have hnb_empty : tx.nullifierBatches.isEmpty = true := by
            cases h : tx.nullifierBatches.isEmpty with
            | true => rfl
            | false => exfalso; apply hkeep; simp [h]
          have hempty : tx.nullifierBatches = [] := eq_nil_of_isEmpty hnb_empty
          simp [hempty, ih]

theorem ingestBlock_trimBlockForSnapshot (cs : CommittedState) (b : SourceBlock) :
    ingestBlock cs (trimBlockForSnapshot b) = ingestBlock cs b := by
  unfold ingestBlock
  rw [projectBlock_trimBlockForSnapshot]
  rfl

theorem ingestBatch_trimBlockForSnapshot (cs : CommittedState) (bs : List SourceBlock) :
    ingestBatch cs (bs.map trimBlockForSnapshot) = ingestBatch cs bs := by
  induction bs generalizing cs with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.map_cons, ingestBatch, ingestBlock_trimBlockForSnapshot]
      cases ingestBlock cs b with
      | none => rfl
      | some cs' => exact ih cs'

theorem snapshot_recovery_equivalence (cs : CommittedState)
    (prefixBlocks suffixBlocks : List SourceBlock) :
    ingestBatch cs (prefixBlocks ++ suffixBlocks) =
      (ingestBatch cs (prefixBlocks.map trimBlockForSnapshot)).bind
        (fun cs' => ingestBatch cs' suffixBlocks) := by
  rw [ingestBatch_append, ingestBatch_trimBlockForSnapshot]

end Photon.Proofs

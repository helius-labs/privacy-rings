import Photon.STS
import Photon.Model
import Photon.Merkle
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Checkpoint
import Photon.Order
import Photon.MerkleProofs

/-!
# Reachability Invariants & Append-Only Extension Lemmas

Proves that every reachable state of `photonSTS` satisfies:
- `committedStateWF` (strictly ascending block slots and well-formed transactions/events),
- `uniqueSigsAcrossBlocks` (no two distinct slots share a transaction signature),
- `nullifierTreesWF` (every nullifier tree in `s.committed.nullifierTrees`
  satisfies the full linked-list invariant `IndexedTreeWF` — Finding #7 & #16).

Also proves the canonical append-only split lemmas used by checkpoint and
concurrent-ingestion pagination theorems.
-/

namespace Photon.Reachability

open Photon
open Photon.Order
open Photon.MerkleProofs

/-- Global signature uniqueness invariant: no two distinct slots share a signature. -/
def uniqueSigsAcrossBlocks (cs : CommittedState) : Prop :=
  ∀ b₁ ∈ cs.blocks, ∀ b₂ ∈ cs.blocks,
    ∀ tx₁ ∈ b₁.transactions, ∀ tx₂ ∈ b₂.transactions,
      tx₁.signature = tx₂.signature → b₁.slot = b₂.slot

/-- Every tracked nullifier tree in `cs.nullifierTrees` satisfies `IndexedTreeWF`. -/
def nullifierTreesWF (cs : CommittedState) : Prop :=
  ∀ p ∈ cs.nullifierTrees, IndexedTreeWF p.2

private theorem upsertNullifierTree_preserves_wf
    {trees : List (Pubkey × IndexedTreeState)} {pk : Pubkey} {st : IndexedTreeState}
    (hall : ∀ p ∈ trees, IndexedTreeWF p.2) (hst : IndexedTreeWF st) :
    ∀ p ∈ upsertNullifierTree trees pk st, IndexedTreeWF p.2 := by
  induction trees with
  | nil =>
      intro p hp
      simp [upsertNullifierTree] at hp
      subst hp; exact hst
  | cons hd tl ih =>
      intro p hp
      simp only [upsertNullifierTree] at hp
      by_cases hk : hd.1 == pk
      · simp only [hk, ↓reduceIte, List.mem_cons] at hp
        rcases hp with rfl | hp'
        · exact hst
        · exact hall p (List.mem_cons_of_mem hd hp')
      · simp only [hk, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at hp
        rcases hp with rfl | hp'
        · exact hall hd (by simp)
        · exact ih (fun q hq => hall q (List.mem_cons_of_mem hd hq)) p hp'

private theorem applyBlockNullifierBatches_preserves_wf
    {blocks : List IndexedBlock} {trees trees' : List (Pubkey × IndexedTreeState)}
    {batches : List NullifierBatchSpec}
    (hall : ∀ p ∈ trees, IndexedTreeWF p.2)
    (happ : applyBlockNullifierBatches blocks trees batches = some trees') :
    ∀ p ∈ trees', IndexedTreeWF p.2 := by
  unfold applyBlockNullifierBatches at happ
  induction batches generalizing trees with
  | nil => simp at happ; subst happ; exact hall
  | cons nb rest ih =>
      simp only [List.foldlM_cons] at happ
      have hcur_wf : IndexedTreeWF (lookupNullifierTree trees nb.tree) := by
        unfold lookupNullifierTree
        cases hfind : trees.find? (fun p => p.1 == nb.tree) with
        | none =>
            exact indexed_tree_init_wf bn254FieldMaxNat (by decide)
        | some p =>
            exact hall p (List.mem_of_find?_eq_some hfind)
      cases h1 : (lookupNullifierTree trees nb.tree).applyBatchEvent
          (queuedNullifiersNatForTree blocks nb.tree)
          nb.oldNextIndex nb.zkpBatchSize nb.numUpdate nb.sequenceNumber with
      | none => rw [h1] at happ; cases happ
      | some st1 =>
          rw [h1] at happ
          have hst1_wf := indexed_tree_applyBatchEvent_preserves_wf hcur_wf h1
          exact ih (upsertNullifierTree_preserves_wf hall hst1_wf) happ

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
          rw [hfind] at hing; dsimp only at hing
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp [heq] at hing; subst hing; exact hwf
          · simp [heq] at hing
      | none =>
          rw [hfind] at hing; dsimp only at hing
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              have hnil : cs.blocks = [] := by
                unfold maxIndexedSlot at hmax
                cases hgl : cs.blocks.getLast? with
                | none => exact List.getLast?_eq_none_iff.mp hgl
                | some _ => rw [hgl] at hmax; cases hmax
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    simp [committedStateWF, hnil, listStrictlySorted, hproj]
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · rename_i hcond
                cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    simp only [Bool.and_eq_true] at hcond
                    have hafter : lastSlot < b.slot := of_decide_eq_true hcond.1.1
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
                            simp [maxIndexedSlot, hgl] at hmax; exact hmax
                          have hle : blk.slot ≤ lastBlk.slot :=
                            blocks_le_last cs.blocks lastBlk hslots hgl blk hblk
                          rw [hls] at hle
                          exact decide_eq_true (Nat.lt_of_le_of_lt hle hafter)
                    · rw [List.all_append]; simp [hall, hproj]
              · cases hing

theorem ingestBatch_preserves_wf {cs cs' : CommittedState} {bs : List SourceBlock}
    (hwf : committedStateWF cs = true)
    (hing : ingestBatch cs bs = some cs') :
    committedStateWF cs' = true := by
  induction bs generalizing cs with
  | nil => simp [ingestBatch] at hing; subst hing; exact hwf
  | cons b bs ih =>
      simp only [ingestBatch] at hing
      cases hb : ingestBlock cs b with
      | none => rw [hb] at hing; cases hing
      | some cs1 => rw [hb] at hing; exact ih (ingestBlock_preserves_wf hwf hb) hing

theorem ingestBlock_preserves_nullifierTreesWF {cs cs' : CommittedState} {b : SourceBlock}
    (hwf : nullifierTreesWF cs)
    (hing : ingestBlock cs b = some cs') :
    nullifierTreesWF cs' := by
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
          · simp [heq] at hing; subst hing; exact hwf
          · simp [heq] at hing
      | none =>
          rw [hfind] at hing; dsimp only at hing
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    exact applyBlockNullifierBatches_preserves_wf hwf hnb
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    exact applyBlockNullifierBatches_preserves_wf hwf hnb
              · cases hing

theorem ingestBatch_preserves_nullifierTreesWF {cs cs' : CommittedState} {bs : List SourceBlock}
    (hwf : nullifierTreesWF cs)
    (hing : ingestBatch cs bs = some cs') :
    nullifierTreesWF cs' := by
  induction bs generalizing cs with
  | nil => simp [ingestBatch] at hing; subst hing; exact hwf
  | cons b bs ih =>
      simp only [ingestBatch] at hing
      cases hb : ingestBlock cs b with
      | none => rw [hb] at hing; cases hing
      | some cs1 => rw [hb] at hing; exact ih (ingestBlock_preserves_nullifierTreesWF hwf hb) hing

theorem reachable_committedStateWF :
    ∀ {s : IndexerState}, Reachable photonSTS s → committedStateWF s.committed = true
  | _, .initial hinit => by
      rcases hinit with ⟨hblocks, _, _⟩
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBlock_preserves_wf ih hb
      | indexBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed bs with
            | none => rw [hb] at hstep; cases hstep
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_wf ih hb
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
              | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_wf ih hb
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_wf ih hb
      | queryByTags _ => cases hstep; exact ih
      | queryByNullifiers _ => cases hstep; exact ih
      | queryBySignature _ => cases hstep; exact ih
      | queryEncryptedUtxos _ => cases hstep; exact ih
      | queryNextPageTags _ => cases hstep; exact ih
      | resumeFromCheckpointTags _ => cases hstep; exact ih

theorem reachable_nullifierTreesWF :
    ∀ {s : IndexerState}, Reachable photonSTS s → nullifierTreesWF s.committed
  | _, .initial hinit => by
      rcases hinit with ⟨_, hnt, _⟩
      intro p hp; rw [hnt] at hp; cases hp
  | _, @Reachable.step _ s t a hr hstep => by
      have ih := reachable_nullifierTreesWF hr
      change photonNext s a = some t at hstep
      cases a with
      | setTreeMeta trees =>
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBlock_preserves_nullifierTreesWF ih hb
      | indexBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed bs with
            | none => rw [hb] at hstep; cases hstep
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_nullifierTreesWF ih hb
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
              | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_nullifierTreesWF ih hb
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_nullifierTreesWF ih hb
      | queryByTags _ => cases hstep; exact ih
      | queryByNullifiers _ => cases hstep; exact ih
      | queryBySignature _ => cases hstep; exact ih
      | queryEncryptedUtxos _ => cases hstep; exact ih
      | queryNextPageTags _ => cases hstep; exact ih
      | resumeFromCheckpointTags _ => cases hstep; exact ih

private theorem append_block_uniqueSigs {cs : CommittedState} {b : SourceBlock}
    {nt' : List (Pubkey × IndexedTreeState)}
    (hu : uniqueSigsAcrossBlocks cs)
    (hfresh : (projectBlock cs.knownTrees b).transactions.all
      (fun tx => !hasSignatureInOtherSlot cs b.slot tx.signature) = true) :
    uniqueSigsAcrossBlocks
      { cs with blocks := cs.blocks ++ [projectBlock cs.knownTrees b], nullifierTrees := nt' } := by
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
              split at hing
              · rename_i hcond
                simp only [Bool.and_eq_true] at hcond
                cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' => rw [hnb] at hing; cases hing; exact append_block_uniqueSigs hu hcond.1.2
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · rename_i hcond
                simp only [Bool.and_eq_true] at hcond
                cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    exact append_block_uniqueSigs hu hcond.1.2
              · cases hing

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
      | some cs1 => rw [hb] at hing; exact ih (ingestBlock_preserves_uniqueSigs hu hb) hing

theorem reachable_uniqueSigs :
    ∀ {s : IndexerState}, Reachable photonSTS s → uniqueSigsAcrossBlocks s.committed
  | _, .initial hinit => by
      rcases hinit with ⟨hblocks, _, _⟩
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
      | pauseTree _ _ =>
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBlock_preserves_uniqueSigs ih hb
      | indexBatch bs =>
          simp only [photonNext] at hstep
          split at hstep
          · cases hstep
          · cases hb : ingestBatch s.committed bs with
            | none => rw [hb] at hstep; cases hstep
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_uniqueSigs ih hb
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
              | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_uniqueSigs ih hb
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
            | some cs' => rw [hb] at hstep; cases hstep; exact ingestBatch_preserves_uniqueSigs ih hb
      | queryByTags _ => cases hstep; exact ih
      | queryByNullifiers _ => cases hstep; exact ih
      | queryBySignature _ => cases hstep; exact ih
      | queryEncryptedUtxos _ => cases hstep; exact ih
      | queryNextPageTags _ => cases hstep; exact ih
      | resumeFromCheckpointTags _ => cases hstep; exact ih

/-! ## Block Slot Bounds & Append-Only Canonical History Splits -/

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

theorem firstIndexedSlot_le_all_blocks {cs : CommittedState} {first : Slot}
    (hwf : committedStateWF cs = true)
    (hfirst : firstIndexedSlot cs = some first) :
    ∀ b ∈ cs.blocks, first ≤ b.slot := by
  simp only [committedStateWF, Bool.and_eq_true] at hwf
  simp only [firstIndexedSlot] at hfirst
  cases hhd : cs.blocks with
  | nil => rw [hhd] at hfirst; cases hfirst
  | cons b0 rest =>
      rw [hhd] at hfirst hwf
      simp at hfirst
      intro b hb
      rcases List.mem_cons.mp hb with rfl | hb'
      · rw [← hfirst]; exact Nat.le_refl _
      · have hlt := listStrictlySorted_head_lt_mem (fun u v => decide (u.slot < v.slot))
          slot_lt_trans hwf.1 b hb'
        rw [← hfirst]
        exact Nat.le_of_lt (of_decide_eq_true hlt)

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

theorem appendOnly_preserves_first_and_advances_latest
    {cs₁ cs₂ : CommittedState} {ctx₁ : Context}
    (hwf₂ : committedStateWF cs₂ = true)
    (hctx₁ : latestContext cs₁ = some ctx₁)
    (hext : AppendOnlyExtension cs₁ cs₂) :
    firstIndexedSlot cs₂ = firstIndexedSlot cs₁ ∧
    ∃ ctx₂, latestContext cs₂ = some ctx₂ ∧ ctx₁.slot ≤ ctx₂.slot := by
  rcases hext with ⟨_, extra, hblocks, _, _⟩
  have hne₁ : cs₁.blocks ≠ [] := by
    intro hnil; simp [latestContext, hnil] at hctx₁
  have hfirst : firstIndexedSlot cs₂ = firstIndexedSlot cs₁ := by
    unfold firstIndexedSlot
    rw [hblocks]
    cases h : cs₁.blocks with
    | nil => exact absurd h hne₁
    | cons _ _ => rfl
  have hgl₁ : ∃ last₁, cs₁.blocks.getLast? = some last₁ ∧ last₁.slot = ctx₁.slot := by
    simp only [latestContext] at hctx₁
    cases hgl : cs₁.blocks.getLast? with
    | none => rw [hgl] at hctx₁; cases hctx₁
    | some last₁ => rw [hgl] at hctx₁; simp at hctx₁; exact ⟨last₁, rfl, by rw [← hctx₁]⟩
  rcases hgl₁ with ⟨last₁, hgl₁, hslot₁⟩
  have hne₂ : cs₂.blocks ≠ [] := by
    rw [hblocks]; intro hnil; exact hne₁ (List.append_eq_nil_iff.mp hnil).1
  cases hgl₂ : cs₂.blocks.getLast? with
  | none => exact absurd (List.getLast?_eq_none_iff.mp hgl₂) hne₂
  | some last₂ =>
      have hctx₂ : latestContext cs₂ = some { slot := last₂.slot, blockTime := last₂.blockTime } := by
        simp [latestContext, hgl₂]
      refine ⟨hfirst, { slot := last₂.slot, blockTime := last₂.blockTime }, hctx₂, ?_⟩
      have hmem₁ : last₁ ∈ cs₂.blocks := by
        rw [hblocks]; exact List.mem_append_left extra (List.mem_of_getLast? hgl₁)
      have hle := all_blocks_le_latestContext hwf₂ hctx₂ last₁ hmem₁
      simpa [hslot₁] using hle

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
    intro tx htx e he; simp only [hydrateEvent, htrees, hrings tx htx e he]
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
    apply list_filterMap_congr; intro tx htx
    simp only [f1, f2, SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split
    · congr 1; congr 1
      apply List.map_congr_left; intro e he
      exact hhydrate_eq tx htx e (List.mem_filter.mp he).1
    · rfl
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr; intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by simp [SlotFilter.contains]
    dsimp only [fAfter, f2]; rw [hcont, hcont0]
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
    intro tx htx e he; simp only [hydrateEvent, htrees, hrings tx htx e he]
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
    rw [List.filterMap_eq_nil_iff]; intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    have hle : tx.slot ≤ ctx₁.slot := by rw [tx_slot_eq_block_slot hwf₁ hb htxb]; exact hctx_blk b hb
    have hnot : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = false := by
      simp [SlotFilter.afterSlot, SlotFilter.contains]; omega
    simp [fAfter, hnot]
  have hcs1_eq :
      (cs₁.blocks.flatMap (·.transactions)).filterMap f1 =
      (cs₁.blocks.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr; intro tx htx
    simp only [f1, f2, SlotFilter.contains, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split
    · congr 1; congr 1; apply List.map_congr_left; intro e he; exact hhydrate_eq tx htx e he
    · rfl
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr; intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by simp [SlotFilter.contains]
    dsimp only [fAfter, f2]; rw [hcont, hcont0]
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
    unfold canonicalEncryptedUtxos allCommittedTxs; rw [htrees]
  have hrew2 : canonicalEncryptedUtxos cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot) =
      (cs₂.blocks.flatMap (·.transactions)).filterMap fAfter := rfl
  have hrew3 : canonicalEncryptedUtxos cs₂ tags rf {} =
      (cs₂.blocks.flatMap (·.transactions)).filterMap f2 := rfl
  rw [hrew, hrew2, hrew3, hblocks, List.flatMap_append, List.filterMap_append, List.filterMap_append]
  have hcs1_after_empty : (cs₁.blocks.flatMap (·.transactions)).filterMap fAfter = [] := by
    rw [List.filterMap_eq_nil_iff]; intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    have hle : tx.slot ≤ ctx₁.slot := by rw [tx_slot_eq_block_slot hwf₁ hb htxb]; exact hctx_blk b hb
    have hnot : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = false := by
      simp [SlotFilter.afterSlot, SlotFilter.contains]; omega
    simp [fAfter, hnot]
  have hextra_eq :
      (extra.flatMap (·.transactions)).filterMap fAfter =
      (extra.flatMap (·.transactions)).filterMap f2 := by
    apply list_filterMap_congr; intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b2, hb2, htxb2⟩
    have hb2_in_cs2 : b2 ∈ cs₂.blocks := by rw [hblocks]; exact List.mem_append_right _ hb2
    have hgt : ctx₁.slot < tx.slot := by rw [tx_slot_eq_block_slot hwf₂ hb2_in_cs2 htxb2]; exact hextra_gt b2 hb2
    have hcont : (SlotFilter.afterSlot ctx₁.slot).contains tx.slot = true := by
      simp [SlotFilter.afterSlot, SlotFilter.contains, hgt]
    have hcont0 : ({} : SlotFilter).contains tx.slot = true := by simp [SlotFilter.contains]
    dsimp only [fAfter, f2]; rw [hcont, hcont0]
  rw [hcs1_after_empty, List.nil_append, hextra_eq]

end Photon.Reachability

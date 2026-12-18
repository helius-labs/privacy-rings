import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Order
import Photon.Reachability

/-!
# Ingestion, Atomicity, Batch Partitioning & Snapshot Recovery Proofs

Proves:
- **End-to-End Theorem 3** (Batch-Partition Equivalence, under explicit valid
  ordered-batch preconditions; intra-batch SQL duplicate differences on
  PostgreSQL are outside the modeled valid-batch domain — Finding #11).
- **End-to-End Theorem 4** (Clean Snapshot Recovery Equivalence) AND
  **Theorem 4b** (Interrupted Snapshot Recovery Equivalence with explicit
  partial prefix `p₁`, replay of full `(p₁ ++ p₂).map trimBlockForSnapshot`,
  and live `suffix` — Finding #9).
- **Properties 1–8** (with strengthened **Property 6** proving exact
  biconditional context advancement & unique block persistence — Finding #12).
- **Property 36** (`Action.pauseTree` preserves indexed history).
-/

namespace Photon.IngestionProofs

open Photon
open Photon.Order
open Photon.Reachability

/-! ## Batch-Partition Equivalence (Theorem 3) -/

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

theorem prop04_single_vs_batch_equivalent (cs : CommittedState) (bs : List SourceBlock) :
    bs.foldlM ingestBlock cs = ingestBatch cs bs := by
  induction bs generalizing cs with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.foldlM_cons, ingestBatch]
      cases h : ingestBlock cs b with
      | none => rfl
      | some cs1 => exact ih cs1

/-- **End-to-End Theorem 3 (Ingestion Batch-Partition Equivalence)**:
For any valid block stream (distinct strictly increasing slots, unique
signatures within and across blocks — the valid-batch precondition under which
PostgreSQL bulk upserts agree with single-block ingestion), any two batch
partitions with equal flattening yield identical committed states and
identical observations for every query action. -/
theorem theorem3_ingestion_equivalence
    (cs : CommittedState)
    (chunks₁ chunks₂ : List (List SourceBlock))
    (hflat : chunks₁.flatten = chunks₂.flatten)
    (cs₁ cs₂ : CommittedState)
    (h1 : chunks₁.foldlM ingestBatch cs = some cs₁)
    (h2 : chunks₂.foldlM ingestBatch cs = some cs₂)
    (q : Action) :
    cs₁ = cs₂ ∧
    observeAction { committed := cs₁, pending := none } q =
      observeAction { committed := cs₂, pending := none } q := by
  have heq : some cs₁ = some cs₂ := by
    rw [← h1, ← h2]
    exact batch_partition_equivalence cs chunks₁ chunks₂ hflat
  cases heq
  exact ⟨rfl, rfl⟩

/-! ## Snapshot Recovery Equivalence (Theorem 4 & Interrupted Theorem 4b) -/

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
          simp [projectTx, eq_nil_of_isEmpty hev_empty, sortBy, ih]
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
          simp [eq_nil_of_isEmpty hreg_empty, ih]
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
          simp [eq_nil_of_isEmpty hnb_empty, ih]

theorem ingestBlock_trimBlockForSnapshot (cs : CommittedState) (b : SourceBlock) :
    ingestBlock cs (trimBlockForSnapshot b) = ingestBlock cs b := by
  unfold ingestBlock; rw [projectBlock_trimBlockForSnapshot]; rfl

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

/-- **End-to-End Theorem 4 (Clean Snapshot Recovery Equivalence)**:
Restoring a trimmed snapshot of `prefixBlocks` into `cs` and then ingesting
`suffixBlocks` reaches the exact same `CommittedState` and observations as live
ingestion of `prefixBlocks ++ suffixBlocks`. -/
theorem theorem4_snapshot_recovery_equivalence
    (cs : CommittedState)
    (prefixBlocks suffixBlocks : List SourceBlock)
    (csA csB : CommittedState)
    (hA : ingestBatch cs (prefixBlocks ++ suffixBlocks) = some csA)
    (hB : ((ingestBatch cs (prefixBlocks.map trimBlockForSnapshot)).bind
            (fun csMid => ingestBatch csMid suffixBlocks)) = some csB)
    (q : Action) :
    csA = csB ∧
    observeAction { committed := csA, pending := none } q =
      observeAction { committed := csB, pending := none } q := by
  have heq : some csA = some csB := by
    rw [← hA, ← hB]
    exact snapshot_recovery_equivalence cs prefixBlocks suffixBlocks
  cases heq
  exact ⟨rfl, rfl⟩

private theorem ingestBlock_preserves_knownTrees {cs cs' : CommittedState} {b : SourceBlock}
    (h : ingestBlock cs b = some cs') : cs'.knownTrees = cs.knownTrees := by
  unfold ingestBlock at h; dsimp only at h
  cases hproj : indexedBlockWF (projectBlock cs.knownTrees b) with
  | false => simp [hproj] at h
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      cases hfind : findBlockBySlot cs.blocks b.slot with
      | some existing =>
          rw [hfind] at h; dsimp only at h
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp [heq] at h; subst h; rfl
          · simp [heq] at h
      | none =>
          rw [hfind] at h; dsimp only at h
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at h; dsimp only at h
              split at h
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at h; cases h
                | some nt' => rw [hnb] at h; cases h; rfl
              · cases h
          | some lastSlot =>
              rw [hmax] at h; dsimp only at h
              split at h
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at h; cases h
                | some nt' => rw [hnb] at h; cases h; rfl
              · cases h

private theorem ingestBatch_preserves_knownTrees {cs cs' : CommittedState} {bs : List SourceBlock}
    (h : ingestBatch cs bs = some cs') : cs'.knownTrees = cs.knownTrees := by
  induction bs generalizing cs with
  | nil => simp [ingestBatch] at h; subst h; rfl
  | cons b rest ih =>
      simp only [ingestBatch] at h
      cases hb : ingestBlock cs b with
      | none => rw [hb] at h; cases h
      | some cs1 =>
          rw [hb] at h
          rw [ih h, ingestBlock_preserves_knownTrees hb]

private theorem ingestBlock_find_self {cs cs' : CommittedState} {b : SourceBlock}
    (hing : ingestBlock cs b = some cs') :
    findBlockBySlot cs'.blocks b.slot = some (projectBlock cs.knownTrees b) ∧
    indexedBlockWF (projectBlock cs.knownTrees b) = true := by
  unfold ingestBlock at hing; dsimp only at hing
  cases hproj : indexedBlockWF (projectBlock cs.knownTrees b) with
  | false => simp [hproj] at hing
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hing
      cases hfind : findBlockBySlot cs.blocks b.slot with
      | some existing =>
          rw [hfind] at hing; dsimp only at hing
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp only [heq, ↓reduceIte, Option.some.injEq] at hing
            rw [← hing, hfind, beq_iff_eq.mp heq]
            exact ⟨rfl, rfl⟩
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
                    have hnil : cs.blocks = [] := by
                      unfold maxIndexedSlot at hmax
                      cases hgl : cs.blocks.getLast? with
                      | none => exact List.getLast?_eq_none_iff.mp hgl
                      | some _ => rw [hgl] at hmax; cases hmax
                    exact ⟨by simp [findBlockBySlot, hnil, projectBlock], rfl⟩
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    have hnone_cs : cs.blocks.find? (fun blk => blk.slot == b.slot) = none := hfind
                    have hfind_app : (cs.blocks ++ [projectBlock cs.knownTrees b]).find?
                        (fun blk => blk.slot == b.slot) = some (projectBlock cs.knownTrees b) := by
                      rw [List.find?_append, hnone_cs]
                      simp [projectBlock]
                    exact ⟨hfind_app, rfl⟩
              · cases hing

private theorem ingestBlock_preserves_existing_find {cs cs' : CommittedState}
    {b : SourceBlock} {slot : Slot} {blk : IndexedBlock}
    (hfind : findBlockBySlot cs.blocks slot = some blk)
    (hing : ingestBlock cs b = some cs') :
    findBlockBySlot cs'.blocks slot = some blk := by
  unfold ingestBlock at hing; dsimp only at hing
  cases hproj : indexedBlockWF (projectBlock cs.knownTrees b) with
  | false => simp [hproj] at hing
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hing
      cases hf : findBlockBySlot cs.blocks b.slot with
      | some existing =>
          rw [hf] at hing; dsimp only at hing
          by_cases heq : (existing == projectBlock cs.knownTrees b) = true
          · simp only [heq, ↓reduceIte, Option.some.injEq] at hing
            rw [← hing]; exact hfind
          · simp [heq] at hing
      | none =>
          rw [hf] at hing; dsimp only at hing
          cases hmax : maxIndexedSlot cs with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    unfold findBlockBySlot at hfind ⊢
                    rw [List.find?_append, hfind]; rfl
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (cs.blocks ++ [projectBlock cs.knownTrees b])
                    cs.nullifierTrees (projectBlock cs.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    unfold findBlockBySlot at hfind ⊢
                    rw [List.find?_append, hfind]; rfl
              · cases hing

private theorem ingestBatch_preserves_existing_find {cs cs' : CommittedState}
    {bs : List SourceBlock} {slot : Slot} {blk : IndexedBlock}
    (hfind : findBlockBySlot cs.blocks slot = some blk)
    (hing : ingestBatch cs bs = some cs') :
    findBlockBySlot cs'.blocks slot = some blk := by
  induction bs generalizing cs with
  | nil => simp [ingestBatch] at hing; subst hing; exact hfind
  | cons b rest ih =>
      simp only [ingestBatch] at hing
      cases hb : ingestBlock cs b with
      | none => rw [hb] at hing; cases hing
      | some cs1 => rw [hb] at hing; exact ih (ingestBlock_preserves_existing_find hfind hb) hing

theorem ingestBatch_idempotent_replay {cs cs₁ : CommittedState} {bs : List SourceBlock}
    (hwf : committedStateWF cs = true)
    (h1 : ingestBatch cs bs = some cs₁) :
    ingestBatch cs₁ bs = some cs₁ := by
  have hall : ∀ b ∈ bs,
      findBlockBySlot cs₁.blocks b.slot = some (projectBlock cs₁.knownTrees b) ∧
      indexedBlockWF (projectBlock cs₁.knownTrees b) = true := by
    induction bs generalizing cs with
    | nil => intro _ hm; cases hm
    | cons b rest ih =>
        simp only [ingestBatch] at h1
        cases hb : ingestBlock cs b with
        | none => rw [hb] at h1; cases h1
        | some csMid =>
            rw [hb] at h1
            have hwfMid := ingestBlock_preserves_wf hwf hb
            have hkt1 := ingestBlock_preserves_knownTrees hb
            have hkt2 := ingestBatch_preserves_knownTrees h1
            intro x hx
            rcases List.mem_cons.mp hx with rfl | hx'
            · rcases ingestBlock_find_self hb with ⟨hfb, hwfb⟩
              have hfb1 := ingestBatch_preserves_existing_find hfb h1
              rw [hkt2, hkt1]; exact ⟨hfb1, hwfb⟩
            · exact ih hwfMid h1 x hx'
  have hgo : ∀ (rem : List SourceBlock),
      (∀ b ∈ rem, findBlockBySlot cs₁.blocks b.slot = some (projectBlock cs₁.knownTrees b) ∧
                  indexedBlockWF (projectBlock cs₁.knownTrees b) = true) →
      ingestBatch cs₁ rem = some cs₁ := by
    intro rem
    induction rem with
    | nil => intro _; rfl
    | cons b rest ih =>
        intro hrem
        rcases hrem b (by simp) with ⟨hfb, hwfb⟩
        simp only [ingestBatch, ingestBlock, hwfb, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          hfb, beq_self_eq_true]
        exact ih (fun x hx => hrem x (List.mem_cons_of_mem b hx))
  exact hgo bs hall

/-- **End-to-End Theorem 4b (Interrupted Snapshot Recovery Equivalence — Finding #9)**:
Starting from any well-formed state `cs`, partially ingesting a sub-prefix `p₁`
(either live or trimmed) to an intermediate state `csPartial`, then replaying
the ENTIRE trimmed snapshot `(p₁ ++ p₂).map trimBlockForSnapshot`, and finally
continuing live ingestion of `suffixBlocks` produces the EXACT SAME committed
state and observations as uninterrupted live ingestion of
`p₁ ++ p₂ ++ suffixBlocks`! -/
theorem theorem4b_interrupted_snapshot_recovery_equivalence
    (cs : CommittedState) (hwf : committedStateWF cs = true)
    (p₁ p₂ suffixBlocks : List SourceBlock)
    (csLive csPartial csRecovered : CommittedState)
    (hLive : ingestBatch cs (p₁ ++ p₂ ++ suffixBlocks) = some csLive)
    (hPartial : ingestBatch cs (p₁.map trimBlockForSnapshot) = some csPartial)
    (hRecovered :
      ((ingestBatch csPartial ((p₁ ++ p₂).map trimBlockForSnapshot)).bind
        (fun csSnap => ingestBatch csSnap suffixBlocks)) = some csRecovered)
    (q : Action) :
    csLive = csRecovered ∧
    observeAction { committed := csLive, pending := none } q =
      observeAction { committed := csRecovered, pending := none } q := by
  rw [ingestBatch_trimBlockForSnapshot] at hPartial
  rw [ingestBatch_trimBlockForSnapshot, ingestBatch_append] at hRecovered
  rw [ingestBatch_idempotent_replay hwf hPartial, Option.bind_some] at hRecovered
  have hlive_split :
      ingestBatch cs (p₁ ++ p₂ ++ suffixBlocks) =
        (ingestBatch csPartial p₂).bind (fun csSnap => ingestBatch csSnap suffixBlocks) := by
    rw [ingestBatch_append, ingestBatch_append, hPartial, Option.bind_some]
  rw [hlive_split, hRecovered] at hLive
  cases hLive
  exact ⟨rfl, rfl⟩

/-! ## Ingestion Properties (1–8, 36) -/

theorem prop01_indexed_tx_queryable
    (cs : CommittedState) (b : IndexedBlock) (tx : IndexedTx)
    (hb : b ∈ cs.blocks) (htx : tx ∈ b.transactions) :
    tx ∈ allCommittedTxs cs ∧
    (∀ tags rf, tx.events.any (eventMatchesTags tags rf) = true →
      ∃ v ∈ canonicalByTags cs tags rf {}, v.slot = tx.slot ∧ v.signature = tx.signature) ∧
    (∀ nullifiers, tx.events.any (eventMatchesNullifiers nullifiers) = true →
      ∃ v ∈ canonicalByNullifiers cs nullifiers {}, v.slot = tx.slot ∧ v.signature = tx.signature) ∧
    (∀ ctx, latestContext cs = some ctx →
      ∃ view, evalQueryBySignature cs tx.signature = .ok view ∧
        ∀ e ∈ tx.events,
          { wrapperEventIndex := e.eventIndex
            transaction := hydrateEvent cs tx.slot tx.signature e : IndexedEventEntry } ∈ view.events) := by
  have hmem : tx ∈ allCommittedTxs cs := List.mem_flatMap.mpr ⟨b, hb, htx⟩
  refine ⟨hmem, ?_, ?_, ?_⟩
  · intro tags rf hmatch
    refine ⟨{ slot := tx.slot, signature := tx.signature,
              events := (tx.events.filter (ringMatches rf)).map (hydrateEvent cs tx.slot tx.signature) }, ?_, rfl, rfl⟩
    unfold canonicalByTags
    exact List.mem_filterMap.mpr ⟨tx, hmem, by simp [SlotFilter.contains, hmatch]⟩
  · intro nullifiers hmatch
    refine ⟨{ slot := tx.slot, signature := tx.signature,
              events := tx.events.map (hydrateEvent cs tx.slot tx.signature) }, ?_, rfl, rfl⟩
    unfold canonicalByNullifiers
    exact List.mem_filterMap.mpr ⟨tx, hmem, by simp [SlotFilter.contains, hmatch]⟩
  · intro ctx hctx
    refine ⟨{ context := ctx, outputTreeId := newestUnpausedTreeId cs.knownTrees,
              events := (allCommittedTxs cs).flatMap (fun t =>
                if t.signature == tx.signature then
                  t.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent cs t.slot t.signature e })
                else []) }, ?_, ?_⟩
    · simp [evalQueryBySignature, hctx]
    · intro e he
      exact List.mem_flatMap.mpr ⟨tx, hmem, by simp [List.mem_map.mpr ⟨e, he, rfl⟩]⟩

theorem prop02_failed_tx_not_indexed
    (trees : List TreeMeta) (slot : Slot) (tx : SourceTx) (hfail : tx.failed = true) :
    projectTx trees slot tx = none ∧
    projectRingRegistrations { slot := slot, parentSlot := 0, blockTime := 0, transactions := [tx] } = [] ∧
    projectNullifierBatches trees { slot := slot, parentSlot := 0, blockTime := 0, transactions := [tx] } = [] := by
  simp [projectTx, projectRingRegistrations, projectNullifierBatches, hfail]

theorem prop03_replay_idempotent
    (s : IndexerState) (b : SourceBlock) (hp : s.pending = none)
    (hcommitted : findBlockBySlot s.committed.blocks b.slot = some (projectBlock s.committed.knownTrees b))
    (hwfb : indexedBlockWF (projectBlock s.committed.knownTrees b) = true) :
    photonNext s (.indexBlock b) = some s ∧
    photonNext s (.retryBatch [b]) = some s ∧
    (∀ q, observeAction s q = observeAction s q) := by
  cases s with | mk comm pend =>
  simp at hp; subst hp
  refine ⟨?_, ?_, fun _ => rfl⟩
  · simp [photonNext, ingestBlock, hwfb, hcommitted]
  · simp [photonNext, isCommittedReplay, hwfb, hcommitted]

theorem prop05_aborted_batch_exposes_no_partial_state
    (s : IndexerState) (hp : s.pending = none) (bs : List SourceBlock) (q : Action) :
    ∃ sMid,
      photonNext s (.beginBatch bs) = some sMid ∧
      observeAction sMid q = observeAction s q ∧
      photonNext sMid (.abortBatch) = some s := by
  refine ⟨{ s with pending := some bs }, ?_, ?_, ?_⟩
  · simp [photonNext, hp]
  · cases q <;> rfl
  · cases s; simp at hp; subst hp; rfl

/-- **Property 6 (Strengthened — Finding #12)**: Context advancement is atomic
with complete block persistence:
(a) staging a pending batch never changes `latestContext`;
(b) for any new block `b` (not already committed at `b.slot`), `ingestBlock`
    advances `latestContext` to `{ slot := b.slot, blockTime := b.blockTime }`
    AND commits the entire projected block `projectBlock cs.knownTrees b` at
    `findBlockBySlot cs'.blocks b.slot`;
(c) conversely, in every reachable state, `latestContext s.committed = some ctx`
    iff the committed tail block has slot `ctx.slot` and `blockTime = ctx.blockTime`
    (so context can NEVER advance without its complete persisted block). -/
theorem prop06_slot_advance_atomic
    (s : IndexerState) (hr : Reachable photonSTS s)
    (bs : List SourceBlock) (b : SourceBlock) (cs' : CommittedState) :
    latestContext ({ s with pending := some bs }).committed = latestContext s.committed ∧
    (findBlockBySlot s.committed.blocks b.slot = none →
      ingestBlock s.committed b = some cs' →
      latestContext cs' = some { slot := b.slot, blockTime := b.blockTime } ∧
      findBlockBySlot cs'.blocks b.slot = some (projectBlock s.committed.knownTrees b) ∧
      projectBlock s.committed.knownTrees b ∈ cs'.blocks) ∧
    (∀ ctx, latestContext s.committed = some ctx ↔
      ∃ blk, s.committed.blocks.getLast? = some blk ∧
        blk ∈ s.committed.blocks ∧
        blk.slot = ctx.slot ∧ blk.blockTime = ctx.blockTime) := by
  have hwf := reachable_committedStateWF hr
  refine ⟨rfl, ?_, ?_⟩
  · intro hnew hing
    rcases ingestBlock_find_self hing with ⟨hfind', _⟩
    have hmem' : projectBlock s.committed.knownTrees b ∈ cs'.blocks :=
      List.mem_of_find?_eq_some hfind'
    have hctx' : latestContext cs' = some { slot := b.slot, blockTime := b.blockTime } := by
      unfold ingestBlock at hing; dsimp only at hing
      cases hproj : indexedBlockWF (projectBlock s.committed.knownTrees b) with
      | false => simp [hproj] at hing
      | true =>
          simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnew] at hing
          cases hmax : maxIndexedSlot s.committed with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (s.committed.blocks ++ [projectBlock s.committed.knownTrees b])
                    s.committed.nullifierTrees (projectBlock s.committed.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    simp [latestContext, projectBlock]
              · cases hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              split at hing
              · cases hnb : applyBlockNullifierBatches (s.committed.blocks ++ [projectBlock s.committed.knownTrees b])
                    s.committed.nullifierTrees (projectBlock s.committed.knownTrees b).nullifierBatches with
                | none => rw [hnb] at hing; cases hing
                | some nt' =>
                    rw [hnb] at hing; cases hing
                    simp [latestContext, projectBlock]
              · cases hing
    exact ⟨hctx', hfind', hmem'⟩
  · intro ctx
    unfold latestContext
    constructor
    · intro h
      cases hgl : s.committed.blocks.getLast? with
      | none => rw [hgl] at h; cases h
      | some blk =>
          rw [hgl] at h; simp at h
          refine ⟨blk, rfl, List.mem_of_getLast? hgl, by rw [← h], by rw [← h]⟩
    · rintro ⟨blk, hgl, _, hslot, hbt⟩
      rw [hgl]; simp [hslot, hbt]

theorem prop07_event_order_preserved
    (s : IndexerState) (hr : Reachable photonSTS s) :
    (∀ tags rf sf v, v ∈ canonicalByTags s.committed tags rf sf →
      listStrictlySorted (fun a b => decide (a.eventIndex.getD 0 < b.eventIndex.getD 0)) v.events = true) ∧
    (∀ nullifiers sf v, v ∈ canonicalByNullifiers s.committed nullifiers sf →
      listStrictlySorted (fun a b => decide (a.eventIndex.getD 0 < b.eventIndex.getD 0)) v.events = true) ∧
    (∀ sig view, evalQueryBySignature s.committed sig = .ok view →
      listStrictlySorted (fun a b => decide (a.wrapperEventIndex < b.wrapperEventIndex)) view.events = true) := by
  have hwf := reachable_committedStateWF hr
  have huniq := reachable_uniqueSigs hr
  have htx_ev_sorted : ∀ tx ∈ allCommittedTxs s.committed,
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) tx.events = true := by
    intro tx htx
    rcases List.mem_flatMap.mp htx with ⟨b, hb, htxb⟩
    simp only [committedStateWF, Bool.and_eq_true] at hwf
    have hbwf := (List.all_eq_true.mp hwf.2) b hb
    simp only [indexedBlockWF, Bool.and_eq_true] at hbwf
    have htxwf := (List.all_eq_true.mp hbwf.2) tx htxb
    simp only [Bool.and_eq_true, indexedTxWF] at htxwf
    exact htxwf.2.1.2
  have hmap_sorted : ∀ (slot : Slot) (sig : Sig) (es : List ShieldedEventSpec),
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) es = true →
      listStrictlySorted (fun a b => decide (a.eventIndex.getD 0 < b.eventIndex.getD 0))
        (es.map (hydrateEvent s.committed slot sig)) = true := by
    intro slot sig es h
    induction es with
    | nil => rfl
    | cons x rest ih =>
        cases rest with
        | nil => simp [listStrictlySorted]
        | cons y ys =>
            simp only [List.map_cons, listStrictlySorted, Bool.and_eq_true] at h ⊢
            exact ⟨h.1, ih h.2⟩
  have hmap_entry_sorted : ∀ (slot : Slot) (sig : Sig) (es : List ShieldedEventSpec),
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) es = true →
      listStrictlySorted (fun a b => decide (a.wrapperEventIndex < b.wrapperEventIndex))
        (es.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed slot sig e : IndexedEventEntry })) = true := by
    intro slot sig es h
    induction es with
    | nil => rfl
    | cons x rest ih =>
        cases rest with
        | nil => simp [listStrictlySorted]
        | cons y ys =>
            simp only [List.map_cons, listStrictlySorted, Bool.and_eq_true] at h ⊢
            exact ⟨h.1, ih h.2⟩
  refine ⟨?_, ?_, ?_⟩
  · intro tags rf sf v hv
    rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
    split at hsome
    · cases hsome
    · split at hsome
      · cases hsome
        have hfilt := listStrictlySorted_filter
          (fun a b : ShieldedEventSpec => decide (a.eventIndex < b.eventIndex))
          (fun _ _ _ h1 h2 => decide_eq_true (Nat.lt_trans (of_decide_eq_true h1) (of_decide_eq_true h2)))
          (ringMatches rf) (htx_ev_sorted tx htx)
        exact hmap_sorted tx.slot tx.signature _ hfilt
      · cases hsome
  · intro nullifiers sf v hv
    rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
    split at hsome
    · cases hsome
    · split at hsome
      · cases hsome; exact hmap_sorted tx.slot tx.signature _ (htx_ev_sorted tx htx)
      · cases hsome
  · intro sig view hok
    unfold evalQueryBySignature at hok
    cases hctx : latestContext s.committed with
    | none => rw [hctx] at hok; cases hok
    | some ctx =>
        rw [hctx] at hok; cases hok
        have hflat_single : ∀ (ts : List IndexedTx),
            listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b)) ts = true →
            (∀ t₁ ∈ ts, ∀ t₂ ∈ ts, t₁.signature = t₂.signature → t₁ = t₂) →
            (∀ t ∈ ts, listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) t.events = true) →
            listStrictlySorted (fun a b => decide (a.wrapperEventIndex < b.wrapperEventIndex))
              (ts.flatMap (fun tx =>
                if tx.signature == sig then
                  tx.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed tx.slot tx.signature e : IndexedEventEntry })
                else [])) = true := by
          intro ts; induction ts with
          | nil => intro _ _ _; rfl
          | cons t rest ih =>
              intro hts htu hte
              simp only [List.flatMap_cons]
              by_cases hsig : (t.signature == sig) = true
              · have hrest_nil :
                    rest.flatMap (fun tx =>
                      if tx.signature == sig then
                        tx.events.map (fun e => { wrapperEventIndex := e.eventIndex, transaction := hydrateEvent s.committed tx.slot tx.signature e : IndexedEventEntry })
                      else []) = [] := by
                  rw [List.flatMap_eq_nil_iff]; intro tx htx_rest
                  by_cases htx_sig : (tx.signature == sig) = true
                  · have heq_sig : t.signature = tx.signature := by
                      rw [beq_iff_eq.mp hsig, beq_iff_eq.mp htx_sig]
                    have heq_t := htu t (by simp) tx (List.mem_cons_of_mem t htx_rest) heq_sig
                    have hlt := listStrictlySorted_head_lt_mem
                      (fun u v => txPosLt (indexedTxPos u) (indexedTxPos v))
                      (fun _ _ _ => txPosLt_trans) hts tx htx_rest
                    rw [heq_t, txPosLt_irrefl] at hlt; cases hlt
                  · simp [htx_sig]
                simp only [hsig, ↓reduceIte, hrest_nil, List.append_nil]
                exact hmap_entry_sorted t.slot t.signature t.events (hte t (by simp))
              · simp only [hsig]
                exact ih (listStrictlySorted_tail hts)
                  (fun a ha b hb => htu a (List.mem_cons_of_mem t ha) b (List.mem_cons_of_mem t hb))
                  (fun a ha => hte a (List.mem_cons_of_mem t ha))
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
        exact hflat_single (allCommittedTxs s.committed) (allCommittedTxs_strictlySorted hwf)
          hglobal_uniq_tx htx_ev_sorted

theorem prop08_empty_block_advances_context_no_fabrication
    (s : IndexerState) (hr : Reachable photonSTS s) (b : SourceBlock)
    (hempty : b.transactions = [])
    (hafter : (match maxIndexedSlot s.committed with
               | none => true
               | some last => decide (last < b.slot)) = true) :
    ∃ cs',
      ingestBlock s.committed b = some cs' ∧
      latestContext cs' = some { slot := b.slot, blockTime := b.blockTime } ∧
      (∀ tags rf sf, canonicalByTags cs' tags rf sf = canonicalByTags s.committed tags rf sf) ∧
      (∀ nullifiers sf, canonicalByNullifiers cs' nullifiers sf = canonicalByNullifiers s.committed nullifiers sf) ∧
      (∀ tags rf sf, canonicalEncryptedUtxos cs' tags rf sf = canonicalEncryptedUtxos s.committed tags rf sf) := by
  have hwf := reachable_committedStateWF hr
  have hproj : projectBlock s.committed.knownTrees b =
      { slot := b.slot, blockTime := b.blockTime, transactions := [],
        ringRegistrations := [], nullifierBatches := [] } := by
    simp [projectBlock, projectRingRegistrations, projectNullifierBatches, hempty, sortBy]
  have hproj_wf : indexedBlockWF (projectBlock s.committed.knownTrees b) = true := by
    rw [hproj]; simp [indexedBlockWF, listStrictlySorted]
  have hfind_none : findBlockBySlot s.committed.blocks b.slot = none := by
    unfold findBlockBySlot; rw [List.find?_eq_none]; intro blk hblk
    cases hgl : s.committed.blocks.getLast? with
    | none => rw [List.getLast?_eq_none_iff.mp hgl] at hblk; cases hblk
    | some lastBlk =>
        have hctx : latestContext s.committed = some { slot := lastBlk.slot, blockTime := lastBlk.blockTime } := by
          simp [latestContext, hgl]
        have hle := all_blocks_le_latestContext hwf hctx blk hblk
        have hmax : maxIndexedSlot s.committed = some lastBlk.slot := by simp [maxIndexedSlot, hgl]
        rw [hmax] at hafter
        have hne : blk.slot ≠ b.slot := Nat.ne_of_lt (Nat.lt_of_le_of_lt hle (of_decide_eq_true hafter))
        simp [hne]
  let cs' : CommittedState := { s.committed with blocks := s.committed.blocks ++ [projectBlock s.committed.knownTrees b] }
  have hing : ingestBlock s.committed b = some cs' := by
    unfold ingestBlock; dsimp only; rw [hproj_wf, hfind_none]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hfresh : (projectBlock s.committed.knownTrees b).transactions.all
        (fun tx => !hasSignatureInOtherSlot s.committed b.slot tx.signature) = true := by
      rw [hproj]; rfl
    have hfreshOut : (projectBlock s.committed.knownTrees b).transactions.all
        (fun tx => tx.events.all (fun e => e.outputs.all (fun o => !hasOutputLeafInCommitted s.committed o.outputTree o.leafIndex))) = true := by
      rw [hproj]; rfl
    have hnb : applyBlockNullifierBatches (s.committed.blocks ++ [projectBlock s.committed.knownTrees b])
        s.committed.nullifierTrees (projectBlock s.committed.knownTrees b).nullifierBatches =
        some s.committed.nullifierTrees := by
      rw [hproj]; rfl
    cases hmax : maxIndexedSlot s.committed with
    | none => simp [hfresh, hfreshOut, hnb, cs']
    | some last => rw [hmax] at hafter; simp [hafter, hfresh, hfreshOut, hnb, cs']
  have hall_txs : allCommittedTxs cs' = allCommittedTxs s.committed := by simp [allCommittedTxs, cs', hproj]
  have hregs : cs'.blocks.flatMap (·.ringRegistrations) = s.committed.blocks.flatMap (·.ringRegistrations) := by
    simp [cs', hproj]
  have hresolve : ∀ rc, resolveRingProgramId cs' rc = resolveRingProgramId s.committed rc := by
    intro rc; cases rc with | none => rfl | some cfg => simp [resolveRingProgramId, hregs]
  have hhyd_fn : hydrateEvent cs' = hydrateEvent s.committed :=
    funext fun sl => funext fun sg => funext fun e => by simp [hydrateEvent, cs', hresolve]
  refine ⟨cs', hing, by simp [latestContext, cs', hproj], ?_, ?_, ?_⟩
  · intro tags rf sf; unfold canonicalByTags; rw [hall_txs, hhyd_fn]
  · intro nullifiers sf; unfold canonicalByNullifiers; rw [hall_txs, hhyd_fn]
  · intro tags rf sf; unfold canonicalEncryptedUtxos; rw [hall_txs]

theorem prop36_pause_tree_preserves_history
    (s s' : IndexerState) (pk : Pubkey) (flag : Bool)
    (hstep : photonSTS.next s (.pauseTree pk flag) = some s') :
    latestContext s'.committed = latestContext s.committed ∧
    (∀ tags rf sf, canonicalByTags s'.committed tags rf sf = canonicalByTags s.committed tags rf sf) ∧
    (∀ nullifiers sf, canonicalByNullifiers s'.committed nullifiers sf = canonicalByNullifiers s.committed nullifiers sf) ∧
    (∀ tags rf sf, canonicalEncryptedUtxos s'.committed tags rf sf = canonicalEncryptedUtxos s.committed tags rf sf) := by
  change photonNext s (.pauseTree pk flag) = some s' at hstep
  simp only [photonNext] at hstep
  split at hstep
  · cases hstep
  · cases hstep
    have hlookup : ∀ q : Pubkey,
        lookupTreeId (s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t)) q =
        lookupTreeId s.committed.knownTrees q := by
      intro q; unfold lookupTreeId
      induction s.committed.knownTrees with
      | nil => rfl
      | cons t rest ih =>
          simp only [List.map_cons, List.find?_cons]
          by_cases ht : (t.pubkey == pk) = true
          · simp only [ht, ↓reduceIte]; cases t.pubkey == q; exact ih; rfl
          · simp only [ht, Bool.false_eq_true, ↓reduceIte]; cases t.pubkey == q; exact ih; rfl
    have hout_fn :
        hydrateOutputSlot (s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t)) =
        hydrateOutputSlot s.committed.knownTrees :=
      funext fun o => by unfold hydrateOutputSlot; rw [hlookup]
    have hev_fn :
        hydrateEvent { s.committed with knownTrees := s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t) } =
        hydrateEvent s.committed := by
      funext sl sg e; simp only [hydrateEvent, hout_fn, resolveRingProgramId]
    refine ⟨rfl, ?_, ?_, ?_⟩
    · intro tags rf sf; unfold canonicalByTags allCommittedTxs; rw [hev_fn]
    · intro nullifiers sf; unfold canonicalByNullifiers allCommittedTxs; rw [hev_fn]
    · intro tags rf sf; unfold canonicalEncryptedUtxos allCommittedTxs; rw [hout_fn]

end Photon.IngestionProofs

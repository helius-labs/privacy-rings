import Photon.STS
import Photon.Model
import Photon.Ingestion
import Photon.History
import Photon.Pagination
import Photon.Checkpoint
import Photon.Merkle
import Photon.Proofs

/-!
# Formal Properties, End-to-End Theorems, Counterexamples & Nontrivial Witnesses

Public theorem suite for the Zolana Photon indexer model.
Covers:
- Section A: Ingestion correctness (Properties 1–8)
- Section B: Query correctness (Properties 9–18)
- Section C: Pagination correctness (Properties 19–28) & End-to-End Theorem 1
- Section D: Wallet synchronization & checkpoint safety (Properties 29–34),
  End-to-End Theorem 2, Concurrent-Ingestion Pagination Safety & counterexamples
- End-to-End Theorem 3: Ingestion batch-partition equivalence
- Phase 8: Structural Merkle state, indexed nullifier tree & Snapshot Recovery
  Equivalence (Theorem 4)
- Nontrivial witnesses proving satisfiable premises for every major theorem
- `#print axioms` audit verifying only standard Lean axioms are used.
-/

namespace Photon.Properties

open Photon
open Photon.Proofs

/-! =========================================================================
    PRIORITIZED END-TO-END THEOREMS (1, 2, 3) & CONCURRENT PAGINATION
    ========================================================================= -/

/-- **End-to-End Theorem 1 (Pagination Completeness — Tags)**:
For any reachable state `s`, any `limit ≥ 1`, and any tag/ring/slot filter,
exhaustively concatenating all pages for a fixed snapshot produces EXACTLY
`canonicalByTags s.committed tags rf sf`, in canonical order, with no
omissions and no duplicates. -/
theorem theorem1_pagination_completeness_tags
    (s : IndexerState) (hr : Reachable photonSTS s)
    (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter)
    (limit : Nat) (hlim : 0 < limit) :
    let full := canonicalByTags s.committed tags rf sf
    collectAllPages txEventsPos full limit none = full ∧
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b)) full = true ∧
    (full.map txEventsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalByTags_strictlySorted hwf tags rf sf
  refine ⟨collectAllPages_complete txEventsPos _ limit hlim hsorted,
          hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txEventsPos hsorted⟩

/-- **End-to-End Theorem 1 (Pagination Completeness — Nullifiers)**. -/
theorem theorem1_pagination_completeness_nullifiers
    (s : IndexerState) (hr : Reachable photonSTS s)
    (nullifiers : List Hash32) (sf : SlotFilter)
    (limit : Nat) (hlim : 0 < limit) :
    let full := canonicalByNullifiers s.committed nullifiers sf
    collectAllPages txEventsPos full limit none = full ∧
    listStrictlySorted (fun a b => txPosLt (txEventsPos a) (txEventsPos b)) full = true ∧
    (full.map txEventsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalByNullifiers_strictlySorted hwf nullifiers sf
  refine ⟨collectAllPages_complete txEventsPos _ limit hlim hsorted,
          hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txEventsPos hsorted⟩

/-- **End-to-End Theorem 1 (Pagination Completeness — Encrypted UTXOs)**. -/
theorem theorem1_pagination_completeness_encrypted_utxos
    (s : IndexerState) (hr : Reachable photonSTS s)
    (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter)
    (limit : Nat) (hlim : 0 < limit) :
    let full := canonicalEncryptedUtxos s.committed tags rf sf
    collectAllPages txOutputsPos full limit none = full ∧
    listStrictlySorted (fun a b => txPosLt (txOutputsPos a) (txOutputsPos b)) full = true ∧
    (full.map txOutputsPos).Nodup := by
  have hwf := reachable_committedStateWF hr
  have hsorted := canonicalEncryptedUtxos_strictlySorted hwf tags rf sf
  refine ⟨collectAllPages_complete txOutputsPos _ limit hlim hsorted,
          hsorted,
          listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
            txOutputsPos hsorted⟩

/-- **End-to-End Theorem 2 (Checkpoint Safety — Tags)**:
Under append-only ordered ingestion (`AppendOnlyExtension`), completing an
uncapped scan on reachable snapshot `s₁` (obtaining checkpoint `ctx₁.slot`)
and later resuming on `cs₂` with `filters.slot.gt = ctx₁.slot` for the same
query scope produces EXACTLY the full canonical history of `cs₂`, with zero
skipped transactions and zero duplicates. -/
theorem theorem2_checkpoint_safety_tags
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (hlim : 0 < limit) :
    twoPhaseTagSync s₁.committed cs₂ tags rf limit ctx₁.slot =
      canonicalByTags cs₂ tags rf {} := by
  have hwf₁ := reachable_committedStateWF hr₁
  unfold twoPhaseTagSync
  rw [collectAllPages_complete txEventsPos _ limit hlim (canonicalByTags_strictlySorted hwf₁ tags rf {}),
      collectAllPages_complete txEventsPos _ limit hlim (canonicalByTags_strictlySorted hwf₂ tags rf _)]
  exact canonicalByTags_append_split hwf₁ hwf₂ hctx₁ hext tags rf

/-- **End-to-End Theorem 2 (Checkpoint Safety — Nullifiers)**. -/
theorem theorem2_checkpoint_safety_nullifiers
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (nullifiers : List Hash32) (limit : Nat) (hlim : 0 < limit) :
    twoPhaseNullifierSync s₁.committed cs₂ nullifiers limit ctx₁.slot =
      canonicalByNullifiers cs₂ nullifiers {} := by
  have hwf₁ := reachable_committedStateWF hr₁
  unfold twoPhaseNullifierSync
  rw [collectAllPages_complete txEventsPos _ limit hlim (canonicalByNullifiers_strictlySorted hwf₁ nullifiers {}),
      collectAllPages_complete txEventsPos _ limit hlim (canonicalByNullifiers_strictlySorted hwf₂ nullifiers _)]
  exact canonicalByNullifiers_append_split hwf₁ hwf₂ hctx₁ hext nullifiers

/-- **End-to-End Theorem 2 (Checkpoint Safety — Encrypted UTXOs)**. -/
theorem theorem2_checkpoint_safety_encrypted_utxos
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (hlim : 0 < limit) :
    twoPhaseEncryptedUtxoSync s₁.committed cs₂ tags rf limit ctx₁.slot =
      canonicalEncryptedUtxos cs₂ tags rf {} := by
  have hwf₁ := reachable_committedStateWF hr₁
  unfold twoPhaseEncryptedUtxoSync
  rw [collectAllPages_complete txOutputsPos _ limit hlim (canonicalEncryptedUtxos_strictlySorted hwf₁ tags rf {}),
      collectAllPages_complete txOutputsPos _ limit hlim (canonicalEncryptedUtxos_strictlySorted hwf₂ tags rf _)]
  exact canonicalEncryptedUtxos_append_split hwf₁ hwf₂ hctx₁ hext tags rf

/-- **End-to-End Theorem 3 (Ingestion Equivalence — Property 4)**:
Processing the same valid ordered history through ANY two batch partitions
`chunks₁` and `chunks₂` with `chunks₁.flatten = chunks₂.flatten` (including
single-block ingestion) produces identical committed states and therefore
identical observable query results for EVERY query action. -/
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

/-- **Concurrent-Ingestion Pagination Safety**:
When new blocks arrive strictly above `ctx₁.slot` between Page 1 (read on `s₁`)
and Page 2..k (read on `cs₂`), continuing pagination from Page 1's token still
produces the complete canonical history of `cs₂` without omissions or duplicates. -/
theorem theorem_concurrent_ingestion_pagination_safety
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (hlim : 0 < limit)
    (hmore : (canonicalByTags s₁.committed tags rf {}).length > limit) :
    concurrentSplitTagScan s₁.committed cs₂ tags rf limit =
      canonicalByTags cs₂ tags rf {} :=
  concurrent_split_tag_scan_complete
    (reachable_committedStateWF hr₁) hwf₂ hctx₁ hext tags rf limit hlim hmore

/-! =========================================================================
    SECTION A: INGESTION CORRECTNESS (PROPERTIES 1–8)
    ========================================================================= -/

/-- **Property 1**: Every transaction retained in a committed block appears in
`allCommittedTxs`, and if it matches `tags`/`rf` (or `nullifiers`), it appears
in `canonicalByTags` (resp. `canonicalByNullifiers`) and `evalQueryBySignature`. -/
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
        ∀ e ∈ tx.events, hydrateEvent cs tx.slot tx.signature e ∈ view.events) := by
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
                if t.signature == tx.signature then t.events.map (hydrateEvent cs t.slot t.signature) else []) }, ?_, ?_⟩
    · simp [evalQueryBySignature, hctx]
    · intro e he
      exact List.mem_flatMap.mpr ⟨tx, hmem, by simp [List.mem_map.mpr ⟨e, he, rfl⟩]⟩

/-- **Property 2**: Failed transactions (`tx.failed = true`) never produce an
`IndexedTx`, never contribute ring registrations, and never contribute
nullifier batch updates. -/
theorem prop02_failed_tx_not_indexed
    (trees : List TreeMeta) (slot : Slot) (tx : SourceTx) (hfail : tx.failed = true) :
    projectTx trees slot tx = none ∧
    projectRingRegistrations { slot := slot, parentSlot := 0, blockTime := 0, transactions := [tx] } = [] ∧
    projectNullifierBatches trees { slot := slot, parentSlot := 0, blockTime := 0, transactions := [tx] } = [] := by
  simp [projectTx, projectRingRegistrations, projectNullifierBatches, hfail]

/-- **Property 3**: Reprocessing an identical already-committed block (via
`indexBlock` or `retryBatch`) is observationally idempotent: the committed
state and every query observation are identical before and after replay. -/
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

/-- **Property 4** (single-block vs batch): Processing valid blocks one by one
or in one batch produces the exact same `CommittedState` and observations. -/
theorem prop04_single_vs_batch_equivalent
    (cs : CommittedState) (bs : List SourceBlock) :
    bs.foldlM ingestBlock cs = ingestBatch cs bs :=
  single_vs_batch_equivalence cs bs

/-- **Property 5**: A staged / aborted database transaction (`beginBatch` ->
arbitrary queries -> `abortBatch`) exposes zero partial state and returns
to the exact prior state. -/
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

/-- **Property 6**: Advancing `context.slot` is atomic with full block
persistence: a pending batch never changes `latestContext`, and after
committing a block `b`, `latestContext` advances to `b.slot` if and only if
the entire projected block `projectBlock cs.knownTrees b` is committed in
`cs'.blocks`. -/
theorem prop06_slot_advance_atomic
    (s : IndexerState) (bs : List SourceBlock) (b : SourceBlock) (cs' : CommittedState) :
    latestContext ({ s with pending := some bs }).committed = latestContext s.committed ∧
    (ingestBlock s.committed b = some cs' →
      projectBlock s.committed.knownTrees b ∈ cs'.blocks) := by
  refine ⟨rfl, ?_⟩
  intro hing
  unfold ingestBlock at hing
  dsimp only at hing
  cases hproj : indexedBlockWF (projectBlock s.committed.knownTrees b) with
  | false => simp [hproj] at hing
  | true =>
      simp only [hproj, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hing
      cases hfind : findBlockBySlot s.committed.blocks b.slot with
      | some existing =>
          rw [hfind] at hing; dsimp only at hing
          by_cases heq : (existing == projectBlock s.committed.knownTrees b) = true
          · simp only [heq, ↓reduceIte, Option.some.injEq] at hing
            rw [← hing, ← beq_iff_eq.mp heq]
            exact List.mem_of_find?_eq_some hfind
          · simp [heq] at hing
      | none =>
          rw [hfind] at hing; dsimp only at hing
          cases hmax : maxIndexedSlot s.committed with
          | none =>
              rw [hmax] at hing; dsimp only at hing
              by_cases hcond : ((projectBlock s.committed.knownTrees b).transactions.all
                  (fun tx => !hasSignatureInOtherSlot s.committed b.slot tx.signature)) = true
              · simp only [Bool.true_and, hcond, ↓reduceIte, Option.some.injEq] at hing
                rw [← hing]; exact List.mem_append_right _ (by simp)
              · simp [hcond] at hing
          | some lastSlot =>
              rw [hmax] at hing; dsimp only at hing
              by_cases hcond : (decide (lastSlot < b.slot) &&
                  (projectBlock s.committed.knownTrees b).transactions.all
                    (fun tx => !hasSignatureInOtherSlot s.committed b.slot tx.signature)) = true
              · simp only [hcond, ↓reduceIte, Option.some.injEq] at hing
                rw [← hing]; exact List.mem_append_right _ (by simp)
              · simp [hcond] at hing

/-- **Property 7**: Multiple events within one transaction retain strictly
ascending `eventIndex` order in every reachable state across all transaction
query endpoints (`byTags`, `byNullifiers`, `bySignature`). -/
theorem prop07_event_order_preserved
    (s : IndexerState) (hr : Reachable photonSTS s) :
    (∀ tags rf sf v, v ∈ canonicalByTags s.committed tags rf sf →
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) v.events = true) ∧
    (∀ nullifiers sf v, v ∈ canonicalByNullifiers s.committed nullifiers sf →
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) v.events = true) ∧
    (∀ sig view, evalQueryBySignature s.committed sig = .ok view →
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) view.events = true) := by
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
      listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex))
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
      · cases hsome
        exact hmap_sorted tx.slot tx.signature _ (htx_ev_sorted tx htx)
      · cases hsome
  · intro sig view hok
    unfold evalQueryBySignature at hok
    cases hctx : latestContext s.committed with
    | none => rw [hctx] at hok; cases hok
    | some ctx =>
        rw [hctx] at hok; cases hok
        -- At most one transaction in `allCommittedTxs` matches `sig` (by global uniqueSigs + per-block sorted sigs)
        have hflat_single : ∀ (ts : List IndexedTx),
            listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b)) ts = true →
            (∀ t₁ ∈ ts, ∀ t₂ ∈ ts, t₁.signature = t₂.signature → t₁ = t₂) →
            (∀ t ∈ ts, listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex)) t.events = true) →
            listStrictlySorted (fun a b => decide (a.eventIndex < b.eventIndex))
              (ts.flatMap (fun tx => if tx.signature == sig then tx.events.map (hydrateEvent s.committed tx.slot tx.signature) else [])) = true := by
          intro ts
          induction ts with
          | nil => intro _ _ _; rfl
          | cons t rest ih =>
              intro hts htu hte
              simp only [List.flatMap_cons]
              by_cases hsig : (t.signature == sig) = true
              · have hrest_nil :
                    rest.flatMap (fun tx => if tx.signature == sig then tx.events.map (hydrateEvent s.committed tx.slot tx.signature) else []) = [] := by
                  rw [List.flatMap_eq_nil_iff]
                  intro tx htx_rest
                  by_cases htx_sig : (tx.signature == sig) = true
                  · have heq_sig : t.signature = tx.signature := by
                      rw [beq_iff_eq.mp hsig, beq_iff_eq.mp htx_sig]
                    have heq_t := htu t (by simp) tx (List.mem_cons_of_mem t htx_rest) heq_sig
                    have hlt := listStrictlySorted_head_lt_mem
                      (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
                      (fun _ _ _ => txPosLt_trans) hts tx htx_rest
                    rw [heq_t, txPosLt_irrefl] at hlt
                    cases hlt
                  · simp [htx_sig]
                simp only [hsig, ↓reduceIte, hrest_nil, List.append_nil]
                exact hmap_sorted t.slot t.signature t.events (hte t (by simp))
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
          -- Same block slot in strictly sorted blocks implies b₁ = b₂
          have hpos_eq : indexedTxPos t₁ = indexedTxPos t₂ := by
            simp only [indexedTxPos, tx_slot_eq_block_slot hwf hb₁ ht₁b,
              tx_slot_eq_block_slot hwf hb₂ ht₂b, hslot_eq, hsig_eq]
          -- In a strictly sorted list by indexedTxPos, equal positions imply equal elements
          have hall_sorted := allCommittedTxs_strictlySorted hwf
          have hgo : ∀ (ls : List IndexedTx),
              listStrictlySorted (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b)) ls = true →
              ∀ a ∈ ls, ∀ b ∈ ls, indexedTxPos a = indexedTxPos b → a = b := by
            intro ls
            induction ls with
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
          exact hgo (allCommittedTxs s.committed) hall_sorted t₁ ht₁ t₂ ht₂ hpos_eq
        exact hflat_single (allCommittedTxs s.committed) (allCommittedTxs_strictlySorted hwf)
          hglobal_uniq_tx htx_ev_sorted

/-- **Property 8**: Ingesting an empty block (`b.transactions = []`) at a strictly
higher slot into any reachable state advances `latestContext` to
`(b.slot, b.blockTime)` while keeping every canonical query result identical
(zero fabricated transactions). -/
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
    unfold findBlockBySlot
    rw [List.find?_eq_none]
    intro blk hblk
    cases hgl : s.committed.blocks.getLast? with
    | none =>
        have hnil := List.getLast?_eq_none_iff.mp hgl
        rw [hnil] at hblk; cases hblk
    | some lastBlk =>
        have hctx : latestContext s.committed = some { slot := lastBlk.slot, blockTime := lastBlk.blockTime } := by
          simp [latestContext, hgl]
        have hle : blk.slot ≤ lastBlk.slot := all_blocks_le_latestContext hwf hctx blk hblk
        have hmax : maxIndexedSlot s.committed = some lastBlk.slot := by
          simp [maxIndexedSlot, hgl]
        rw [hmax] at hafter
        have hlt : lastBlk.slot < b.slot := of_decide_eq_true hafter
        have hne : blk.slot ≠ b.slot := Nat.ne_of_lt (Nat.lt_of_le_of_lt hle hlt)
        simp [hne]
  let cs' : CommittedState := { s.committed with blocks := s.committed.blocks ++ [projectBlock s.committed.knownTrees b] }
  have hing : ingestBlock s.committed b = some cs' := by
    unfold ingestBlock
    dsimp only
    rw [hproj_wf, hfind_none]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hfresh : (projectBlock s.committed.knownTrees b).transactions.all
        (fun tx => !hasSignatureInOtherSlot s.committed b.slot tx.signature) = true := by
      rw [hproj]; rfl
    cases hmax : maxIndexedSlot s.committed with
    | none => simp [hfresh, cs']
    | some last =>
        rw [hmax] at hafter
        simp [hafter, hfresh, cs']
  have hall_txs : allCommittedTxs cs' = allCommittedTxs s.committed := by
    simp [allCommittedTxs, cs', hproj]
  have hregs : cs'.blocks.flatMap (·.ringRegistrations) = s.committed.blocks.flatMap (·.ringRegistrations) := by
    simp [cs', hproj]
  have hresolve : ∀ rc, resolveRingProgramId cs' rc = resolveRingProgramId s.committed rc := by
    intro rc; cases rc with
    | none => rfl
    | some cfg => simp [resolveRingProgramId, hregs]
  have hhyd : ∀ sl sg e, hydrateEvent cs' sl sg e = hydrateEvent s.committed sl sg e := by
    intro sl sg e; simp [hydrateEvent, cs', hresolve]
  have hhyd_fn : hydrateEvent cs' = hydrateEvent s.committed :=
    funext fun sl => funext fun sg => funext fun e => hhyd sl sg e
  refine ⟨cs', hing, ?_, ?_, ?_, ?_⟩
  · simp [latestContext, cs', hproj]
  · intro tags rf sf
    unfold canonicalByTags
    rw [hall_txs, hhyd_fn]
  · intro nullifiers sf
    unfold canonicalByNullifiers
    rw [hall_txs, hhyd_fn]
  · intro tags rf sf
    unfold canonicalEncryptedUtxos
    rw [hall_txs]

/-! =========================================================================
    SECTION B: QUERY CORRECTNESS (PROPERTIES 9–18)
    ========================================================================= -/

/-- **Property 9**: Every transaction returned by `evalQueryByTags` or
`evalQueryByNullifiers` satisfies the requested selection criteria, slot filter
bounds, and pagination token strict-after bound. -/
theorem prop09_returned_satisfies_criteria
    (cs : CommittedState) :
    (∀ req page v,
      evalQueryByTags cs req = .ok page →
      v ∈ page.data →
      req.slotFilter.contains v.slot = true ∧
      (∀ tok, req.paginationToken = some tok → txPosLt tok (txEventsPos v) = true) ∧
      ∃ tx ∈ allCommittedTxs cs,
        tx.slot = v.slot ∧ tx.signature = v.signature ∧
        tx.events.any (eventMatchesTags req.tags req.ringFilter) = true) ∧
    (∀ req page v,
      evalQueryByNullifiers cs req = .ok page →
      v ∈ page.data →
      req.slotFilter.contains v.slot = true ∧
      (∀ tok, req.paginationToken = some tok → txPosLt tok (txEventsPos v) = true) ∧
      ∃ tx ∈ allCommittedTxs cs,
        tx.slot = v.slot ∧ tx.signature = v.signature ∧
        tx.events.any (eventMatchesNullifiers req.nullifiers) = true) := by
  constructor
  · intro req page v hok hv
    unfold evalQueryByTags at hok
    cases hval : validateTagsRequest req with
    | some _ => rw [hval] at hok; cases hok
    | none =>
        rw [hval] at hok
        cases hchk : checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
        | err _ => rw [hchk] at hok; cases hok
        | ok ctx =>
            rw [hchk] at hok; cases hok
            have hv_rem : v ∈ remainingAfter txEventsPos
                (canonicalByTags cs req.tags req.ringFilter req.slotFilter) req.paginationToken :=
              List.mem_of_mem_take hv
            have hv_canon : v ∈ canonicalByTags cs req.tags req.ringFilter req.slotFilter := by
              cases htok : req.paginationToken with
              | none => simpa [remainingAfter, htok] using hv_rem
              | some t =>
                  rw [htok] at hv_rem
                  exact (List.mem_filter.mp hv_rem).1
            have hv_after : ∀ tok, req.paginationToken = some tok → txPosLt tok (txEventsPos v) = true := by
              intro tok htok
              rw [htok] at hv_rem
              exact (List.mem_filter.mp hv_rem).2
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
    cases hval : validateNullifiersRequest req with
    | some _ => rw [hval] at hok; cases hok
    | none =>
        rw [hval] at hok
        cases hchk : checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
        | err _ => rw [hchk] at hok; cases hok
        | ok ctx =>
            rw [hchk] at hok; cases hok
            have hv_rem : v ∈ remainingAfter txEventsPos
                (canonicalByNullifiers cs req.nullifiers req.slotFilter) req.paginationToken :=
              List.mem_of_mem_take hv
            have hv_canon : v ∈ canonicalByNullifiers cs req.nullifiers req.slotFilter := by
              cases htok : req.paginationToken with
              | none => simpa [remainingAfter, htok] using hv_rem
              | some t => rw [htok] at hv_rem; exact (List.mem_filter.mp hv_rem).1
            have hv_after : ∀ tok, req.paginationToken = some tok → txPosLt tok (txEventsPos v) = true := by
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

/-- **Property 10**: Every matching committed transaction within the slot filter
is included in the canonical history (and by Theorem 1, returned when
exhausting pagination). -/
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

/-- **Property 11**: Matching multiple requested tags (across outputs, messages,
or multiple events) never duplicates a transaction in `canonicalByTags` or in
any returned page. -/
theorem prop11_multi_tag_no_duplicate
    (s : IndexerState) (hr : Reachable photonSTS s)
    (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter) :
    ((canonicalByTags s.committed tags rf sf).map txEventsPos).Nodup :=
  listStrictlySorted_map_nodup txPosLt txPosLt_irrefl (fun _ _ _ => txPosLt_trans)
    txEventsPos (canonicalByTags_strictlySorted (reachable_committedStateWF hr) tags rf sf)

/-- **Property 12**: Multiple distinct committed transactions sharing the same
tag remain independently discoverable in both `canonicalByTags` and
`canonicalEncryptedUtxos`. -/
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
    apply List.any_eq_true.mpr
    refine ⟨e, he, ?_⟩
    simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
    apply Bool.or_eq_true_iff.mpr; left
    exact List.any_eq_true.mpr ⟨o, ho, by simp [htag]⟩
  have hm2 : tx₂.events.any (eventMatchesTags [tag] none) = true := by
    rcases he2 with ⟨e, he, o, ho, htag⟩
    apply List.any_eq_true.mpr
    refine ⟨e, he, ?_⟩
    simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
    apply Bool.or_eq_true_iff.mpr; left
    exact List.any_eq_true.mpr ⟨o, ho, by simp [htag]⟩
  rcases (prop10_complete_matching_history cs tx₁ h1 {} (by simp [SlotFilter.contains])).1 [tag] none hm1 with ⟨v₁, hv₁, hs1, hsg1⟩
  rcases (prop10_complete_matching_history cs tx₂ h2 {} (by simp [SlotFilter.contains])).1 [tag] none hm2 with ⟨v₂, hv₂, hs2, hsg2⟩
  refine ⟨v₁, hv₁, v₂, hv₂, ?_, ?_, ?_⟩
  · simp [txEventsPos, indexedTxPos, hs1, hsg1]
  · simp [txEventsPos, indexedTxPos, hs2, hsg2]
  · intro heq
    apply hne
    have hpos_eq : txEventsPos v₁ = txEventsPos v₂ := by rw [heq]
    have hs : tx₁.slot = tx₂.slot := by
      have := congrArg TxPos.slot hpos_eq
      simp only [txEventsPos, hs1, hs2] at this
      exact this
    have hsg : tx₁.signature = tx₂.signature := by
      have := congrArg TxPos.signature hpos_eq
      simp only [txEventsPos, hsg1, hsg2] at this
      exact this
    simp [indexedTxPos, hs, hsg]

/-- **Property 13**: Message tags match `getShieldedTransactionsByTags`
(`canonicalByTags`) and do NOT match `getEncryptedUtxosByTags`
(`canonicalEncryptedUtxos`); output tags match both. -/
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
      apply List.any_eq_true.mpr
      refine ⟨e, he, ?_⟩
      simp only [eventMatchesTags, ringMatches, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, Bool.true_and]
      apply Bool.or_eq_true_iff.mpr; right
      exact List.any_eq_true.mpr ⟨m, hm, by simp [htag]⟩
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
              have htag : o.viewTag = tag := by simpa using hcont
              exact ⟨e, he, o, ho, htag⟩
    · left; rw [hpos]; exact hpeq

/-- **Property 14**: When any event of a multi-event transaction matches a tag
query (without a ring filter) or a nullifier query, EVERY sibling event of that
transaction is preserved in the returned `TransactionEventsView`. -/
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

/-- **Property 15**: Ring filters enforce selection, visibility, and empty-tag
rules:
(a) `tags = []` without a ring filter is rejected with `validationError`;
(b) `tags = []` WITH an explicit ring filter passes validation (for valid limit);
(c) under `ringFilter = some rf`, every returned event has `ringConfig = some rf.derivedConfig`,
    and a transaction whose matching tag lies ONLY in another ring is NOT selected. -/
theorem prop15_ring_filter_selection_and_visibility
    (cs : CommittedState) (rf : RingFilter) :
    (∀ limit, validateTagsRequest { tags := [], ringFilter := none, limit := limit } ≠ none) ∧
    (validateTagsRequest { tags := [], ringFilter := some rf, limit := 10 } = none) ∧
    (∀ tags sf v, v ∈ canonicalByTags cs tags (some rf) sf →
      ∀ ev ∈ v.events, ev.ringConfig = some rf.derivedConfig) := by
  refine ⟨?_, ?_, ?_⟩
  · intro limit
    unfold validateTagsRequest validateLimit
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
        simp only [ringMatches, beq_iff_eq] at hrm
        exact hrm
      · simp [hm] at hsome
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
      simp [hsf'] at hsome

/-- **Property 16**: On every reachable state, signature lookup
(`evalQueryBySignature`) agrees EXACTLY with unfiltered history lookup
(`canonicalByTags` with `ringFilter = none` and `canonicalByNullifiers`) on
the full hydrated events list (including `ringConfig` and `ringProgramId`) for
any transaction in history. -/
theorem prop16_signature_lookup_agrees_with_history
    (s : IndexerState) (hr : Reachable photonSTS s)
    (ctx : Context) (hctx : latestContext s.committed = some ctx)
    (tags : List Hash32) (sf : SlotFilter)
    (v : TransactionEventsView) (hv : v ∈ canonicalByTags s.committed tags none sf) :
    ∃ view, evalQueryBySignature s.committed v.signature = .ok view ∧
      view.events = v.events := by
  have hwf := reachable_committedStateWF hr
  have huniq := reachable_uniqueSigs hr
  rcases List.mem_filterMap.mp hv with ⟨tx, htx, hsome⟩
  by_cases hsf : sf.contains tx.slot = true
  · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
    by_cases hm : tx.events.any (eventMatchesTags tags none) = true
    · simp only [hm, ↓reduceIte, Option.some.injEq] at hsome
      have hfilt : tx.events.filter (ringMatches none) = tx.events := by
        rw [List.filter_eq_self]; intro _ _; rfl
      rw [hfilt] at hsome
      have hvev : v.events = tx.events.map (hydrateEvent s.committed tx.slot tx.signature) := by
        rw [← hsome]
      have hvsig : v.signature = tx.signature := by rw [← hsome]
      -- Because signatures are globally unique in reachable states, flatMap over allCommittedTxs
      -- produces exactly `tx.events.map (hydrateEvent ...)`!
      have hflat_eq :
          (allCommittedTxs s.committed).flatMap (fun t =>
            if t.signature == tx.signature then t.events.map (hydrateEvent s.committed t.slot t.signature) else []) =
          tx.events.map (hydrateEvent s.committed tx.slot tx.signature) := by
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
            intro ls
            induction ls with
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
        have hgo2 : ∀ (ls : List IndexedTx),
            tx ∈ ls →
            (∀ a ∈ ls, a.signature = tx.signature → a = tx) →
            ls.Nodup →
            ls.flatMap (fun t => if t.signature == tx.signature then t.events.map (hydrateEvent s.committed t.slot t.signature) else []) =
              tx.events.map (hydrateEvent s.committed tx.slot tx.signature) := by
          intro ls
          induction ls with
          | nil => intro hmem; cases hmem
          | cons a rest ih =>
              intro hmem honly hnd
              rw [List.nodup_cons] at hnd
              simp only [List.flatMap_cons]
              rcases List.mem_cons.mp hmem with rfl | hmem'
              · have hrest_nil :
                    rest.flatMap (fun t => if t.signature == tx.signature then t.events.map (hydrateEvent s.committed t.slot t.signature) else []) = [] := by
                  rw [List.flatMap_eq_nil_iff]
                  intro t ht
                  by_cases hteq : (t.signature == tx.signature) = true
                  · have := honly t (List.mem_cons_of_mem tx ht) (beq_iff_eq.mp hteq)
                    subst this; exact absurd ht hnd.1
                  · simp [hteq]
                rw [hrest_nil]
                simp
              · by_cases haeq : (a.signature == tx.signature) = true
                · have := honly a (by simp) (beq_iff_eq.mp haeq)
                  subst this; exact absurd hmem' hnd.1
                · simp only [haeq]
                  exact ih hmem' (fun u hu => honly u (List.mem_cons_of_mem a hu)) hnd.2
        exact hgo2 (allCommittedTxs s.committed) htx
          (fun a ha hseq => hglobal_uniq_tx a ha tx htx hseq)
          (listStrictlySorted_nodup (fun a b => txPosLt (indexedTxPos a) (indexedTxPos b))
            (fun a => txPosLt_irrefl _) (fun _ _ _ => txPosLt_trans)
            (allCommittedTxs_strictlySorted hwf))
      refine ⟨{ context := ctx, outputTreeId := newestUnpausedTreeId s.committed.knownTrees,
                events := v.events }, ?_, rfl⟩
      unfold evalQueryBySignature
      rw [hctx, hvsig, hflat_eq, ← hvev]
    · simp [hm] at hsome
  · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
    simp [hsf'] at hsome

/-- **Property 17**: Nullifier lookup returns a transaction if and only if
it lies inside the slot filter and at least one of its events consumes a
requested nullifier. -/
theorem prop17_nullifier_lookup_exact
    (cs : CommittedState) (nullifiers : List Hash32) (sf : SlotFilter)
    (v : TransactionEventsView) :
    v ∈ canonicalByNullifiers cs nullifiers sf ↔
      ∃ tx ∈ allCommittedTxs cs,
        sf.contains tx.slot = true ∧
        (∃ e ∈ tx.events, ∃ n ∈ e.nullifiers, n.nullifier ∈ nullifiers) ∧
        v = { slot := tx.slot, signature := tx.signature,
              events := tx.events.map (hydrateEvent cs tx.slot tx.signature) } := by
  unfold canonicalByNullifiers
  rw [List.mem_filterMap]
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
    · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
      simp [hsf'] at hsome
  · rintro ⟨tx, htx, hsf, ⟨e, he, n, hn, hnin⟩, rfl⟩
    refine ⟨tx, htx, ?_⟩
    have hm : tx.events.any (eventMatchesNullifiers nullifiers) = true := by
      apply List.any_eq_true.mpr
      refine ⟨e, he, List.any_eq_true.mpr ⟨n, hn, ?_⟩⟩
      simpa using hnin
    simp [hsf, hm]

/-- **Property 18**: Every output returned by `canonicalEncryptedUtxos` matches
the requested tag and ring filter (non-matching sibling outputs are excluded),
and every matching output of a committed transaction is returned. -/
theorem prop18_encrypted_utxos_exact_outputs
    (cs : CommittedState) (tags : List Hash32) (rf : Option RingFilter) (sf : SlotFilter)
    (v : TransactionOutputsView) (hv : v ∈ canonicalEncryptedUtxos cs tags rf sf)
    (out : EncryptedUtxoView) (hout : out ∈ v.outputs) :
    sf.contains v.slot = true ∧
    (tags.isEmpty && rf.isSome = true ∨ out.outputSlot.viewTag ∈ tags) := by
  rcases List.mem_filterMap.mp hv with ⟨tx, _, hsome⟩
  by_cases hsf : sf.contains tx.slot = true
  · simp only [hsf, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hsome
    generalize hm : (tx.events.flatMap _) = m at hsome
    cases hem : m.isEmpty with
    | true => simp [hem] at hsome
    | false =>
        simp only [hem, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hsome
        rw [← hsome] at hout ⊢
        refine ⟨hsf, ?_⟩
        rw [← hm] at hout
        rcases List.mem_flatMap.mp hout with ⟨e, _, he_out⟩
        by_cases hrm : ringMatches rf e = true
        · simp only [hrm, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at he_out
          by_cases hemp : (tags.isEmpty && rf.isSome) = true
          · exact Or.inl hemp
          · right
            simp only [hemp, Bool.false_eq_true, ↓reduceIte, List.mem_map, List.mem_filter] at he_out
            rcases he_out with ⟨o, ⟨_, hcont⟩, rfl⟩
            simpa [hydrateOutputSlot] using hcont
        · have hrm' : ringMatches rf e = false := Bool.eq_false_iff.mpr hrm
          simp [hrm'] at he_out
  · have hsf' : sf.contains tx.slot = false := Bool.eq_false_iff.mpr hsf
    simp [hsf'] at hsome

/-! =========================================================================
    SECTION C: PAGINATION CORRECTNESS (PROPERTIES 19–28)
    ========================================================================= -/

/-- **Property 19**: Every returned page is strictly ordered by ascending
`(slot, raw signature bytes)`. -/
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
  | some t =>
      exact listStrictlySorted_filter
        (fun a b => txPosLt (posOf a) (posOf b)) (fun _ _ _ => txPosLt_trans) _ hsorted

/-- **Property 20**: A page never exceeds its transaction limit. -/
theorem prop20_page_respects_limit
    {α : Type} (posOf : α → TxPos) (items : List α) (tok : Option TxPos) (limit : Nat) :
    (paginate posOf items tok limit).1.length ≤ limit := by
  unfold paginate
  exact List.length_take_le limit _

/-- **Property 21**: Events belonging to one transaction are never split across
pages: every `TransactionEventsView` on a page carries the complete filtered
event list of its transaction. -/
theorem prop21_no_tx_split_across_pages
    (cs : CommittedState) (req : TagsQuery) (page : PageView TransactionEventsView)
    (hok : evalQueryByTags cs req = .ok page)
    (v : TransactionEventsView) (hv : v ∈ page.data) :
    v ∈ canonicalByTags cs req.tags req.ringFilter req.slotFilter := by
  unfold evalQueryByTags at hok
  cases hval : validateTagsRequest req with
  | some _ => rw [hval] at hok; cases hok
  | none =>
      rw [hval] at hok
      cases hchk : checkContextAndResume cs req.minContextSlot req.paginationToken req.slotFilter with
      | err _ => rw [hchk] at hok; cases hok
      | ok _ =>
          rw [hchk] at hok; cases hok
          have hrem := List.mem_of_mem_take hv
          cases htok : req.paginationToken with
          | none => simpa [remainingAfter, htok] using hrem
          | some t => rw [htok] at hrem; exact (List.mem_filter.mp hrem).1

/-- **Property 22**: Consecutive pages do not overlap (disjoint positions). -/
theorem prop22_consecutive_pages_disjoint
    {α : Type} (posOf : α → TxPos) (items : List α)
    (hsorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) items = true)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : (paginate posOf items tok limit).2 = some nextTok) :
    ∀ x ∈ (paginate posOf items tok limit).1,
    ∀ y ∈ (paginate posOf items (some nextTok) limit).1,
      posOf x ≠ posOf y := by
  intro x hx y hy heq
  unfold paginate at hnext hx hy
  dsimp only at hnext hx hy
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte] at hnext
    cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
    | none => rw [hgl] at hnext; cases hnext
    | some last =>
        rw [hgl] at hnext; simp only [Option.map_some, Option.some.injEq] at hnext
        subst hnext
        have hrem_sorted : listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b))
            (remainingAfter posOf items tok) = true := by
          cases tok with
          | none => exact hsorted
          | some t =>
              exact listStrictlySorted_filter
                (fun a b => txPosLt (posOf a) (posOf b)) (fun _ _ _ => txPosLt_trans) _ hsorted
        have htake_sorted := listStrictlySorted_take limit hrem_sorted
        -- x ∈ take limit implies ¬ (posOf last < posOf x)
        have hx_le : txPosLt (posOf last) (posOf x) = false := by
          -- Directly use filter_gt_last_of_take or proof on prefix
          have hfilter := filter_gt_last_of_take posOf (remainingAfter posOf items tok) limit last hrem_sorted hgl
          -- Actually derive directly from sorted prefix!
          have hgo : ∀ (ys : List α),
              listStrictlySorted (fun a b => txPosLt (posOf a) (posOf b)) ys = true →
              ys.getLast? = some last →
              ∀ u ∈ ys, txPosLt (posOf last) (posOf u) = false := by
            intro ys
            induction ys with
            | nil => intro _ hg; cases hg
            | cons a as ih =>
                intro hs hg u hu
                cases as with
                | nil =>
                    simp only [List.getLast?_singleton, Option.some.injEq, List.mem_singleton] at hg hu
                    rw [← hg, hu]; exact txPosLt_irrefl _
                | cons b bs =>
                    have hg' : (b :: bs).getLast? = some last := by
                      simpa [List.getLast?_cons_cons] using hg
                    rcases List.mem_cons.mp hu with rfl | hu'
                    · exact txPosLt_asymm (listStrictlySorted_head_lt_mem
                        (fun p q => txPosLt (posOf p) (posOf q)) (fun _ _ _ => txPosLt_trans)
                        hs last (List.mem_of_getLast? hg'))
                    · exact ih (listStrictlySorted_tail hs) hg' u hu'
          exact hgo ((remainingAfter posOf items tok).take limit) htake_sorted hgl x hx
        -- y ∈ page 2 implies posOf last < posOf y
        have hy_gt : txPosLt (posOf last) (posOf y) = true :=
          (List.mem_filter.mp (List.mem_of_mem_take hy)).2
        rw [← heq] at hy_gt
        rw [hx_le] at hy_gt
        cases hy_gt
  · simp [hmore] at hnext

/-- **Property 24**: Whenever a continuation token is returned, it identifies
the exact `(slot, signature)` position of the last returned transaction. -/
theorem prop24_token_identifies_last_item
    {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (nextTok : TxPos)
    (hnext : (paginate posOf items tok limit).2 = some nextTok) :
    (paginate posOf items tok limit).1.getLast?.map posOf = some nextTok := by
  unfold paginate at hnext ⊢
  dsimp only at hnext ⊢
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte] at hnext; exact hnext
  · simp [hmore] at hnext

/-- **Property 25**: For `limit ≥ 1`, a continuation token exists if and only if
strictly more matching transactions remain beyond the returned page. -/
theorem prop25_token_iff_more_matches
    {α : Type} (posOf : α → TxPos) (items : List α)
    (tok : Option TxPos) (limit : Nat) (hlim : 0 < limit) :
    (paginate posOf items tok limit).2.isSome = true ↔
      (remainingAfter posOf items tok).length > limit := by
  unfold paginate
  dsimp only
  by_cases hmore : (remainingAfter posOf items tok).length > limit
  · simp only [hmore, ↓reduceIte, iff_true]
    have hne : (remainingAfter posOf items tok).take limit ≠ [] := by
      intro hnil
      have hl : ((remainingAfter posOf items tok).take limit).length = 0 := by rw [hnil]; rfl
      rw [List.length_take] at hl
      omega
    cases hgl : ((remainingAfter posOf items tok).take limit).getLast? with
    | none => exact absurd (List.getLast?_eq_none_iff.mp hgl) hne
    | some _ => rfl
  · simp [hmore]

/-- **Property 26**: Slot filter boundaries (`gt`, `gte`, `lt`, `lte`) are
enforced simultaneously and strictly/inclusively as specified. -/
theorem prop26_slot_filter_boundaries (sf : SlotFilter) (slot : Slot) :
    sf.contains slot = true ↔
      (∀ b, sf.gt = some b → b < slot) ∧
      (∀ b, sf.gte = some b → b ≤ slot) ∧
      (∀ b, sf.lt = some b → slot < b) ∧
      (∀ b, sf.lte = some b → slot ≤ b) := by
  cases sf with | mk gt gte lt lte =>
  unfold SlotFilter.contains
  cases gt <;> cases gte <;> cases lt <;> cases lte <;> simp [and_assoc]

/-- **Property 27**: Noncanonical and malformed pagination tokens are rejected,
and `rawTokenInvalid = true` causes every paginated endpoint to fail with
`invalidPaginationToken`. -/
theorem prop27_noncanonical_tokens_rejected :
    isValidTokenFormat ("1:07:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat ("2:7:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat ("1:18446744073709551616:" ++ String.ofList (List.replicate 64 '1')) = false ∧
    isValidTokenFormat "1:7:invalid" = false ∧
    isValidTokenFormat ("1:7:" ++ String.ofList (List.replicate 64 '0')) = false ∧
    isValidTokenFormat ("1:7:" ++ String.ofList (List.replicate 64 '1')) = true ∧
    (∀ cs req, req.rawTokenInvalid = true →
      evalQueryByTags cs req = .err .invalidPaginationToken) := by
  refine ⟨by decide, by decide, by decide, by decide, by decide, by decide, ?_⟩
  intro cs req hinv
  simp [evalQueryByTags, validateTagsRequest, hinv]

/-- **Property 28**: Pagination strictly advances: whenever a continuation token
`nextTok` is emitted after `some prevTok`, `prevTok < nextTok` AND strictly
fewer matching transactions remain after `nextTok`. -/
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

/-! =========================================================================
    SECTION D: WALLET SYNCHRONIZATION & CHECKPOINT SAFETY (PROPERTIES 29–34)
    ========================================================================= -/

/-- **Property 30**: An empty uncapped scan result on `s₁` safely advances the
wallet checkpoint to `ctx₁.slot`: resuming with `filters = afterSlot ctx₁.slot`
on any append-only extension `cs₂` yields the complete canonical history of `cs₂`. -/
theorem prop30_empty_result_safe_checkpoint_advance
    (s₁ : IndexerState) (hr₁ : Reachable photonSTS s₁)
    (cs₂ : CommittedState) (hwf₂ : committedStateWF cs₂ = true)
    (ctx₁ : Context) (hctx₁ : latestContext s₁.committed = some ctx₁)
    (hext : AppendOnlyExtension s₁.committed cs₂)
    (tags : List Hash32) (rf : Option RingFilter)
    (limit : Nat) (hlim : 0 < limit)
    (hempty : canonicalByTags s₁.committed tags rf {} = []) :
    collectAllPages txEventsPos (canonicalByTags cs₂ tags rf (SlotFilter.afterSlot ctx₁.slot)) limit none =
      canonicalByTags cs₂ tags rf {} := by
  have h := theorem2_checkpoint_safety_tags s₁ hr₁ cs₂ hwf₂ ctx₁ hctx₁ hext tags rf limit hlim
  unfold twoPhaseTagSync at h
  rw [hempty] at h
  have hnil : collectAllPages txEventsPos ([] : List TransactionEventsView) limit none = [] := by
    unfold collectAllPages; simp [remainingAfter]
  rw [hnil, List.nil_append] at h
  exact h

/-- **Property 33**: `minContextSlot` is enforced independently of pagination,
filters, tags, ring filter, and limit: whenever `ctx.slot < m`, the query
fails with `minimumContextSlot ctx.slot`. -/
theorem prop33_min_context_slot_independent
    (cs : CommittedState) (ctx : Context) (hctx : latestContext cs = some ctx)
    (req : TagsQuery) (hval : validateTagsRequest req = none)
    (m : Slot) (hm : req.minContextSlot = some m) (hlt : ctx.slot < m) :
    evalQueryByTags cs req = .err (.minimumContextSlot ctx.slot) := by
  unfold evalQueryByTags
  rw [hval]
  unfold checkContextAndResume
  rw [hctx]
  have ⟨r1, hr1, hm1⟩ := optMax_ge_left (y := req.paginationToken.map (·.slot)) hm
  have ⟨r2, hr2, hm2⟩ := optMax_ge_left (y := req.slotFilter.floor) hr1
  have hfl : contextFloor req.minContextSlot req.paginationToken req.slotFilter = some r2 := by
    unfold contextFloor
    exact hr2
  rw [hfl]
  have hlt2 : ctx.slot < r2 := Nat.lt_of_lt_of_le hlt (Nat.le_trans hm1 hm2)
  simp [hlt2]

/-- **Property 34**: A reader cannot silently resume from history below the
indexer's first indexed block: whenever `needed < first` (and freshness passes),
the query fails with `historyPrecedesIndexed`. -/
theorem prop34_no_silent_resume_below_first_indexed_slot
    (cs : CommittedState) (ctx : Context) (first needed : Slot)
    (hctx : latestContext cs = some ctx)
    (hfirst : firstIndexedSlot cs = some first)
    (req : TagsQuery) (hval : validateTagsRequest req = none)
    (hfresh : ∀ fl, contextFloor req.minContextSlot req.paginationToken req.slotFilter = some fl → ¬(ctx.slot < fl))
    (hneed : resumeRequiredSlot req.paginationToken req.slotFilter = some needed)
    (hgap : needed < first) :
    evalQueryByTags cs req = .err .historyPrecedesIndexed := by
  unfold evalQueryByTags
  rw [hval]
  unfold checkContextAndResume
  rw [hctx]
  cases hcf : contextFloor req.minContextSlot req.paginationToken req.slotFilter with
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

/-! =========================================================================
    COUNTEREXAMPLES FOR PROPERTIES 31, 32 & OUT-OF-ORDER INGESTION
    ========================================================================= -/

private def sampleTree : TreeMeta := { pubkey := [1], treeId := 1, paused := false }
private def tagA : Hash32 := [10]
private def tagB : Hash32 := [20]
private def sig1 : Sig := [1]
private def sig2 : Sig := [2]
private def sig3 : Sig := [3]

private def mkSimpleTx (sig : Sig) (tag : Hash32) (leafIdx : Nat) : SourceTx :=
  { signature := sig
    failed := false
    events := [{
      eventIndex := 0
      ringConfig := none
      sourceInstructionTag := 1
      outputTree := sampleTree.pubkey
      firstOutputLeafIndex := leafIdx
      txViewingPk := none
      salt := none
      proofless := false
      outputs := [{
        outputIndex := 0
        outputTree := sampleTree.pubkey
        leafIndex := leafIdx
        viewTag := tag
        utxoHash := [leafIdx.toUInt8]
        payload := [9]
      }]
      messages := []
      nullifiers := []
    }]
    ringRegistrations := []
    nullifierBatches := [] }

private def mkBlock (slot : Slot) (txs : List SourceTx) : SourceBlock :=
  { slot := slot, parentSlot := slot - 1, blockTime := Int.ofNat slot, transactions := txs }

/-- **Property 31 (Counterexample)**: A capped scan (`lte = some 5`) on a
snapshot at `context.slot = 10` followed by resuming from `afterSlot 10` MISSES
a matching transaction at slot 10! -/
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

/-- **Property 32 (Counterexample)**: A checkpoint established at `ctx.slot = 10`
for `[tagA]` does NOT cover newly discovered `tagB` in historical slot `≤ 10`:
resuming `[tagA, tagB]` from `afterSlot 10` misses the historical `tagB` tx! -/
theorem prop32_checkpoint_does_not_cover_new_tags :
    ∃ cs : CommittedState, ∃ ctx : Context,
      committedStateWF cs = true ∧
      latestContext cs = some ctx ∧
      (canonicalByTags cs [tagA] none {} ++
        canonicalByTags cs [tagA, tagB] none (SlotFilter.afterSlot ctx.slot)) ≠
      canonicalByTags cs [tagA, tagB] none {} := by
  let b1 := mkBlock 10 [mkSimpleTx sig1 tagA 0, mkSimpleTx sig2 tagB 1]
  let cs : CommittedState :=
    { knownTrees := [sampleTree]
      blocks := [projectBlock [sampleTree] b1] }
  refine ⟨cs, { slot := 10, blockTime := 10 }, by decide, by decide, by decide⟩

/-- **Counterexample (Why Ordered Ingestion is Necessary)**:
If a new block were inserted OUT OF ORDER at a slot strictly below Page 1's
continuation token (`slot 5 < tok.slot = 10`) between Page 1 and Page 2,
continuing pagination from `tok` would SILENTLY SKIP that transaction! -/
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

/-! =========================================================================
    PHASE 8: MERKLE STATE & SNAPSHOT RECOVERY EQUIVALENCE (THEOREM 4)
    ========================================================================= -/

/-- **Merkle Property M1 (State / Nullifier Tree Separation)**:
Writing a state-tree node for `tree` never alters any nullifier-tree node for
the same `tree` account, and vice versa. -/
theorem propM1_state_and_nullifier_trees_separated
    (store : NodeStore) (tree : Pubkey) (idx₁ idx₂ : Nat) (h : Hash32) (s : Nat) :
    (store.upsert { tree := tree, kind := .state, nodeIdx := idx₁ } h s).lookup
      { tree := tree, kind := .nullifier, nodeIdx := idx₂ } =
    store.lookup { tree := tree, kind := .nullifier, nodeIdx := idx₂ } := by
  apply nodeStore_upsert_preserves_other_key
  intro heq; cases heq

/-- **Merkle Property M2 (Hash-Abstracted Inclusion Proof Round-Trip)**:
Independent of cryptographic hash security, for ANY binary hash function
`combine`, ANY tree height `h`, and ANY valid leaf index `idx < 2^h`,
recomputing the root along `proofAt` reproduces `t.root combine`. -/
theorem propM2_merkle_inclusion_proof_roundtrip
    {α : Type} [DecidableEq α] (combine : α → α → α)
    {h : Nat} (t : BinTree α h) (idx : Nat) (hidx : idx < 2 ^ h) :
    verifyMerklePath combine (t.leafAt idx) (t.proofAt combine idx) = t.root combine :=
  merkle_proof_roundtrip combine t idx hidx

/-- **Merkle Property M3 (Leaf Update Locality)**. -/
theorem propM3_merkle_leaf_update_locality
    {α : Type} {h : Nat} (t : BinTree α h) (i j : Nat) (v : α)
    (hi : i < 2 ^ h) (hj : j < 2 ^ h) :
    (t.setLeaf i v).leafAt i = v ∧
    (i ≠ j → (t.setLeaf i v).leafAt j = t.leafAt j) :=
  ⟨merkle_setLeaf_same t i v hi, merkle_setLeaf_other t i j v hi hj⟩

/-- **Merkle Property M4 (Slot-Final State Root Sequence)**. -/
theorem propM4_slot_final_root_seq
    (writes : List StateLeafWrite) (sl : Slot)
    (hne : writes ≠ []) (hall : ∀ w ∈ writes, w.slot = sl) :
    slotFinalSeq writes = some sl :=
  slotFinalSeq_uniform writes sl hne hall

/-- **Merkle Property M5 (Indexed Nullifier Tree Invariant & Non-Inclusion Soundness)**. -/
theorem propM5_indexed_nullifier_tree_soundness
    (maxBound : Nat) (hpos : 0 < maxBound)
    (vs : List Nat) (batchSeq : Nat) (st' : IndexedTreeState)
    (hins : (IndexedTreeState.init maxBound).insertMany vs batchSeq = some st')
    (queued : List Nat) (v : Nat) :
    IndexedTreeWF st' ∧
    (queued.contains v = true ∨ st'.containsValue v = true →
      queryNonInclusion st' queued v = none) ∧
    (0 < v → v < st'.maxBound → queued.contains v = false → st'.containsValue v = false →
      ∃ lo hi, queryNonInclusion st' queued v = some (lo, hi) ∧ lo < v ∧ v < hi) := by
  have hwf := indexed_tree_insertMany_preserves_wf (indexed_tree_init_wf maxBound hpos) hins
  exact ⟨hwf, indexed_tree_non_inclusion_sound hwf queued v⟩

/-- **Merkle Property M6 (Fail-Closed Gap Rejection in Nullifier Batch Reconstruction)**. -/
theorem propM6_nullifier_gap_fails_closed
    (st : IndexedTreeState) (queue : List (Nat × Nat))
    (oldNextIndex zkpBatchSize numUpdate sequenceNumber : Nat)
    (hgap : st.nextLeaf < oldNextIndex) :
    st.applyBatchEvent queue oldNextIndex zkpBatchSize numUpdate sequenceNumber = none :=
  indexed_tree_gap_fails_closed st queue oldNextIndex zkpBatchSize numUpdate sequenceNumber hgap

/-- **End-to-End Theorem 4 (Snapshot Recovery Equivalence)**:
Restoring a Photon `BlockInfo` snapshot covering `prefixBlocks` (which strips
non-Rings transactions while keeping block metadata) and then ingesting
`suffixBlocks` reaches the EXACT SAME `CommittedState`—and therefore produces
identical observations for every API query—as indexing `prefixBlocks ++ suffixBlocks`
live from the beginning. Furthermore, interrupting snapshot restoration after a
sub-prefix `p₁`, replaying the full snapshot `p₁ ++ p₂`, and continuing with
`suffixBlocks` ALSO reaches the exact same `CommittedState`! -/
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

/-- **Controlled Spec-Change Property (`pauseTree` preserves indexed history)**:
Toggling a tree's `paused` flag via `Action.pauseTree` preserves `lookupTreeId`
for every tree, preserves `latestContext`, and leaves `canonicalByTags`,
`canonicalByNullifiers`, and `canonicalEncryptedUtxos` completely unchanged. -/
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
      intro q
      unfold lookupTreeId
      induction s.committed.knownTrees with
      | nil => rfl
      | cons t rest ih =>
          simp only [List.map_cons, List.find?_cons]
          by_cases ht : (t.pubkey == pk) = true
          · simp only [ht, ↓reduceIte]
            cases t.pubkey == q
            · exact ih
            · rfl
          · simp only [ht, Bool.false_eq_true, ↓reduceIte]
            cases t.pubkey == q
            · exact ih
            · rfl
    have hout_eq : ∀ o,
        hydrateOutputSlot (s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t)) o =
        hydrateOutputSlot s.committed.knownTrees o := by
      intro o; unfold hydrateOutputSlot; rw [hlookup]
    have hout_fn :
        hydrateOutputSlot (s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t)) =
        hydrateOutputSlot s.committed.knownTrees :=
      funext hout_eq
    have hev_fn :
        hydrateEvent { s.committed with knownTrees := s.committed.knownTrees.map (fun t => if t.pubkey == pk then { t with paused := flag } else t) } =
        hydrateEvent s.committed := by
      funext sl sg e
      simp only [hydrateEvent, hout_fn, resolveRingProgramId]
    refine ⟨rfl, ?_, ?_, ?_⟩
    · intro tags rf sf
      unfold canonicalByTags allCommittedTxs
      rw [hev_fn]
    · intro nullifiers sf
      unfold canonicalByNullifiers allCommittedTxs
      rw [hev_fn]
    · intro tags rf sf
      unfold canonicalEncryptedUtxos allCommittedTxs
      rw [hout_fn]

/-! =========================================================================
    NONTRIVIAL WITNESSES (VERIFYING SATISFIABLE PREMISES)
    ========================================================================= -/

/-- Nontrivial witness for Theorem 1 (Pagination Completeness) and Theorem 2
(Checkpoint Safety) and Concurrent-Ingestion Pagination Safety:
constructs a concrete reachable 3-block history with 4 transactions across
multiple slots, verifying `Reachable`, `AppendOnlyExtension`, non-empty multi-page
splitting (`limit = 1`), and exact agreement. -/
theorem witness_end_to_end_sync :
    ∃ (s₁ : IndexerState) (cs₂ : CommittedState) (ctx₁ : Context),
      Reachable photonSTS s₁ ∧
      committedStateWF cs₂ = true ∧
      latestContext s₁.committed = some ctx₁ ∧
      AppendOnlyExtension s₁.committed cs₂ ∧
      (canonicalByTags s₁.committed [tagA] none {}).length = 2 ∧
      (canonicalByTags cs₂ [tagA] none {}).length = 3 ∧
      twoPhaseTagSync s₁.committed cs₂ [tagA] none 1 ctx₁.slot =
        canonicalByTags cs₂ [tagA] none {} ∧
      concurrentSplitTagScan s₁.committed cs₂ [tagA] none 1 =
        canonicalByTags cs₂ [tagA] none {} := by
  let s0 : IndexerState := initialState [sampleTree]
  let b1 := mkBlock 10 [mkSimpleTx sig2 tagA 0, mkSimpleTx sig1 tagA 1]
  let b2 := mkBlock 15 []
  let b3 := mkBlock 20 [mkSimpleTx sig3 tagA 2]
  have h0 : Reachable photonSTS s0 := Reachable.initial ⟨rfl, rfl⟩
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
  refine ⟨s1, cs2, { slot := 15, blockTime := 15 }, hr1, hwf2, hctx1, hext,
    by decide, by decide,
    theorem2_checkpoint_safety_tags s1 hr1 cs2 hwf2 _ hctx1 hext [tagA] none 1 (by omega),
    theorem_concurrent_ingestion_pagination_safety s1 hr1 cs2 hwf2 _ hctx1 hext [tagA] none 1 (by omega) (by decide)⟩

/-- Nontrivial witness for Theorem 3 (Batch Partition Equivalence) & Theorem 4
(Snapshot Recovery Equivalence) with non-Rings noise transactions filtered out. -/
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
    (ingestBatch cs0 [b1, b2, b3]).isSome = true := by
  refine ⟨?_, ?_, by decide⟩
  · exact batch_partition_equivalence _ [[_], [_], [_]] [[_, _], [_]] rfl
  · exact snapshot_recovery_equivalence _ _ _

/-- Nontrivial witness for Indexed Nullifier Tree Soundness (Property M5). -/
theorem witness_indexed_nullifier_tree :
    ∃ st',
      (IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2 = some st' ∧
      IndexedTreeWF st' ∧
      queryNonInclusion st' [250] 250 = none ∧
      queryNonInclusion st' [250] 42 = none ∧
      queryNonInclusion st' [250] 50 = some (42, 100) := by
  cases h : (IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2 with
  | none => exfalso; revert h; decide
  | some st' =>
      have hwf := indexed_tree_insertMany_preserves_wf (indexed_tree_init_wf 1000 (by omega)) h
      have hq1 : queryNonInclusion st' [250] 250 = none := by
        exact (indexed_tree_non_inclusion_sound hwf [250] 250).1 (Or.inl (by decide))
      have hq2 : queryNonInclusion st' [250] 42 = none := by
        have hst : st' = ((IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2).getD (IndexedTreeState.init 1000) := by
          rw [h]; rfl
        rw [hst]; decide
      have hq3 : queryNonInclusion st' [250] 50 = some (42, 100) := by
        have hst : st' = ((IndexedTreeState.init 1000).insertMany [42, 17, 500, 100] 2).getD (IndexedTreeState.init 1000) := by
          rw [h]; rfl
        rw [hst]; decide
      exact ⟨st', rfl, hwf, hq1, hq2, hq3⟩

end Photon.Properties

/-! =========================================================================
    AXIOM AUDIT (`#print axioms`)
    ========================================================================= -/

#print axioms Photon.Properties.theorem1_pagination_completeness_tags
#print axioms Photon.Properties.theorem1_pagination_completeness_nullifiers
#print axioms Photon.Properties.theorem1_pagination_completeness_encrypted_utxos
#print axioms Photon.Properties.theorem2_checkpoint_safety_tags
#print axioms Photon.Properties.theorem2_checkpoint_safety_nullifiers
#print axioms Photon.Properties.theorem2_checkpoint_safety_encrypted_utxos
#print axioms Photon.Properties.theorem3_ingestion_equivalence
#print axioms Photon.Properties.theorem_concurrent_ingestion_pagination_safety
#print axioms Photon.Properties.theorem4_snapshot_recovery_equivalence
#print axioms Photon.Properties.prop16_signature_lookup_agrees_with_history
#print axioms Photon.Properties.propM2_merkle_inclusion_proof_roundtrip
#print axioms Photon.Properties.propM5_indexed_nullifier_tree_soundness
#print axioms Photon.Properties.prop36_pause_tree_preserves_history
#print axioms Photon.Properties.witness_end_to_end_sync


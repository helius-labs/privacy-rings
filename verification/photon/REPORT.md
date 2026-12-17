# Formal Verification & Continuous Trace Validation of the Zolana Photon Indexer

**Methodology:** *Lean Mean Tracing Machines* (Howard et al., Azure Research / Microsoft, [arXiv:2612.24719v1](https://arxiv.org/html/2612.24719v1))
**Target:** `services/photon/` (Zolana Rings indexer) and `sdk-libs/indexer-api/`
**Lean Toolchain:** Lean 4 `v4.37.0` (pure core `Init` + `Lean.Data.Json`, zero external Lean dependencies)
**Date:** December 17, 2026

---

## 1. Executive Summary & Answer to the Central Research Question

> **Central research question:** *Can we mathematically establish the conditions under which a Zolana wallet can safely synchronize against Photon without silently missing transactions, and continuously validate that the production indexer respects those conditions as its implementation evolves?*

**Yes — with high practical leverage and low CI cost.** This experiment produced a working, offline, end-to-end verification pipeline under `verification/photon/` combining:

1. **An executable, SQL-independent Lean 4 state-transition specification** (`1,152` non-comment LoC across 7 modules) modeling Photon's ingestion, atomic batch staging, query/pagination semantics, wallet checkpoint synchronization, structural Merkle / indexed nullifier trees, and snapshot recovery.
2. **126 machine-checked Lean 4 theorems and lemmas** (`2,913` non-comment LoC in `Proofs.lean` and `Properties.lean`; `52` public theorems including all 34 numbered Phase 3 properties, all 3 prioritized end-to-end theorems, concurrent-ingestion pagination safety, Phase 8 Merkle and snapshot-recovery equivalence theorems, 3 formal counterexamples, and 3 nontrivial premise-satisfiability witnesses). Every theorem checks with **zero `sorry`**, **zero `admit`**, and **only standard Lean axioms** (`[propext, Classical.choice, Quot.sound]`). Cold kernel checking completes in **4.45 s**.
3. **Deterministic trace validation against the unmodified Rust Photon implementation** over both **real SQLite (WAL mode)** and **real local PostgreSQL 16 (`REPEATABLE READ`)** without mocking the database layer:
   - **55 conformance traces** (`30` SQLite + `25` PostgreSQL) covering `1,962` transitions, `1,280` query checks, and `22` Merkle/queue/non-inclusion checks validate in **0.60 s total** (`0.40 s` SQLite + `0.20 s` PostgreSQL).
   - Trace validation achieves **73.43% line coverage** across all 23 target Photon modules (**81.6% line coverage** excluding unmodeled S3/R2/GCS adapters in `snapshot/mod.rs`, and **98.0%–100.0% line coverage** on `get_shielded_transactions_by_tags.rs`, `get_shielded_transactions_by_signature.rs`, and `get_encrypted_utxos_by_tags.rs`).
4. **12/12 (100%) mutation detection** on both isolated negative controls and **real Rust source-code mutations** injected into `services/photon/src/` inside a scratch worktree — compared with **9/12 (75%)** detected by Photon's existing test suite. Trace validation caught three real mutations that survived existing tests (`M02` base58 vs raw-byte signature sorting, `M08` separate-transaction `blocks` commit, and `M11` missing `DISTINCT` in the `selected` CTE).
5. **Three real discrepancies uncovered in unmodified production Photon** (preserved as minimized reproducible regression traces under `verification/photon/traces/regressions/`, without silently mutating production code):
   - **Defect D1 (Implementation defect, high impact):** `getShieldedTransactionsBySignature` omits `ring_config` and `LEFT JOIN ring_configs` from its SQL `SELECT`, silently returning `ring_config = None, ring_program_id = None` for every ring transaction and violating Property 16.
   - **Defect D2 (Implementation defect, high impact — live concurrency bug reproduced!):** `getShieldedTransactionsBySignature` (and likewise `getMerkleProofs`, `getNonInclusionProofs`, `getNullifierQueueElements`) calls `extract_context(conn)` *outside* `conn.begin()`. Under concurrent ingestion, our harness empirically captured a torn read returning `events[0].slot = 5` under `context.slot = 4` (`sqlite_reg03_sig_lookup_non_atomic_context.min.jsonl`, auto-minimized from 11 lines to 5 lines).
   - **Defect D3 (Implementation defect / spec ambiguity, medium impact):** `ensure_resume_indexed` derives `needed` from `SlotFilter::floor().map(|f| f + 1)`. Because `SlotFilter::floor()` returns `None` for `gte: Some(0)`, an explicit `{ slot: { gte: 0 } }` query against a nonzero-start index (`first_block = 50`) silently succeeds while `{ slot: { gte: 1 } }` is rejected with `"the requested history precedes the indexed history"`.

### Epistemological Boundaries (What Is and Is Not Proved)

| Assurance layer | What it establishes | What it does NOT establish |
| --- | --- | --- |
| **Machine-checked Lean 4 proofs** | Unbounded mathematical truths over all reachable states of `photonSTS` (arbitrary history lengths, block counts, batch partitions, page limits `≥ 1`, tree heights). | Does not prove that the Rust code refines `photonSTS` on all possible inputs. |
| **Observed implementation conformance** | Every traced execution of real Photon (20 deterministic scenarios + 15 seeded randomized runs across SQLite WAL and PostgreSQL 16) is a valid execution of the proved Lean model. | Does not rule out bugs in unexercised branches, unmodeled RPC/HTTP/gRPC framing, or untested concurrency interleavings. |
| **Empirical test & mutation coverage** | Quantifies exercised Rust lines (`81.6%` core protocol) and empirically demonstrates `12/12` sensitivity to injected protocol faults. | High line coverage and mutation kill rate increase confidence but are not complete proofs of absence of bugs. |
| **Database isolation assumptions** | SQLite WAL read marks and PostgreSQL `REPEATABLE READ` MVCC provide atomic committed snapshots *only for queries executed inside one DB transaction* (and only when `PHOTON_SKIP_ISOLATION_LEVEL` is unset). | Statements executed before `conn.begin()` (Defect D2) are outside the snapshot on both backends. |
| **Unverified implementation behavior** | Live Yellowstone gRPC / RPC `BlockAssembler` transport, S3/R2/GCS snapshot network streaming, HTTP 400 method-path gateway routing, `getUserRecords` live RPC pass-through, BN254 Poseidon cryptographic collision resistance, and on-chain `ring_auth` PDA security. | Explicitly outside the trusted boundary of this experiment. |

---

## 2. Phase 1 Analysis & Prioritized Verification Targets

Independent analysis of `docs/spec.md`, `sdk-libs/indexer-api/src/lib.rs`, `sdk-libs/client/src/scan.rs`, `services/photon/src/`, and migrations established the following prioritized target ranking:

| Priority | Subsystem / Target | Correctness Impact | Complexity | Feasibility | Status in Experiment |
| --- | --- | --- | --- | --- | --- |
| **P0** | History pagination, ordering (`slot ASC, sig_bytes ASC`), transaction grouping & continuation tokens (`getShieldedTransactionsByTags`, `getShieldedTransactionsByNullifiers`, `getEncryptedUtxosByTags`) | Critical — silent tx omission causes permanent wallet balance/spend loss | High (multi-CTE SQL, denormalized sort columns, lookahead truncation) | High | **Complete (proved + trace-validated SQLite & PG)** |
| **P0** | Wallet checkpoint synchronization, uncapped vs capped resume, `minContextSlot`, lower indexed-history boundary (`ensure_resume_indexed`) | Critical — directly governs silent skip safety | Medium-High (subtle floor vs lower-bound semantics, concurrent arrival) | High | **Complete (proved + trace-validated + caught D3)** |
| **P0** | Atomic block/batch ingestion, replay idempotence, failed tx filtering, DB transaction isolation (`index_block_batch`, `persist_rings_transactions`) | Critical — partial visibility or non-atomic context breaks checkpoints | High (6+ tables, SQLite WAL vs PG `REPEATABLE READ`) | High | **Complete (proved + trace-validated + caught D2 & M08)** |
| **P1** | Cross-endpoint consistency (`getShieldedTransactionsBySignature` vs tag/nullifier history, ring config vs program resolution) | High — confirmation path & ring attribution | Medium | High | **Complete (proved + caught D1 & D2)** |
| **P1** | Snapshot generation & recovery equivalence (`update_snapshot_helper`, `load_block_stream_from_directory_adapter`, `index_block_stream`) | High — production bootstrap & disaster recovery | Medium-High (bincode framing, non-Rings trimming, interrupted replay, external `tree_metadata` dependency) | High | **Complete (proved Theorem 4 + disk round-trip validated)** |
| **P2** | Merkle state persistence, tree-kind separation, slot-final roots, nullifier queue ordering & indexed nullifier tree invariants | High — stale/wrong proofs block all shielded spends | High (binary Merkle layout, linked exclusion ranges, ZKP cascade reconstruction) | Medium-High | **Complete structurally (proved M1–M6 + Poseidon path & queue trace-validated)** |
| **P3** | Live block fetchers (`BlockAssembler` in `poller.rs`, gRPC fallback in `grpc.rs`) | Medium-High — enforces upstream ordered delivery assumption | High (async networking, retries, skipped-slot refetch) | Medium | Documented as environmental assumption; roadmap item |
| **P3** | `RootIndexCache` background refresh & `getUserRecords` RPC pass-through | Medium — liveness / stale-root errors | Medium (wall-clock throttling, upstream RPC) | Medium | Roadmap item |

---

## 3. Architecture & Trusted Boundaries

```text
Synthetic Generator (verification/photon/harness/src/synth.rs)
   │
   ├──► Real Solana BlockInfo ──► Unmodified Photon (services/photon/)
   │                                │  index_block_batch / snapshot / RPC methods
   │                                ▼
   │                              Real DB (SQLite WAL or PostgreSQL 16 REPEATABLE READ)
   │                                │
   │                                ▼ Actual responses
   └──► Independent SourceBlock ──► JSONL Trace ──► Lean 4 photon-validator
                                                      │  Deterministic reduction (Trace.lean)
                                                      │  Steps EXACT proved photonSTS.next
                                                      │  Computes independent observeAction
                                                      ▼
                                                    PASS / First Divergence + Minimizer
```

### Trusted Components & Explicit Abstractions

1. **Lean 4.37.0 kernel** checks all proofs and compiles `photon-validator` directly from the same `photonSTS.next` and `observeAction` functions.
2. **Independent synthetic source events:** `SourceBlockJson` in the trace is generated alongside `BlockInfo` *before* Photon runs, never read back from Photon's database tables. An ingestion bug cannot contaminate the reference model.
3. **Opaque cryptographic primitives:** 64-byte signatures, 32-byte hashes/pubkeys/tags/nullifiers, and variable-length ciphertexts are represented as `List UInt8` with proved strict total lexicographic byte ordering (`bytesLt`).
4. **PDA derivation (`ring_auth`):** Modeled as a trusted deterministic mapping supplied as `(programId, derivedConfig)` on `RingFilter` (computed via `spr_interface::pda::ring_auth` in the harness). Ring program resolution on returned events uses *only* indexed `CREATE_RING_CONFIG` registrations.
5. **Hash abstraction in Merkle proofs:** `BinTree` proofs (`propM2`, `propM3`) hold for *any* binary function `combine : α → α → α`, completely independent of Poseidon collision resistance. During trace validation, the Rust harness additionally executes `MerkleProofWithContext::validate()` over real BN254 Poseidon hashes.

---

## 4. Formalized Environmental Assumptions

Every end-to-end safety theorem explicitly states its required assumptions:

1. **Ordered append-only ingestion (`AppendOnlyExtension`):** New blocks arrive with strictly increasing slots (`∀ b₁ ∈ cs₁.blocks, ∀ b₂ ∈ extra, b₁.slot < b₂.slot`). Arbitrary skipped Solana slots are permitted. Previously committed blocks are immutable (no forks or reorganizations; Photon relies on upstream confirmed/finalized block assembly in `BlockAssembler` and `grpc.rs`).
2. **Idempotent replay only:** Duplicate delivery of an already-committed slot is permitted iff the block's projection is identical to the committed block. Conflicting blocks at an already-committed slot are disabled in `photonSTS.next`.
3. **Global transaction signature uniqueness:** No two distinct slots contain transactions with the same 64-byte signature (enforced by Solana's protocol and tracked inductively by `reachable_uniqueSigs`).
4. **Pre-populated `tree_metadata` (`knownTrees`):** Photon's `filter_by_known_trees` drops events referencing unknown trees; snapshot recovery requires identical `tree_metadata` synced before replay (which `main.rs::load_snapshot_if_present` performs via `sync_tree_metadata`).
5. **No retroactive ring registration on already-indexed ring transactions:** For full hydrated-view equality across an append-only extension (`AppendOnlyExtension`), rings register via `create_ring_config` before transacting (enforced on-chain by SPP). If an index starts mid-history without a ring's registration, `ringConfig` and selection remain invariant, while `ringProgramId` stays `None` until registration is indexed.
6. **Single-snapshot DB reads:** Queries read a single committed snapshot (`s.committed`), never partial/uncommitted state (`s.pending`).

---

## 5. Formal Model, Exact Theorem Catalog & Axiom Audit

### Lean 4 Model Structure (`verification/photon/lean/Photon/`)

| Module | Role | Non-comment LoC | Theorems / Lemmas | Defs / Types |
| --- | --- | ---: | ---: | ---: |
| `STS.lean` | Labeled STS, `Reachable`, `STS.run` (paper Listing 1) | 47 | 4 | 3 |
| `Model.lean` | Opaque bytes, `bytesLt`/`txPosLt` strict total order, `State`, `Action` (15 constructors), `Observation` | 372 | 9 | 43 |
| `Ingestion.lean` | `projectBlock`, `ingestBlock`, `ingestBatch`, `trimBlockForSnapshot`, `photonSTS` | 174 | 0 | 29 |
| `History.lean` | `SlotFilter`, `contextFloor`, `resumeRequiredSlot`, `canonicalByTags/Nullifiers/EncryptedUtxos`, `evalQueryBySignature` | 186 | 4 | 27 |
| `Pagination.lean` | `paginate`, `remaining_shrinks_step`, `collectAllPages` (well-founded), `observeAction`, `isValidTokenFormat` | 164 | 1 | 14 |
| `Checkpoint.lean` | `AppendOnlyExtension`, `twoPhaseTagSync`, `twoPhaseNullifierSync`, `twoPhaseEncryptedUtxoSync`, `concurrentSplitTagScan` | 42 | 0 | 5 |
| `Merkle.lean` | `NodeStore`, `BinTree`, `verifyMerklePath`, `slotFinalSeq`, `IndexedTreeState`, `IndexedTreeWF`, `queryNonInclusion` | 167 | 0 | 25 |
| `Proofs.lean` | Inductive invariants (`reachable_committedStateWF`, `reachable_uniqueSigs`), sorting, pagination, checkpoint, Merkle & snapshot proofs | 1,601 | 56 | 2 |
| `Properties.lean` | 52 public theorems (34+ properties, 4 end-to-end theorems, 3 counterexamples, 3 witnesses) & `#print axioms` | 1,312 | 52 | 8 |
| `Trace.lean` | JSONL hex/domain decoders & deterministic `reduceJsonLine` | 491 | 0 | 45 |
| `Validator.lean` | Native CLI executable stepping `photonSTS.next` + concurrent & Merkle checks | 377 | 0 | 11 |
| **Total** | | **4,933** | **126** | **212** |

### Prioritized End-to-End Theorems (All Proved, Zero `sorry`)

1. **Theorem 1 — Pagination Completeness** (`theorem1_pagination_completeness_tags`, `theorem1_pagination_completeness_nullifiers`, `theorem1_pagination_completeness_encrypted_utxos`):
   For any `Reachable photonSTS s`, any `0 < limit`, and any query scope/filter:
   `collectAllPages posOf full limit none = full`, `listStrictlySorted txPosLt full = true`, and `(full.map posOf).Nodup`.
   *User-visible guarantee:* Walking `paginationToken` until `null` on a fixed snapshot returns every matching transaction in exact `(slot ASC, raw signature bytes ASC)` order with zero omissions and zero duplicates.
2. **Theorem 2 — Checkpoint Safety** (`theorem2_checkpoint_safety_tags`, `theorem2_checkpoint_safety_nullifiers`, `theorem2_checkpoint_safety_encrypted_utxos`):
   For any `Reachable photonSTS s₁` with `latestContext s₁.committed = some ctx₁`, any well-formed `AppendOnlyExtension s₁.committed cs₂`, and any `0 < limit`:
   `twoPhaseTagSync s₁.committed cs₂ tags rf limit ctx₁.slot = canonicalByTags cs₂ tags rf {}` (and identically for nullifiers and encrypted UTXOs).
   *User-visible guarantee:* Completing an uncapped scan and resuming with `filters.slot.gt = context.slot` under append-only ordered ingestion cannot silently miss any matching transaction.
3. **Theorem 3 — Ingestion Equivalence** (`theorem3_ingestion_equivalence`):
   For any `cs` and any two batch partitions `chunks₁`, `chunks₂` with `chunks₁.flatten = chunks₂.flatten`, if `chunks₁.foldlM ingestBatch cs = some cs₁` and `chunks₂.foldlM ingestBatch cs = some cs₂`, then `cs₁ = cs₂` and `observeAction` agrees on every query action.
   *User-visible guarantee:* Single-block live streaming, batched backfill, and arbitrary batch sizes yield observationally identical indexer state.
4. **Concurrent-Ingestion Pagination Safety** (`theorem_concurrent_ingestion_pagination_safety`):
   Under `AppendOnlyExtension s₁.committed cs₂`, if Page 1 runs on `s₁` returning a continuation token and new blocks arrive strictly above `ctx₁.slot` before Page 2..k run on `cs₂`, `concurrentSplitTagScan` still equals `canonicalByTags cs₂ tags rf {}`.
   *Distinction from fixed-snapshot:* Holds *only* under strictly ordered append-only ingestion; `prop35_out_of_order_ingestion_breaks_pagination` proves an explicit counterexample if an out-of-order block arrives below the token's slot.
5. **Theorem 4 — Snapshot Recovery Equivalence** (`theorem4_snapshot_recovery_equivalence`):
   `ingestBatch cs (prefix ++ suffix) = (ingestBatch cs (prefix.map trimBlockForSnapshot)).bind (fun m => ingestBatch m suffix)`.
   *User-visible guarantee:* Bootstrapping from a Photon filtered `BlockInfo` snapshot (with synced `tree_metadata`) and continuing live ingestion produces identical observable state to indexing from genesis.

### Complete Property Coverage Table (Properties 1–36 + M1–M6 + Witnesses)

| Group | Lean Theorem(s) in `Photon/Properties.lean` | Status |
| --- | --- | --- |
| **A. Ingestion (1–8)** | `prop01_indexed_tx_queryable`, `prop02_failed_tx_not_indexed`, `prop03_replay_idempotent`, `prop04_single_vs_batch_equivalent`, `prop05_aborted_batch_exposes_no_partial_state`, `prop06_slot_advance_atomic`, `prop07_event_order_preserved`, `prop08_empty_block_advances_context_no_fabrication` | **8/8 Proved** |
| **B. Query (9–18)** | `prop09_returned_satisfies_criteria`, `prop10_complete_matching_history`, `prop11_multi_tag_no_duplicate`, `prop12_shared_tag_multi_tx_discoverable`, `prop13_message_vs_output_tag_semantics`, `prop14_sibling_events_preserved`, `prop15_ring_filter_selection_and_visibility`, `prop16_signature_lookup_agrees_with_history`, `prop17_nullifier_lookup_exact`, `prop18_encrypted_utxos_exact_outputs` | **10/10 Proved** |
| **C. Pagination (19–28)** | `prop19_page_strictly_ordered`, `prop20_page_respects_limit`, `prop21_no_tx_split_across_pages`, `prop22_consecutive_pages_disjoint`, `theorem1_pagination_completeness_*` (Prop 23), `prop24_token_identifies_last_item`, `prop25_token_iff_more_matches`, `prop26_slot_filter_boundaries`, `prop27_noncanonical_tokens_rejected`, `prop28_pagination_makes_progress` | **10/10 Proved** |
| **D. Wallet Sync (29–35)** | `theorem2_checkpoint_safety_*` (Prop 29), `prop30_empty_result_safe_checkpoint_advance`, `prop31_capped_scan_cannot_cover_past_cap` *(counterexample)*, `prop32_checkpoint_does_not_cover_new_tags` *(counterexample)*, `prop33_min_context_slot_independent`, `prop34_no_silent_resume_below_first_indexed_slot`, `theorem_concurrent_ingestion_pagination_safety`, `prop35_out_of_order_ingestion_breaks_pagination` *(counterexample)* | **8/8 Proved** |
| **Phase 8 Merkle & Snapshot** | `propM1_state_and_nullifier_trees_separated`, `propM2_merkle_inclusion_proof_roundtrip`, `propM3_merkle_leaf_update_locality`, `propM4_slot_final_root_seq`, `propM5_indexed_nullifier_tree_soundness`, `propM6_nullifier_gap_fails_closed`, `theorem4_snapshot_recovery_equivalence` | **7/7 Proved** |
| **Controlled Spec Change** | `prop36_pause_tree_preserves_history` | **1/1 Proved** |
| **Nontrivial Witnesses** | `witness_end_to_end_sync`, `witness_batch_and_snapshot_equivalence`, `witness_indexed_nullifier_tree` | **3/3 Proved** |

### Axiom Audit (`#print axioms`)

Every audited theorem reports exclusively standard Lean 4 kernel axioms:
```text
[propext, Classical.choice, Quot.sound]
```
Zero `sorryAx`, zero `Lean.ofReduceBool`, zero `Lean.trustCompiler`, zero custom axioms.

---

## 6. Trace Reduction & Concurrent Snapshot Validation Design

Following Section 5 of *Lean Mean Tracing Machines*, `Photon/Trace.lean` implements a **deterministic reduction** (`reduceJsonLine`) mapping each JSONL event straight to a `photonSTS` action and an actual observation — no nondeterministic trace search:

- **Independent source events:** `synth.rs` builds both real Solana `BlockInfo` (with real `spr_event` self-CPI `EMIT_EVENT` inner instructions, `TransactIxData`, `CreateRingConfigData`, etc.) and `SourceBlockJson` in lockstep before invoking Photon.
- **No circularity:** `Validator.lean` computes `expected := observeAction state action` *strictly from the Lean model* before comparing `expected == actual`.
- **Concurrent read validation without hiding torn reads:**
  - When `overlap_commit = false` (real uncommitted DB transaction held open on another connection), ONLY the pre-commit snapshot `s.committed` is accepted.
  - When `overlap_commit = true` (reader task racing `txn.commit()` via `tokio::join!`), ONLY `observeAction s_before q` OR `observeAction s_after q` is accepted. Any torn mix (such as `context.slot = 4` paired with `events[0].slot = 5`, Defect D2) is rejected immediately.
- **Automatic delta-debugging minimizer (`harness/src/minimize.rs`):** Binary-searches the earliest failing prefix and greedily deletes redundant single lines and paired `(begin_batch, commit_batch)` lines while preserving the exact `(reason, expected)` divergence signature.

---

## 7. Coverage & Performance Measurements

### Pipeline Timing & Scale (Measured on Local VM)

| Metric | Measured Value |
| --- | --- |
| Cold Lean proof checking (`lake build Photon`) | **4.45 s** |
| Cold Lean validator exe (`lake build photon-validator`) | **3.45 s** (total cold: **7.90 s**) |
| Warm Lean check (`lake build`) | **0.17 s** |
| SQLite trace generation (20 fixtures + 10 fuzz seeds × 80 rounds) | **7.93 s** (1.37 s fixtures + 6.53 s fuzz) |
| SQLite Lean validation (30 traces, 1,344 transitions, 880 queries, 11 Merkle checks) | **0.40 s** |
| PostgreSQL 16 trace generation (20 fixtures + 5 fuzz seeds × 60 rounds) | **5.69 s** (2.31 s fixtures + 3.36 s fuzz) |
| PostgreSQL 16 Lean validation (25 traces, 618 transitions, 400 queries, 11 Merkle checks) | **0.20 s** |
| Total traces & transitions validated per `verify.sh` run | **55 traces, 1,962 transitions, 1,280 queries, 22 Merkle checks** |
| Seed reproducibility (seed `2026121701` run twice independently) | **100% byte-for-byte identical** (`cmp -s`) |
| 12 negative-control mutations (`harness mutations`) | **1.19 s** (12/12 detected) |
| Full `verify.sh` wall-clock time (warm build, SQLite + Postgres + mutations + regressions) | **19.1 s** |

### Rust Implementation Coverage (Real `llvm-cov` over Trace-Validated Runs)

Measured via `RUSTFLAGS="-C instrument-coverage"` + `llvm-cov report` executing only `photon-trace-harness` (`fixtures` + 5 fuzz seeds + `regressions`) on SQLite:

| Photon Module (`services/photon/src/`) | Region Cover | Function Cover | Line Cover |
| --- | ---: | ---: | ---: |
| `api/method/rings/get_shielded_transactions_by_signature.rs` | 88.73% | 100.00% | **100.00%** |
| `api/method/rings/get_shielded_transactions_by_tags.rs` | 93.38% | 100.00% | **99.29%** |
| `api/method/rings/get_encrypted_utxos_by_tags.rs` | 91.76% | 100.00% | **98.04%** |
| `api/method/rings/get_merkle_proofs.rs` | 85.88% | 75.00% | **91.67%** |
| `api/method/rings/get_non_inclusion_proofs.rs` | 87.04% | 83.33% | **90.14%** |
| `ingester/persist/persisted_state_tree.rs` | 89.22% | 68.42% | **89.39%** |
| `ingester/persist/ring_configs.rs` | 85.71% | 75.00% | **87.88%** |
| `ingester/parser/mod.rs` | 77.45% | 80.00% | **86.49%** |
| `ingester/parser/state_update/filter.rs` | 86.72% | 88.89% | **84.47%** |
| `ingester/mod.rs` | 77.40% | 90.91% | **84.27%** |
| `ingester/persist/leaf_node_proof.rs` | 85.71% | 65.22% | **83.87%** |
| `ingester/persist/rings_transactions.rs` | 86.54% | 50.00% | **79.92%** |
| `api/method/rings/common.rs` | 81.91% | 78.57% | **79.01%** |
| `ingester/persist/mod.rs` | 80.11% | 62.50% | **76.64%** |
| `ingester/parser/event_site.rs` | 83.16% | 77.78% | **75.90%** |
| `ingester/parser/ring_config_parser.rs` | 88.64% | 50.00% | **74.42%** |
| `ingester/persist/leaf_node.rs` | 80.23% | 50.00% | **72.27%** |
| `api/method/rings/get_nullifier_queue_elements.rs` | 74.67% | 50.00% | **68.09%** |
| `ingester/parser/rings_event_parser.rs` | 78.88% | 63.16% | **66.90%** |
| `ingester/indexer/mod.rs` | 63.75% | 50.00% | **62.07%** |
| `common/indexer_context.rs` | 60.49% | 50.00% | **55.74%** |
| `api/mod.rs` *(PG isolation branch exercised in PG run)* | 33.33% | 100.00% | **50.00%** |
| `snapshot/mod.rs` *(includes unmodeled R2/S3/GCS adapters)* | 38.03% | 37.89% | **39.66%** |
| **Core 22 modules (excluding `snapshot/mod.rs` cloud adapters)** | — | — | **81.62%** |
| **All 23 target modules** | **74.60%** | **64.36%** | **73.43%** |

### SQLite vs PostgreSQL 16 Differences Observed

1. **Snapshot isolation mechanism:** PostgreSQL enforces `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ` inside `api/mod.rs` (disabled if `PHOTON_SKIP_ISOLATION_LEVEL` is set); SQLite relies on WAL deferred read marks. Both backends passed all 20 deterministic scenarios (including concurrent uncommitted reads and racing commits) and all randomized fuzz runs identically.
2. **Concurrent torn-read window (Defect D2):** Under identical 80-round `tokio::join!` probes of `get_shielded_transactions_by_signature`, SQLite triggered the torn read (`slot=5 > context.slot=4`) reproducibly within 4 rounds (sub-millisecond local WAL commit timing), while PostgreSQL's TCP connection round-trip shifted scheduling so the race did not hit within 80 rounds — though the code path in `get_shielded_transactions_by_signature.rs` is equally non-atomic on PostgreSQL!
3. **Batch-internal duplicate upsert behavior (architectural note):** In `persist_rings_transactions`, `rings_transaction_payloads` and `rings_output_payloads` use `ON CONFLICT DO UPDATE`. Replaying an already-committed block in a *subsequent* `index_block_batch` call succeeds identically on SQLite and PostgreSQL. However, passing duplicate signatures *within the same* `index_block_batch` call would fail on PostgreSQL (`ON CONFLICT DO UPDATE command cannot affect row a second time`) while silently overwriting on SQLite.

---

## 8. Mutation Testing Results (Phase 7 Positive Controls)

We performed **two** complementary evaluations:
1. **Real Rust source-code mutations** injected one at a time into `services/photon/src/` inside an isolated temporary git worktree, comparing Photon's existing test suite (`cargo nextest run -p photon-indexer`) against our Lean trace validator.
2. **Fast CI negative controls** (`photon-trace-harness mutations --validator ...`) exercising all 12 faults in 1.19 s during every `verify.sh` run.

### Empirical Comparison: Existing Tests vs Lean Trace Validation (Real Source Mutations)

| ID | Real Rust Source Mutation (`services/photon/src/`) | Existing Tests | Trace Validator (Initial) | Trace Validator (After `s18`) | Category |
| --- | --- | :---: | :---: | :---: | --- |
| **M01** | `common.rs`: `(slot, signature) >= (...)` instead of `>` | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M02** | `get_shielded_transactions_by_tags.rs`: sort signatures by base58 string instead of raw bytes | **SURVIVED** | CAUGHT | **CAUGHT** | **Trace Validation Only** |
| **M03** | `common.rs`: `truncate_transactions` counts every event row against `limit` | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M04** | `get_shielded_transactions_by_tags.rs`: drop last sibling event on multi-event tx | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M05** | `get_encrypted_utxos_by_tags.rs`: keep only first matching output per tag | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M06** | `get_shielded_transactions_by_tags.rs`: omit `UNION ... rings_messages` branch | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M07** | `get_shielded_transactions_by_tags.rs`: `ring_filter_sql` returns empty string | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M08** | `ingester/mod.rs`: commit `index_block_metadatas` in separate DB tx before `persist_state_update` | **SURVIVED** | **SURVIVED** | **CAUGHT** | **Trace Validation Only** *(after closing scenario gap)* |
| **M09** | `common.rs`: omit `<` and `<=` upper slot bounds in `page_sql_conditions` | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M10** | `rings_transactions.rs`: drop final `RingsTransactionUpdate` in multi-tx batch | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **M11** | `get_shielded_transactions_by_tags.rs`: drop `DISTINCT` in `selected` CTE | **SURVIVED** | CAUGHT | **CAUGHT** | **Trace Validation Only** |
| **M12** | `common.rs`: `require_context` ignores `minContextSlot` / `context_floor` | CAUGHT | CAUGHT | **CAUGHT** | Both |
| **Total** | **12 real source mutations** | **9 / 12 (75%)** | **11 / 12 (92%)** | **12 / 12 (100%)** | **+3 caught beyond existing tests** |

### Surviving-Mutation Root-Cause Analysis (M08)

On the first pass, `M08` survived both existing tests and our initial 19 fixtures. Diagnosis:
- **Not a model or validator gap:** Negative control M08 in `mutations.rs` proved the Lean validator immediately flags `context.slot = 20` without slot 20's rows.
- **Scenario gap:** Scenario `s11` used `begin_uncommitted_batch` (testing read isolation of a single transaction) rather than inducing a real persistence failure *inside* `index_block_batch` after `index_block_metadatas`.
- **Closure:** Adding scenario `s18_index_block_batch_atomic_rollback` — which calls the real `index_block_batch` with a second block colliding on `(output_tree, leaf_index)` inside `persist_rings_transactions` — closed the gap immediately: under `M08`, `blocks` stayed committed at slot 20 while the transaction rows rolled back, and `photon-validator` caught the divergence on line 3 (`expected: context.slot = 10`, `actual: context.slot = 20`).

---

## 9. Discovered Discrepancies, Classification & Minimal Counterexamples

Production code in `services/photon/` was **intentionally left unchanged**. Every discrepancy is preserved as a minimized reproducible regression trace in `verification/photon/traces/regressions/`.

### Discrepancy D1 — `getShieldedTransactionsBySignature` silently drops `ring_config` and `ring_program_id`
- **Classification:** **Implementation defect**
- **Location:** `services/photon/src/api/method/rings/get_shielded_transactions_by_signature.rs` lines 45–58
- **Property violated:** Property 16 (*Signature lookup agrees with history lookup for the same transaction under equivalent filters*).
- **Root cause:** `fetch_rings_transactions_by_signature` selects into `MatchedRingsTxRow`, which contains `ring_config: Option<Vec<u8>>` and `ring_program_id: Option<Vec<u8>>`, but the SQL `SELECT` omits both columns and omits `LEFT JOIN ring_configs rc ON rc.ring_config = pt.ring_config`. SeaORM's `FromQueryResult` silently populates missing `Option` fields with `None`. Existing tests only exercised default-ring (`ring_config = None`) transactions on this endpoint.
- **Minimal counterexample:** `verification/photon/traces/regressions/sqlite_reg01_sig_lookup_drops_ring_fields.min.jsonl` (**3 lines**: `init`, `index_block` with registered ring A + `RING_TRANSACT`, `query_by_signature`). Validator reports `expected: ringConfig := some [...], ringProgramId := some [...]`, `actual: ringConfig := none, ringProgramId := none`.
- **Proposed fix (separate PR):** Add `pt.ring_config, rc.program_id AS ring_program_id` and `LEFT JOIN ring_configs rc ON rc.ring_config = pt.ring_config` to `fetch_rings_transactions_by_signature` and add a ring-transaction parity test.

### Discrepancy D2 — Non-atomic context read in `getShieldedTransactionsBySignature` (and proof/queue endpoints)
- **Classification:** **Implementation defect**
- **Location:**
  - `services/photon/src/api/method/rings/get_shielded_transactions_by_signature.rs` lines 20–23
  - `services/photon/src/api/method/rings/get_merkle_proofs.rs` lines 23–25
  - `services/photon/src/api/method/rings/get_non_inclusion_proofs.rs` lines 28–30
  - `services/photon/src/api/method/rings/get_nullifier_queue_elements.rs` lines 24–26
- **Property violated:** Snapshot consistency (`∀ ev ∈ response, ev.slot ≤ response.context.slot` and `context` matches the snapshot read inside `tx`).
- **Root cause:** All four handlers call `extract_context(conn)` (and `newest_unpaused_tree_id(conn)`) *before* `conn.begin().await?` and `set_transaction_isolation_if_needed(&tx)`. By contrast, `get_shielded_transactions_by_tags` and `get_encrypted_utxos_by_tags` correctly read `extract_context(&tx)` *inside* the `REPEATABLE READ` transaction.
- **Minimal counterexample (empirically captured live!):** `verification/photon/traces/regressions/sqlite_reg03_sig_lookup_non_atomic_context.min.jsonl` (**auto-minimized from 11 lines to 5 lines**): `init` → commit slot 4 → `begin_batch [slot 5]` → concurrent `query_by_signature` racing `commit`. Observed torn response: `context: { slot: 4, blockTime: 40 }` paired with `events: [{ slot: 5, ... }]`.
- **Proposed fix (separate PR):** Move `extract_context(&tx)` and `newest_unpaused_tree_id(&tx)` *after* `conn.begin().await?` and `set_transaction_isolation_if_needed(&tx)` in all four handlers.

### Discrepancy D3 — `filters: { slot: { gte: 0 } }` bypasses `ensure_resume_indexed` on nonzero-start indexers
- **Classification:** **Implementation defect / Specification ambiguity**
- **Location:** `services/photon/src/api/method/rings/common.rs` lines 352–357 (`ensure_resume_indexed`) and `docs/spec.md` line 2804
- **Property violated:** Property 34 (*A reader cannot silently resume from required history that the indexer does not possess*).
- **Root cause:** `SlotFilter::floor()` (`sdk-libs/indexer-api/src/lib.rs:484`) computes the newest slot *strictly below* the range (`gte.and_then(|b| b.checked_sub(1))`), which is correct for `context_floor()` (freshness: no slot lies below 0). However, `ensure_resume_indexed` reused `floor().map(|f| f + 1)` to compute `needed`, collapsing `gte: Some(0)` into `None` (same as an unbounded scan). Consequently, against an indexer starting at slot 50, `gte: 1` is rejected (`history_precedes_indexed`) while `gte: 0` silently returns only slots `≥ 50`. Similarly, an upper-bound-only filter (`lt: 5` on `first_block = 50`) returns an empty page without error because `needed = None`.
- **Minimal counterexample:** `verification/photon/traces/regressions/sqlite_reg02_gte_zero_bypasses_first_slot_guard.min.jsonl` (**3 lines**: `init`, `index_block` at slot 50, `query_by_tags` with `gte: 0`).
- **Proposed fix (separate PR):** Either compute `needed = token.slot.max(slot.gt.map(|g| g.saturating_add(1))).max(slot.gte)` in `ensure_resume_indexed` (rejecting explicit `gte: 0` when `first_block > 0`), or explicitly document in `docs/spec.md` that `gte: 0` is treated identically to an unbounded initial scan (and document that upper-bound-only `lt`/`lte` filters do not assert coverage below `first_block`).

### Additional Formal Counterexamples & Intentional Abstractions

| Item | Classification | Evidence |
| --- | --- | --- |
| Capped scan (`lte: 5`) resumed from `context.slot = 10` skips slot 10 | **Specification boundary (proved)** | `prop31_capped_scan_cannot_cover_past_cap` |
| Checkpoint for `[tagA]` resumed for `[tagA, tagB]` skips historical `tagB` | **Specification boundary (proved)** | `prop32_checkpoint_does_not_cover_new_tags` |
| Out-of-order block arriving below Page 1's token skips tx | **Environmental assumption violation (proved)** | `prop35_out_of_order_ingestion_breaks_pagination` |
| Snapshot recovery without synced `tree_metadata` drops Rings txs | **Environmental assumption** | `filter_by_known_trees` drops unknown trees; `main.rs` calls `sync_tree_metadata` before snapshot load |
| Historical UTXO roots not stored in `state_trees` | **Intentional abstraction / architecture** | `state_trees` keeps only slot-final current root per `(tree, tree_kind, node_idx)`; on-chain root-history ring indices are resolved via `RootIndexCache` |
| `PHOTON_SKIP_ISOLATION_LEVEL` env var disables PG `REPEATABLE READ` | **Environmental assumption** | Must remain unset in production and verification runs |

---

## 10. Controlled Specification Change & Proof Repair Exercise (Phase 9)

To evaluate ongoing maintenance cost (mirroring Section 6.1 of the paper), we implemented a realistic protocol evolution directly motivated by the `TODO(different pr)` in `services/photon/src/common/indexer_context.rs:63` (*"Index `create_tree` and `pause_tree` as they land"*):

1. **Change applied:** Added `Action.pauseTree (pubkey : Pubkey) (paused : Bool)` in `Photon/Model.lean` and its transition rule in `Photon/Ingestion.lean`.
2. **Exact breakage diagnosed by Lean (`lake build`, 5.4 s):**
   - `Photon/Proofs.lean:388` (`reachable_committedStateWF`: missing `pauseTree` case)
   - `Photon/Proofs.lean:556` (`reachable_uniqueSigs`: missing `pauseTree` case)
   - `Photon/Validator.lean:91` (`describeAction`: missing `pauseTree` case)
   - **Zero** downstream query, pagination, checkpoint, Merkle, or snapshot theorems broke!
3. **Repair effort:** **11 lines** of repair (`5` lines × 2 in `Proofs.lean`, `1` line in `Validator.lean`) plus a new **55-line** theorem `prop36_pause_tree_preserves_history` proving pausing/unpausing a tree preserves all canonical history queries.
4. **Re-verification time:** **1.54 s** (`lake build`), zero warnings, standard axioms only.
5. **Estimated maintenance cost:** Because reachability invariants cleanly factor action induction away from query/pagination/checkpoint proofs, incremental action additions require ~5–15 lines of proof repair and re-check in < 5 s. Major schema or pagination-order changes would require updating `History.lean`/`Pagination.lean` and re-proving the relevant sorting/slicing lemmas (~1–3 hours of agent-assisted repair).

---

## 11. Recommended CI Integration & Prioritized Roadmap

### Recommended CI Integration

Add a single hermetic CI job (no Solana RPC, no prover, no cloud credentials, ~20–30 s warm):

```yaml
photon-formal-verification:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - name: Install Lean (elan) & cache .lake
      # Cache ~/.elan and verification/photon/lean/.lake keyed by lean-toolchain + lakefile.toml
    - name: Run Photon formal verification & trace validation
      run: ./verification/photon/scripts/verify.sh
```

Note: `services/photon/Cargo.toml` was not modified and production binaries (`photon`, `photon-migration`, `photon-openapi`, `photon-snapshotter`, `photon-snapshot-loader`) carry zero verification dependencies.

### Prioritized Verification Roadmap

1. **Immediate (fixes for D1–D3):** Fix `get_shielded_transactions_by_signature` missing ring columns (D1), move `extract_context` inside `conn.begin()` in all 4 endpoints (D2), and clarify/fix `gte: 0` lower-boundary enforcement (D3); flip the 3 committed regression traces into passing conformance fixtures.
2. **Next (Nullifier batch reconstruction end-to-end trace validation):** Extend `synth.rs` to generate real on-chain `NullifierTreeUpdateEvent` + `BATCH_UPDATE_NULLIFIER_TREE` instructions (using `spr_tree::TreeAccount` to compute exact expected Poseidon roots) and trace-validate `persist_nullifier_tree_batch_updates` cascades, gap rejections, and drifted-sequence repair against `Photon/Merkle.lean`.
3. **Medium-term (`BlockAssembler` & gRPC fallback model):** Formalize `BlockAssembler` (`services/photon/src/ingester/fetchers/poller.rs`) as a Lean STS proving that under arbitrary out-of-order RPC responses and spurious skipped-slot reports, emitted batches satisfy the `AppendOnlyExtension` ordered-delivery assumption required by Theorem 2.
4. **Long-term (`UtxoScan` wallet client + Photon end-to-end composition):** Compose `sdk-libs/client/src/scan.rs` multi-round tag + nullifier fixed-point scanning with `photonSTS` to prove end-to-end wallet balance conservation across confidential transfers, proofless deposits, and merges.

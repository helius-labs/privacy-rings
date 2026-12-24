# Baseline Inventory & Review Closure (`c1ed4b258`)

Reference head before cleanup: [`c1ed4b258`](https://github.com/helius-labs/privacy-rings/tree/c1ed4b258d6884c9c29c0ea133ec862cc66fecae/verification/photon)
Reference CI baseline: [Run 50066139692 / Job 154349264523](https://github.com/helius-labs/privacy-rings/actions/runs/50066139692/job/154349264523)

## Coverage Delta vs `c1ed4b258` Baseline

| Metric | `c1ed4b258` CI Baseline | Current Revision | Explanation |
|---|---|---|---|
| Audited Lean theorems | 14 of 52 (`#print axioms`) | **434 total (`57` required guarantees, `223` zero-axiom)** via `Lean.collectAxioms` | Replaced 14-line `#print axioms` with exhaustive metaprogramming audit (`Photon/Audit.lean`) |
| Conformance scenarios per backend | 20 | **23** | Retained all 20; replaced single S17 interrupted trace with clean empty-DB + prefix-1 + prefix-2 restores (+2); added S19 real nullifier tree batches & cascades (+1) |
| Seeded fuzz traces | 10 SQLite (80r) + 5 PG (60r) | **10 SQLite (80r) + 5 PG (60r)** | Retained exact seeds (`2026121701..10`); upgraded to follow multi-page nullifiers & UTXOs and preserve checkpoint scope |
| Total validated traces | 55 (30 SQLite + 25 PG) | **61 (33 SQLite + 28 PG)** | +3 scenarios per backend |
| Total steps (SQLite / PG) | 1,364 / 638 (2,002 total) | **1,935 / 799 (2,734 total)** | Multi-page nullifier/UTXO pagination, multi-event `DISTINCT` query, scope-preserving checkpoint fresh scans, clean+interrupted snapshots, S18 failed write, S19 nullifier batches & cascades |
| Query checks (SQLite + PG) | 1,304 | **2,021** (1,451 + 570) | Expanded ring, signature, nullifier, UTXO, and checkpoint queries |
| Merkle / queue checks (SQLite + PG) | 38 | **60** (30 + 30) | Independent Poseidon state + nullifier proofs, duplicate hash checks, typed error matrix |
| Trace negative controls | 12 (`M01`–`M12`) | **20 (`M01`–`M20`)** | Aligned M09 & M11 with source mutations; added M13–M20 (state root/path/`root_index`/`root_seq`, non-inclusion index/root, snapshot ring reg, abort-after-post-commit-read) |
| Tracked generated fixtures | 40 files | **0** (generated to temp dir; CI uploads failures as artifacts) | Removed generated fixtures from git diff; retained 4 hand-reviewed regression/contract pins |

## Production Discrepancies (D1–D3) Provenance & Resolution

| ID | Original Provenance (`c1ed4b258`) | Decision & Fix | Live Test | Archived Validator Pin |
|---|---|---|---|---|
| **D1** | `sqlite_reg01_sig_lookup_drops_ring_fields.min.jsonl` | **Fixed** (`fix(photon): include ring_config and ring_program_id in signature lookup (D1)`) | `signature_lookup_matches_history_ring_attribution` + `s06` | `sqlite_reg01` fails at `line=3 step=2 op=query_by_signature field=events[].transaction.ring_config` |
| **D2** | `sqlite_reg03_sig_lookup_non_atomic_context.min.jsonl` | **Fixed** (`fix(photon): read context inside repeatable-read transaction across rings handlers (D2)`) across all 4 handlers | 4 deterministic SQLite WAL interleaving tests (`snapshot_isolation_interleaving::*`) + `s11` | `sqlite_reg03` fails at `line=5 step=4 op=concurrent_query_by_signature field=context` |
| **D3** | `sqlite_reg02_gte_zero_bypasses_first_slot_guard.min.jsonl` | **Contract confirmed** against `docs/spec.md:2803-2806` & `SlotFilter::floor()` (`gte=0` ≡ omitted lower bound; `gte=1`/`gt=0`/token `< first` rejected). Model aligned (`History.lean::resumeRequiredSlot`). | `nonzero_start_history_guard_contract_for_bounds_and_tokens` + `s15` | `sqlite_reg02` pinned PASS; `sqlite_reg02b` (`gte=1`) fails at `line=3 step=2 op=query_by_tags field=result_status` |

## Scenario Inventory (`c1ed4b258` -> Current)

| Baseline ID (`c1ed4b258`) | Status | Current Location & Notes |
|---|---|---|
| `s01_empty_history` | **retained** | `scenarios/core.rs` |
| `s02_empty_blocks_and_skipped_slots` | **retained** | `scenarios/core.rs` |
| `s03_same_slot_sig_order_and_base58` | **retained** | `scenarios/core.rs` |
| `s04_multi_event_tx_and_siblings` | **retained** | `scenarios/core.rs` |
| `s05_repeated_and_multi_tags_and_messages` | **retained** | `scenarios/core.rs` |
| `s06_multi_ring_and_visibility` | **retained (strengthened)** | `scenarios/history.rs` — adds tag-only-in-other-ring exclusion & live D1 checks |
| `s07_failed_txs_and_noise` | **retained** | `scenarios/core.rs` |
| `s08_duplicate_replay_and_retries` | **retained** | `scenarios/ingestion.rs` |
| `s09_batch_partition_single`, `s09_batch_partition_grouped` | **retained** | `scenarios/ingestion.rs` |
| `s10_abort_and_restart_after_commit` | **retained** | `scenarios/ingestion.rs` |
| `s11_concurrent_reads_during_ingestion` | **retained (strengthened)** | `scenarios/ingestion.rs` — adds live D2 concurrent signature lookup & commit-consistent check |
| `s12_pagination_edges_and_invalid_tokens` | **retained (strengthened)** | `scenarios/core.rs` — raw wire tokens incl. 47-byte 64×`'2'` & valid round-trip |
| `s13_concurrent_ingestion_between_pages` | **retained** | `scenarios/checkpoints.rs` |
| `s14_wallet_sync_checkpoints_and_min_ctx` | **retained (strengthened)** | `scenarios/checkpoints.rs` — scope-preserving fresh comparison, `pause_tree`, `set_tree_meta` upsert |
| `s15_nullifiers_multi_tree_and_resume` | **retained (strengthened)** | `scenarios/history.rs` — multi-page nullifier & UTXO pagination, same-scope resume, D3 bounds |
| `s16_merkle_proofs_and_nullifier_queue` | **replaced** | Split into `s16_state_merkle_proofs_and_root_history` (`scenarios/state_proofs.rs`, independent Poseidon + dense `root_index` + duplicate hash rejection) and `s19_nullifier_tree_batches_and_cascades` (`scenarios/nullifier_proofs.rs`, real nullifier batch updates & cascades) |
| `s17_snapshot_live_baseline` | **retained** | `scenarios/snapshots.rs` |
| `s17_snapshot_restore_interrupted_and_suffix` | **replaced** | Replaced by 3 distinct scenarios (`s17_snapshot_clean_restore_and_suffix`, `s17_snapshot_restore_interrupted_p1_and_suffix`, `s17_snapshot_restore_interrupted_p2_and_suffix`) so ring registrations cannot be masked by pre-seeded DB state |
| `s18_index_block_batch_atomic_rollback` | **retained (strengthened)** | `scenarios/ingestion.rs` — explicitly records failed `index_block` (`ok: false`) in trace |

## Public Theorem Inventory (`c1ed4b258` -> Current)

All 52 public theorems from `c1ed4b258` `Properties.lean` are **retained** (moved
into subject-matched modules with zero coverage loss) and 5 new public theorems
were added (`57` required guarantees total, all verified by `Photon/Audit.lean`):

- `Photon.PaginationProofs`: `theorem1_pagination_completeness_{tags,nullifiers,encrypted_utxos}` (strengthened to invoke `evalQuery*`), `prop19`–`prop22`, `prop24`–`prop28` (strengthened with 64×`'2'` Base58 47-byte rejection).
- `Photon.CheckpointProofs`: `theorem2_checkpoint_safety_{tags,nullifiers,encrypted_utxos}` (strengthened to invoke `walletTwoPhase*Sync`), `theorem_concurrent_ingestion_pagination_safety` (via `walletConcurrentSplitTagScan`), `prop30`–`prop35`.
- `Photon.HistoryProofs`: `prop09`–`prop18` (strengthened `prop15` ring non-selection, `prop16` tag + nullifier history, `prop18` full `↔` exact outputs).
- `Photon.IngestionProofs`: `theorem3_ingestion_equivalence`, `theorem4_snapshot_recovery_equivalence`, **`theorem4b_interrupted_snapshot_recovery_equivalence`** (new), `prop01`–`prop08` (strengthened `prop06` biconditional context/block atomicity), `prop36_pause_tree_preserves_history`.
- `Photon.MerkleProofs`: `propM1`–`propM6` (strengthened `IndexedTreeWF` with `nextIndex` link integrity & `ExclusionWitness`), **`propM7_nullifier_cascade_equivalence`** (new multi-sequence cascade equivalence via `applyBatchEvent`).
- `Photon.Reachability`: **`reachable_committedStateWF`**, **`reachable_uniqueSigs`**, **`reachable_nullifierTreesWF`** (new: proves `IndexedTreeWF` for every ingested nullifier tree in every reachable state).
- `Photon.Properties`: `witness_end_to_end_sync`, `witness_batch_and_snapshot_equivalence`, `witness_indexed_nullifier_tree`.

## Closure of All 30 Review Findings

| # | Finding | Closure Evidence |
|---|---|---|
| 1 | Pagination completeness separate from evaluator | `Pagination.lean::collectPages*WithCtx` calls `evalQuery*` directly; `PaginationProofs.theorem1_*` proves completeness through it |
| 2 | Checkpoint safety bypasses validation/responses | `Checkpoint.lean::walletTwoPhase*Sync` & `CheckpointProofs.theorem2_*` execute full request-response loops and extract `lastCtx₁.slot` from Phase 1 |
| 3 | Circular malformed token validation | `History.lean::parsePaginationToken` independently decodes Base58 64-byte tokens; `runner.rs` preserves raw wire `raw_pagination_token` |
| 4 | Merkle proofs lack independent root | `ref_trees.rs::RefStateTree` builds independent 32-level Poseidon tree from source outputs; `Validator.lean` checks root, 32-element path, height, leaf index; `M13`/`M14` |
| 5 | Root-history indices unverified | `Merkle.lean::expectedStateRootHistoryIndex` (`% 500`) & `expectedNullifierRootHistoryIndex` (`% 100`) verified in `Validator.lean`; `s16`, `s19`, `M15`, `M16` |
| 6 | Non-inclusion proof validation weak | `Validator.lean` computes `ExclusionWitness` in Lean via `queryNonInclusionFull` and checks `low`/`high` values & indices, `low < leaf < high`, 40-element Poseidon path & root; `M17`, `M18` |
| 7 | Nullifier tree disconnected from ingestion | `Ingestion.lean::ingestBlock` runs `applyBlockNullifierBatches` (`reachable_nullifierTreesWF`); `synth.rs::SynthNullifierBatch` emits real `NullifierTreeUpdateEvent`; `s19` |
| 8 | Duplicate output hashes wrong semantics | `Validator.lean::resolveUniqueStateLeafIndices` rejects ambiguous hashes with `validationError`; tested in `s16` |
| 9 | Interrupted snapshot recovery unproved | Proved explicitly in `IngestionProofs.theorem4b_interrupted_snapshot_recovery_equivalence` + witness |
| 10 | Snapshot test masks lost ring registrations | `scenarios/snapshots.rs` adds clean empty-DB restore + prefix-1 & prefix-2 interrupted restores; `M19` |
| 11 | Ingestion equivalence precondition implicit | Documented valid-batch & PostgreSQL intra-batch uniqueness preconditions in `Ingestion.lean`, `IngestionProofs.lean`, and `README.md` |
| 12 | Property 6 lacks advertised atomicity | Strengthened `IngestionProofs.prop06_slot_advance_atomic` with biconditional `latestContext ↔ getLast?` and full projected block persistence |
| 13 | Property 15 omits ring non-selection | Strengthened `HistoryProofs.prop15_ring_filter_selection_and_visibility` + live `s06` test |
| 14 | Property 16 omits nullifier history | Strengthened `HistoryProofs.prop16_signature_lookup_agrees_with_history` covering BOTH `canonicalByTags` and `canonicalByNullifiers` + `s15` |
| 15 | Property 18 only proves partial soundness | Strengthened `HistoryProofs.prop18_encrypted_utxos_exact_outputs` to full `↔` soundness, completeness, and ring filtering |
| 16 | `IndexedTreeWF` omits `nextIndex` integrity | Strengthened `Merkle.lean::IndexedTreeWF` with sentinel `(0,0)`, exact index coverage `0..nextLeaf-1`, and full `nextIndex` link integrity + `walkValues` witness |
| 17 | Cascade equivalence overstated | Proved true multi-sequence `MerkleProofs.propM7_nullifier_cascade_equivalence` via `applyBatchEvent` (`linksEq` + `rootSeq`) + live cascade in `s19` |
| 18 | Failed ingestion omitted from S18 trace | `runner.rs::index_block_expect_err` records failed `index_block` (`ok: false`) in `s18`; `Ingestion.lean` enforces unique `(outputTree, leafIndex)` |
| 19 | Proof errors collapsed to boolean | `Trace.lean` & `Validator.lean` decode and verify exact typed `QueryError` variants across all proof & queue endpoints |
| 20 | Concurrent reads accept inconsistent abort | `Validator.lean` tracks `pendingCommitRequired` and rejects `abort_batch`, failed `commit_batch`, or EOF; `M20` |
| 21 | Axiom audit incomplete & fails open | `Photon/Audit.lean` uses `Lean.collectAxioms` across all 434 `Photon.*` theorems (incl. zero-axiom) with allowlist & required-theorem list |
| 22 | CI can silently lose coverage | `manifest.rs` + `harness validate`/`mutations`/`check-regressions` fail closed on missing/duplicate/init-only traces or zero queries/mutations |
| 23 | PG schema creation can drop other runs' schemas | `db.rs` uses 128-bit random suffixes, plain `CREATE SCHEMA` (no `DROP`), ownership tracking, RAII `Drop`, and dual-harness test in `verify.sh` |
| 24 | Minimizer accepts crashes & `/usr/bin/false` | `minimize.rs` uses `validator_client.rs` requiring exit 1 + JSON `kind == "divergence"`; unit-tested against `/usr/bin/false` |
| 25 | Nullifier & UTXO pagination never followed | Multi-page pagination with exact-full & same-slot boundaries added in `s15` and `fuzz.rs` |
| 26 | Checkpoint fuzzing changes query scope | `fuzz.rs::SavedTagCheckpoint` stores `(slot, tags, ring_program_id, phase1_sigs)` and asserts `phase1 ++ phase2 == fresh_full_scan`; fixed `s15` |
| 27 | Trace hides missing/mismatched `event_index` | `ShieldedEventView.eventIndex : Option Nat` preserved; signature lookup checks wrapper & nested `event_index` separately |
| 28 | Trace decoder tolerates missing fields & bad lengths | `Trace.lean` enforces `schema_version == 1`, required arrays/booleans, exact 32-byte hashes/pubkeys & 64-byte signatures |
| 29 | Source mutation experiment not reproducible | Aligned M09 & M11; committed runnable `scripts/source-mutations.py` & live results in `EXPERIMENTS.md` |
| 30 | Report measurements stale | Replaced bloated `REPORT.md` with concise `README.md`, `BASELINE_INVENTORY.md`, and revision-tagged `EXPERIMENTS.md`; `verify.sh` prints live metrics |

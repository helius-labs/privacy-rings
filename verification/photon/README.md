# Photon Formal Verification & Trace Validation

Machine-checked Lean 4 specification (`verification/photon/lean/`) and isolated
Rust trace harness (`verification/photon/harness/`) verifying unmodified
`photon-indexer` against real SQLite WAL and PostgreSQL databases.

## Prerequisites & Offline Execution

| Dependency | Version / Source | Notes |
|---|---|---|
| Rust + Cargo | Workspace `rust-toolchain.toml` | Workspace crates & vendor/cache must be fetched once before offline runs |
| Lean 4 + Lake | `leanprover/lean4:v4.37.0` (`lean/lean-toolchain`) | Zero external Lean packages; cold machines download the Lean toolchain once via `elan` |
| Python 3 | Standard library only | Used by `verify.sh` and `source-mutations.py` |
| PostgreSQL 16 (optional locally, required in `--ci`) | Local `initdb`/`pg_ctl` or `--pg-url` | Local runs auto-start a temp instance on an ephemeral port when binaries exist |

A **cold machine** requires downloading Rust crate dependencies and the Lean
`v4.37.0` toolchain once. A **warm rerun** (`verify.sh`) executes completely
offline with no Solana RPC, no cloud credentials, and no edits to tracked files.

## Commands

```bash
# Full local verification (Lean proofs + axiom audit + SQLite + local Postgres + 20 mutations + regressions)
./verification/photon/scripts/verify.sh

# CI mode (requires PostgreSQL, saves failing traces on error)
./verification/photon/scripts/verify.sh --ci --pg-url "$DATABASE_URL" --fail-artifacts /tmp/photon-lean-artifacts

# Explicitly materialize generated fixture traces (normally kept in temp dirs)
./verification/photon/scripts/verify.sh --update-fixtures

# Run isolated real Rust source-code mutation experiment in a temporary git worktree
python3 verification/photon/scripts/source-mutations.py

# Minimize a failing trace while preserving its exact structured divergence
target/debug/photon-trace-harness minimize \
  --validator verification/photon/lean/.lake/build/bin/photon-validator \
  --input <failing.jsonl> --output <minimized.min.jsonl>
```

## Assumptions & Unsupported Cases

- **Batch ingestion validity (Theorem 3):** `ingestBatch` models valid ordered
  block streams with distinct strictly increasing slots, unique signatures
  across slots, and unique `(output_tree, leaf_index)` outputs. Intra-batch
  duplicate rows where PostgreSQL `ON CONFLICT DO UPDATE` rejects duplicate keys
  within one `INSERT` statement are outside the valid-batch precondition.
- **Hash abstraction vs concrete Poseidon:** Lean proofs (`MerkleProofs.lean`)
  are parametric over any binary combine function `combine : α → α → α`. Concrete
  BN254 Poseidon root and path checking is performed by comparing Photon's proof
  outputs against independent synthetic Poseidon trees (`harness/src/ref_trees.rs`)
  constructed exclusively from source events—never from Photon's database.
- **Concurrency scheduling (`s11`):** `s11_concurrent_reads_during_ingestion`
  races real database transactions and may legitimately observe either the
  pre-commit or post-commit snapshot. Lean enforces commit-consistent
  concurrency (`pendingCommitRequired` rejects `abort_batch` or EOF after any
  post-commit observation). All other conformance scenarios and fuzz seeds are
  deterministic.
- **D3 nonzero-start history guard:** Per `docs/spec.md` ("a token needs the
  rest of its own slot, a `gt` or `gte` bound the slots after its floor"), an
  omitted lower bound and `gte = 0` both have `floor() == None` and succeed as
  initial full scans on a nonzero-start index, while `gte = 1`, `gt = 0`, and
  any token below the first indexed slot are rejected.
- **Generated fixtures:** Generated conformance traces write to temporary
  directories during verification (failing traces are uploaded as CI artifacts).
  Only the hand-reviewed minimized regression/contract pins under
  `traces/regressions/` are tracked in git.

## Guarantees Matrix (Proof -> Live Scenario -> Negative Control)

| Area | What Lean Proves | Live Scenarios | Negative Controls |
|---|---|---|---|
| **Core: Tag pagination & ordering** | `PaginationProofs.theorem1_pagination_completeness_tags` (coupled directly to `evalQueryByTags`), `prop19`–`prop28`, independent canonical Base58 64-byte `parsePaginationToken` | `s01`–`s05`, `s07`, `s12` + fuzz | `M01`–`M05`, `M09`, `M11` |
| **A. History & rings** | `HistoryProofs.prop09`–`prop18` (ring non-selection, sig lookup = tag & nullifier history, exact `↔` encrypted UTXOs), `theorem1_pagination_completeness_{nullifiers,encrypted_utxos}` | `s06` (live D1), `s15` (multi-page nullifiers & UTXOs) + fuzz | `M06`–`M08`, `sqlite_reg01`, `sqlite_reg02b` |
| **B. Wallet checkpoints** | `CheckpointProofs.theorem2_checkpoint_safety_{tags,nullifiers,encrypted_utxos}` (via `walletTwoPhase*Sync`), `theorem_concurrent_ingestion_pagination_safety`, `prop30`–`prop35` | `s13`, `s14` (same-scope sync, `pause_tree`, `minContextSlot`) + fuzz | `M12` |
| **C. Ingestion & concurrency** | `IngestionProofs.theorem3_ingestion_equivalence`, `prop01`–`prop08` (atomic context advancement), `prop36`, commit-consistent concurrency in `Validator.lean` | `s08`, `s09`, `s10`, `s11` (live D2), `s18` (failed write recorded `ok=false`) | `M10`, `M20`, `sqlite_reg03` |
| **D. Snapshot recovery** | `IngestionProofs.theorem4_snapshot_recovery_equivalence`, `theorem4b_interrupted_snapshot_recovery_equivalence` (partial prefix `p₁` + full replay + suffix) | `s17` live baseline, clean empty-DB restore, interrupted prefix-1 & prefix-2 restores | `M19` |
| **E. State Merkle proofs** | `MerkleProofs.propM1`–`propM4`, `expectedStateRootHistoryIndex` (`% 500`), duplicate output hash rejection in `Validator.lean` | `s16` (independent Poseidon roots/paths, sparse slots, same-slot overwrite, duplicate hash rejection, typed errors) | `M13`–`M16` |
| **F. Indexed nullifier trees** | `Reachability.reachable_nullifierTreesWF`, `MerkleProofs.propM5`–`propM7` (full `nextIndex` link integrity, `ExclusionWitness`, multi-sequence cascade equivalence via `applyBatchEvent`) | `s19` (real `NullifierTreeUpdateEvent` single batch, 2-batch cascade, replays, gap & root-mismatch rejections, 40-level Poseidon non-inclusion proofs, `pause_tree`) | `M17`, `M18` |
| **Axiom & CI soundness** | `Photon/Audit.lean` (`Lean.collectAxioms` across all `Photon.*` theorems, strict allowlist `{propext, Classical.choice, Quot.sound}`, fail-closed manifest & process error checks) | `verify.sh` + `cargo test -p photon-trace-harness` | Unit tests rejecting `/usr/bin/false` on `validator_client` & `minimize`; dual-harness Postgres schema test |

See [`BASELINE_INVENTORY.md`](BASELINE_INVENTORY.md) for the complete `c1ed4b258`
inventory and closure mapping of all 30 review findings, and
[`EXPERIMENTS.md`](EXPERIMENTS.md) for reproducible source-mutation results.

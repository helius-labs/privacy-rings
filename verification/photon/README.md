# Zolana Photon — Formal Verification & Continuous Trace Validation

An executable Lean 4 formal specification, machine-checked proof suite, and
deterministic trace validation pipeline for the Zolana Photon indexer
(`services/photon/`), applying the **Lean Mean Tracing Machines** methodology
(Howard et al., [arXiv:2612.24719v1](https://arxiv.org/html/2612.24719v1)).

See [`REPORT.md`](./REPORT.md) for the complete technical report, exact theorem
catalog, coverage/performance measurements, mutation testing results,
discovered implementation discrepancies, and CI roadmap.

## Directory Layout

```text
verification/photon/
  README.md                 -- This guide
  REPORT.md                 -- Full verification report & empirical findings
  lean/                     -- Isolated Lean 4.37.0 project (zero external deps)
    lean-toolchain          -- Pins leanprover/lean4:v4.37.0
    lakefile.toml           -- Builds library `Photon` + exe `photon-validator`
    Photon.lean             -- Root library entrypoint
    Photon/
      STS.lean              -- Labeled State Transition System & Reachable
      Model.lean            -- Opaque value types, raw-byte order, State/Action/Obs
      Ingestion.lean        -- Block/batch projection, idempotence, staging, photonSTS
      History.lean          -- SQL-independent query semantics & ring resolution
      Pagination.lean       -- Canonical page slicing, lookahead, token format
      Checkpoint.lean       -- Two-phase wallet sync & concurrent split-scan model
      Merkle.lean           -- Phase 8: hash-abstracted Merkle & indexed nullifier trees
      Proofs.lean           -- General inductive invariants & core proofs (zero sorry)
      Properties.lean       -- 52 public theorems, counterexamples, witnesses & axiom audit
      Trace.lean            -- JSONL parser & deterministic trace reduction
      Validator.lean        -- Native CLI validating traces via `photonSTS.next`
  harness/                  -- Isolated Rust crate (`photon-trace-harness`, publish=false)
    Cargo.toml
    src/
      main.rs               -- CLI: fixtures | fuzz | regressions | mutations | minimize
      db.rs                 -- Real isolated SQLite WAL & isolated local PostgreSQL 16
      synth.rs              -- Independent synthetic Solana BlockInfo + SourceBlock builder
      runner.rs             -- Executes real `photon-indexer` ingestion, snapshot & RPC API
      scenarios.rs          -- 20 deterministic scenarios (S01–S18) + 3 real regressions
      fuzz.rs               -- Seeded deterministic randomized stateful test generator
      mutations.rs          -- 12 isolated mutation positive controls
      minimize.rs           -- Automatic delta-debugging trace minimizer
      trace.rs              -- JSONL trace serializer
  traces/
    fixtures/               -- Committed deterministic SQLite & PostgreSQL traces
    regressions/            -- Committed minimal reproducible traces for discovered defects
  scripts/
    verify.sh               -- Single reproducible end-to-end verification command
```

## Quick Start

Run the full verification pipeline locally (completely offline; no Solana RPC,
no cloud credentials, no shared databases):

```bash
./verification/photon/scripts/verify.sh
```

What `verify.sh` does:

1. Verifies zero `sorry`, `admit`, or custom `axiom` declarations in Lean sources,
   builds `Photon` and `photon-validator`, and audits `#print axioms`.
2. Builds the isolated Rust trace harness (`photon-trace-harness`).
3. Generates and validates 20 deterministic SQLite fixtures + 10 seeded
   randomized SQLite fuzz traces (80 rounds each) and checks byte-for-byte seed
   reproducibility.
4. When local PostgreSQL (`initdb` / `pg_ctl`) is installed, initializes an
   ephemeral local PostgreSQL cluster on an unused loopback port, generates and
   validates 20 deterministic PostgreSQL fixtures + 5 seeded randomized
   PostgreSQL fuzz traces, and stops/removes the cluster on exit.
5. Runs all 12 mutation positive controls and verifies 12/12 detection.
6. Confirms that the committed minimized regression traces for discovered
   unmodified-Photon defects still trigger the expected divergences.

## Individual Commands

```bash
# Build and kernel-check Lean proofs + build native validator
cd verification/photon/lean && lake build

# Validate specific JSONL traces
verification/photon/lean/.lake/build/bin/photon-validator \
  verification/photon/traces/fixtures/sqlite_*.jsonl

# Minimize a failing trace
cargo run --offline -p photon-trace-harness -- minimize \
  --validator verification/photon/lean/.lake/build/bin/photon-validator \
  --input <failing.jsonl> \
  --output <minimal.jsonl>
```

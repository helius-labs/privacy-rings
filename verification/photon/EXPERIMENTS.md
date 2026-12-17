# Reproducible Verification & Source-Mutation Experiments

## Current Measurements (Revision `87160d5ff8d1`)

### End-to-End Verification (`./verification/photon/scripts/verify.sh`)

| Stage | Result |
|---|---|
| Lean 4 proof build (`lake build`) | 63/63 jobs PASS, zero `sorry`/`admit`/custom `axiom` |
| Transitive axiom audit (`photon-audit`) | **434** `Photon.*` theorems audited (**57** required guarantees, **223** zero-axiom), allowlist `[Classical.choice, Quot.sound, propext]` |
| Rust harness unit tests | 2/2 PASS (rejects `/usr/bin/false` on both `validator_client` and `minimize`) |
| SQLite WAL traces | **33** traces (23 scenarios + 10 fuzz × 80 rounds), **1,934** steps, **1,450** queries, **30** Merkle/queue checks; seed `2026121701` byte-reproducible |
| PostgreSQL 16 traces | **28** traces (23 scenarios + 5 fuzz × 60 rounds), **798** steps, **569** queries, **30** Merkle/queue checks; concurrent dual-harness schema isolation PASS, 0 leftover `pv_*` schemas |
| Isolated trace negative controls | **20/20** (`M01`–`M20`) PASS baseline before mutation and fail at exact expected `(op, field)` after mutation |
| Archived regression & contract pins | **4/4** verified (`sqlite_reg01`, `sqlite_reg02` contract pass, `sqlite_reg02b`, `sqlite_reg03`) |

### Real Rust Source-Code Mutation Experiment (`python3 verification/photon/scripts/source-mutations.py`)

Executed in an isolated temporary git worktree at `HEAD=87160d5ff8d1` against
both `cargo test --offline -p photon-indexer --lib api::method::rings` and
`photon-trace-harness fixtures` + `validate` (`photon-validator --json`):

| ID | Real Rust Source Mutation | Photon Rings Unit Tests | Lean 4 Trace Validation |
|---|---|---|---|
| `SM01` | Reverse same-slot signature tie-break (`ORDER BY signature DESC`) | MISSED | **CAUGHT (Lean validator)** |
| `SM02` | Select only matched event row (`event_index = 0`), dropping sibling events | CAUGHT | **CAUGHT (Lean validator)** |
| `SM03` | Suppress `pagination_token` on truncated non-final page | CAUGHT | **CAUGHT (Lean validator)** |
| `SM04` | Use `>=` instead of `>` in keyset pagination predicate | CAUGHT | **CAUGHT (Lean validator)** |
| `SM05` | Emit `pagination_token` even on final page | CAUGHT | **CAUGHT (Lean validator)** |
| `SM06` | Drop `result_ring` filter so wrong-ring sibling events leak | MISSED | **CAUGHT (Lean validator)** |
| `SM07` | Reintroduce D1: omit `ring_config`/`ring_program_id` in signature lookup | CAUGHT (new D1 test) | **CAUGHT (Lean validator)** |
| `SM08` | Drop `result_tags` filter so non-matching outputs leak in encrypted UTXOs | MISSED | **CAUGHT (Lean validator)** |
| `SM09` | Drop upper slot bounds (`lt`/`lte`) in `page_sql_conditions` | CAUGHT | **CAUGHT (Lean validator)** |
| `SM10` | Reintroduce D2: read context before `conn.begin()` in signature lookup | **CAUGHT (new deterministic D2 test)** | MISSED (unhooked single-shot race; captured trace `sqlite_reg03` caught by Lean validator) |
| `SM11` | Remove `DISTINCT` from `selected` CTE (multi-event tx duplicates) | MISSED | **CAUGHT (Lean validator)** |
| `SM12` | Disable `minContextSlot` freshness guard in `require_context` | CAUGHT | **CAUGHT (Lean validator)** |

**Summary (`HEAD=87160d5ff8d1`):**
- Photon rings unit tests caught **8/12** (missed `SM01`, `SM06`, `SM08`, `SM11`).
- Lean 4 trace validation (`photon-validator` directly) caught **11/12** (all **11/11** deterministic mutations, including all 4 missed by unit tests; `SM10` is a concurrency timing race caught deterministically by the `task_local!` SQLite WAL test in `services/photon/src/api/method/rings.rs` and on the archived torn-read trace `sqlite_reg03`).
- Combined (Photon rings unit tests + Lean trace validation): **12/12** caught.

To reproduce on any commit:

```bash
./verification/photon/scripts/verify.sh
python3 verification/photon/scripts/source-mutations.py
```

## Historical Baseline (`c1ed4b258`)

Recorded from [CI run 50066139692 / job 154349264523](https://github.com/helius-labs/privacy-rings/actions/runs/50066139692/job/154349264523)
prior to the review cleanup (replaced the former `REPORT.md`):

- 55 traces (30 SQLite + 25 PostgreSQL), 2,002 steps (1,364 SQLite + 638 PostgreSQL),
  1,304 queries, 38 proof/queue checks, 12 serialized trace mutations, 14 of 52
  public theorems audited via `#print axioms`.
- Discovered production discrepancies D1 (signature lookup dropped ring fields),
  D2 (context read outside transaction in 4 rings handlers), and D3 (`gte: 0`
  floor behavior on nonzero-start indexers, resolved against `docs/spec.md`).

#!/usr/bin/env bash
# Reproducible local & CI verification pipeline for Zolana Photon
# ("Lean Mean Tracing Machines" methodology, arXiv:2612.24719v1).
#
# Runs offline locally against isolated temporary SQLite and (when available)
# isolated local PostgreSQL instances, or in CI against a provided PostgreSQL
# service container via `--pg-url`. Requires no Solana RPC or cloud credentials.
#
# Usage:
#   verify.sh [--ci] [--pg-url <postgres-url>]

set -euo pipefail

CI_MODE=0
EXTERNAL_PG_URL="${PHOTON_VERIFY_PG_URL:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --ci)
      CI_MODE=1
      shift
      ;;
    --pg-url)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --pg-url requires a value" >&2
        exit 2
      fi
      EXTERNAL_PG_URL="$2"
      shift 2
      ;;
    --help|-h)
      echo "Usage: $0 [--ci] [--pg-url <postgres-url>]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIFY_DIR/../.." && pwd)"
LEAN_DIR="$VERIFY_DIR/lean"
VALIDATOR="$LEAN_DIR/.lake/build/bin/photon-validator"
HARNESS="$REPO_ROOT/target/debug/photon-trace-harness"

export PATH="$HOME/.elan/bin:$PATH"

ms_now() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

fmt_sec() {
  python3 -c "print(f'{($2 - $1)/1000:.2f}s')"
}

echo "=================================================================="
echo "  Zolana Photon — Lean 4 Formal Verification & Trace Validation"
echo "=================================================================="

# ------------------------------------------------------------------
# 1. Build Lean 4 specification, check all proofs & audit axioms
# ------------------------------------------------------------------
echo ""
echo "[1/6] Checking Lean 4 proofs & building photon-validator..."
if python3 - "$LEAN_DIR/Photon" <<'PY'
import glob, os, re, sys
root = sys.argv[1]
bad = []
for path in sorted(glob.glob(os.path.join(root, "*.lean"))):
    text = open(path).read()
    # Strip block comments /- ... -/ and line comments -- ...
    text = re.sub(r'/-.*?-/', '', text, flags=re.S)
    text = re.sub(r'--.*', '', text)
    for m in re.finditer(r'\b(sorry|admit|axiom)\b', text):
        bad.append(f"{path}: forbidden token '{m.group(1)}'")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY
then
  true
else
  echo "ERROR: found forbidden 'sorry', 'admit', or custom 'axiom' in Lean code!" >&2
  exit 1
fi

T0=$(ms_now)
LEAN_LOG=$(mktemp)
WORK_DIR=""
PG_BIN=""
PG_DIR=""
PG_OWNED=0
cleanup_all() {
  rm -f "${LEAN_LOG:-}"
  if [ -n "${WORK_DIR:-}" ] && [ -d "${WORK_DIR:-}" ]; then
    rm -rf "$WORK_DIR"
  fi
  if [ "${PG_OWNED:-0}" -eq 1 ] && [ -n "${PG_DIR:-}" ] && [ -d "${PG_DIR:-}" ]; then
    if [ -n "${PG_BIN:-}" ] && [ -x "${PG_BIN}/pg_ctl" ]; then
      "${PG_BIN}/pg_ctl" -D "$PG_DIR" -m immediate stop >/dev/null 2>&1 || true
    fi
    rm -rf "$PG_DIR"
  fi
}
trap cleanup_all EXIT
(cd "$LEAN_DIR" && lake build 2>&1) | tee "$LEAN_LOG"
T1=$(ms_now)
LEAN_TIME=$(fmt_sec "$T0" "$T1")

# Verify axiom audit output (force fresh check of Photon.Properties axioms)
AXIOM_LOG=$(mktemp)
(cd "$LEAN_DIR" && lake env lean "$LEAN_DIR/Photon/Properties.lean" 2>&1) >"$AXIOM_LOG"
if grep -qE 'sorryAx|ofReduceBool|Lean\.trustCompiler' "$AXIOM_LOG"; then
  echo "ERROR: non-standard axiom detected in Photon.Properties!" >&2
  cat "$AXIOM_LOG" >&2
  rm -f "$AXIOM_LOG"
  exit 1
fi
AXIOM_COUNT=$(grep -c "depends on axioms:" "$AXIOM_LOG" || true)
echo "  Lean build + proof check: $LEAN_TIME ($AXIOM_COUNT audited theorems, standard axioms only)"
rm -f "$AXIOM_LOG"

# ------------------------------------------------------------------
# 2. Build isolated Rust trace harness
# ------------------------------------------------------------------
echo ""
echo "[2/6] Building isolated Rust trace harness (photon-trace-harness)..."
T2=$(ms_now)
(cd "$REPO_ROOT" && cargo build --locked -p photon-trace-harness)
T3=$(ms_now)
RUST_BUILD_TIME=$(fmt_sec "$T2" "$T3")
echo "  Rust harness build: $RUST_BUILD_TIME"

# ------------------------------------------------------------------
# 3. Generate & validate SQLite traces (fixtures + seeded fuzz + reproducibility)
# ------------------------------------------------------------------
echo ""
echo "[3/6] Generating & validating SQLite traces (real SQLite WAL)..."
WORK_DIR=$(mktemp -d)

SQLITE_FIX_DIR="$WORK_DIR/sqlite_fixtures"
SQLITE_FUZZ_DIR="$WORK_DIR/sqlite_fuzz"
SQLITE_FUZZ_DIR_2="$WORK_DIR/sqlite_fuzz_repro"
mkdir -p "$SQLITE_FIX_DIR" "$SQLITE_FUZZ_DIR" "$SQLITE_FUZZ_DIR_2"

T4=$(ms_now)
"$HARNESS" fixtures --backend sqlite --out-dir "$SQLITE_FIX_DIR"
"$HARNESS" fuzz --backend sqlite --out-dir "$SQLITE_FUZZ_DIR" --seeds 10 --rounds 80
T5=$(ms_now)
SQLITE_GEN_TIME=$(fmt_sec "$T4" "$T5")

# Verify seed determinism across two independent runs of seed 2026121701
"$HARNESS" fuzz --backend sqlite --out-dir "$SQLITE_FUZZ_DIR_2" --seeds 1 --rounds 80 >/dev/null
if ! cmp -s "$SQLITE_FUZZ_DIR/sqlite_fuzz_seed_2026121701.jsonl" \
            "$SQLITE_FUZZ_DIR_2/sqlite_fuzz_seed_2026121701.jsonl"; then
  echo "ERROR: seeded fuzz trace was not byte-for-byte reproducible!" >&2
  exit 1
fi
echo "  Seed reproducibility check: PASS (byte-identical across runs)"

T6=$(ms_now)
SQLITE_VAL_OUT=$("$VALIDATOR" --quiet "$SQLITE_FIX_DIR"/sqlite_*.jsonl "$SQLITE_FUZZ_DIR"/sqlite_fuzz_*.jsonl)
T7=$(ms_now)
SQLITE_VAL_TIME=$(fmt_sec "$T6" "$T7")
echo "  SQLite generation: $SQLITE_GEN_TIME | Lean validation: $SQLITE_VAL_TIME"
echo "  $SQLITE_VAL_OUT"

if [ "$CI_MODE" -eq 0 ]; then
  mkdir -p "$VERIFY_DIR/traces/fixtures"
  cp "$SQLITE_FIX_DIR"/sqlite_*.jsonl "$VERIFY_DIR/traces/fixtures/"
fi

# ------------------------------------------------------------------
# 4. Generate & validate PostgreSQL traces (service container or local Postgres)
# ------------------------------------------------------------------
echo ""
echo "[4/6] Generating & validating PostgreSQL traces..."
PG_STATUS="SKIPPED (initdb/pg_ctl not installed and no --pg-url provided)"
PG_VAL_OUT=""
PG_URL=""

if [ -n "$EXTERNAL_PG_URL" ]; then
  PG_URL="$EXTERNAL_PG_URL"
else
  for candidate in /usr/lib/postgresql/*/bin; do
    if [ -x "$candidate/initdb" ] && [ -x "$candidate/pg_ctl" ]; then
      PG_BIN="$candidate"
    fi
  done
  if [ -z "$PG_BIN" ] && command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1; then
    PG_BIN="$(dirname "$(command -v initdb)")"
  fi
  if [ -n "$PG_BIN" ]; then
    PG_DIR=$(mktemp -d)
    PG_OWNED=1
    PG_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
    "$PG_BIN/initdb" -D "$PG_DIR" -U postgres --auth=trust --no-instructions >/dev/null
    "$PG_BIN/pg_ctl" -D "$PG_DIR" -l "$PG_DIR/pg.log" -o "-p $PG_PORT -k $PG_DIR -h 127.0.0.1" start >/dev/null
    PG_URL="postgres://postgres@127.0.0.1:$PG_PORT/postgres"
  fi
fi

if [ -n "$PG_URL" ]; then
  PG_FIX_DIR="$WORK_DIR/pg_fixtures"
  PG_FUZZ_DIR="$WORK_DIR/pg_fuzz"
  mkdir -p "$PG_FIX_DIR" "$PG_FUZZ_DIR"

  T8=$(ms_now)
  "$HARNESS" fixtures --backend postgres --pg-url "$PG_URL" --out-dir "$PG_FIX_DIR"
  "$HARNESS" fuzz --backend postgres --pg-url "$PG_URL" --out-dir "$PG_FUZZ_DIR" --seeds 5 --rounds 60
  T9=$(ms_now)
  PG_GEN_TIME=$(fmt_sec "$T8" "$T9")

  T10=$(ms_now)
  PG_VAL_OUT=$("$VALIDATOR" --quiet "$PG_FIX_DIR"/postgres_*.jsonl "$PG_FUZZ_DIR"/postgres_fuzz_*.jsonl)
  T11=$(ms_now)
  PG_VAL_TIME=$(fmt_sec "$T10" "$T11")
  PG_STATUS="PASS (gen=$PG_GEN_TIME, val=$PG_VAL_TIME)"
  echo "  PostgreSQL generation: $PG_GEN_TIME | Lean validation: $PG_VAL_TIME"
  echo "  $PG_VAL_OUT"

  if [ "$CI_MODE" -eq 0 ]; then
    cp "$PG_FIX_DIR"/postgres_*.jsonl "$VERIFY_DIR/traces/fixtures/"
  fi
  if [ "$PG_OWNED" -eq 1 ]; then
    "$PG_BIN/pg_ctl" -D "$PG_DIR" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$PG_DIR"
    PG_DIR=""
    PG_OWNED=0
  fi
else
  echo "  $PG_STATUS"
  if [ "$CI_MODE" -eq 1 ]; then
    echo "ERROR: PostgreSQL trace validation is required in --ci mode" >&2
    exit 1
  fi
fi

# ------------------------------------------------------------------
# 5. Negative controls (12/12 isolated mutations must be caught)
# ------------------------------------------------------------------
echo ""
echo "[5/6] Running 12 negative-control mutation checks..."
T12=$(ms_now)
"$HARNESS" mutations --validator "$VALIDATOR"
T13=$(ms_now)
MUT_TIME=$(fmt_sec "$T12" "$T13")

# ------------------------------------------------------------------
# 6. Verify archived regression traces reproduce their expected divergences
# ------------------------------------------------------------------
echo ""
echo "[6/6] Checking archived regression traces (validator divergence pins)..."
REG_COUNT=$(python3 - "$VALIDATOR" "$VERIFY_DIR/traces/regressions" <<'PY'
import glob, os, subprocess, sys

validator, reg_dir = sys.argv[1], sys.argv[2]
expected = {
    "sqlite_reg01_sig_lookup_drops_ring_fields.min.jsonl": (
        3,
        2,
        "observation divergence on QueryBySignature",
    ),
    "sqlite_reg02_gte_zero_bypasses_first_slot_guard.min.jsonl": (
        3,
        2,
        "observation divergence on QueryByTags",
    ),
    "sqlite_reg03_sig_lookup_non_atomic_context.min.jsonl": (
        5,
        4,
        "concurrent signature query violated snapshot isolation (overlapCommit=true)",
    ),
}

found = sorted(os.path.basename(p) for p in glob.glob(os.path.join(reg_dir, "*.min.jsonl")))
missing = sorted(set(expected) - set(found))
unexpected = sorted(set(found) - set(expected))
if missing:
    print(f"ERROR: missing archived regression trace(s): {missing}", file=sys.stderr)
    sys.exit(1)
if unexpected:
    print(f"ERROR: uncatalogued archived regression trace(s) without expected divergence pin: {unexpected}", file=sys.stderr)
    sys.exit(1)

for name in found:
    path = os.path.join(reg_dir, name)
    exp_line, exp_step, exp_reason = expected[name]
    res = subprocess.run([validator, "--quiet", path], capture_output=True, text=True)
    if res.returncode == 0:
        print(f"ERROR: archived regression trace unexpectedly passed: {name}", file=sys.stderr)
        sys.exit(1)
    if res.returncode != 1:
        print(
            f"ERROR: validator exited abnormally ({res.returncode}) on {name}: {res.stderr.strip()}",
            file=sys.stderr,
        )
        sys.exit(1)
    lines = res.stderr.splitlines()
    header = lines[0] if lines else ""
    expected_loc = f" line={exp_line} step={exp_step}"
    if not header.startswith("FAIL  ") or not header.endswith(expected_loc):
        print(
            f"ERROR: {name} failed at unexpected location (expected{expected_loc}): {header}",
            file=sys.stderr,
        )
        sys.exit(1)
    reason_lines = [l.strip() for l in lines if l.lstrip().startswith("reason:")]
    reason = reason_lines[0] if reason_lines else ""
    if "trace parse/reduction error" in reason or exp_reason not in reason:
        print(
            f"ERROR: {name} failed with unexpected reason (expected '{exp_reason}'): {reason}",
            file=sys.stderr,
        )
        sys.exit(1)
    print(f"  ARCHIVED DIVERGENCE VERIFIED: {name} (line={exp_line}, step={exp_step})", file=sys.stderr)

print(len(found))
PY
)

echo ""
echo "=================================================================="
echo "  Verification Summary"
echo "=================================================================="
echo "  Lean 4 proofs & validator build : PASS ($LEAN_TIME, zero sorry, standard axioms)"
echo "  SQLite trace validation         : PASS (gen=$SQLITE_GEN_TIME, val=$SQLITE_VAL_TIME)"
echo "    $SQLITE_VAL_OUT"
echo "  PostgreSQL trace validation     : $PG_STATUS"
if [ -n "$PG_VAL_OUT" ]; then
  echo "    $PG_VAL_OUT"
fi
echo "  Mutation negative controls      : PASS (12/12 caught in $MUT_TIME)"
echo "  Archived regression trace checks: PASS ($REG_COUNT/$REG_COUNT expected divergences)"
echo "=================================================================="

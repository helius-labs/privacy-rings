#!/usr/bin/env bash
# Reproducible local & CI verification pipeline for Zolana Photon.
#
# Thin command runner: all coverage manifests, structured JSON validation,
# schema checks, and regression pins live in `photon-audit`, `photon-validator`,
# and `photon-trace-harness`.
#
# Never edits tracked files unless `--update-fixtures` is explicitly passed.
#
# Usage:
#   verify.sh [--ci] [--pg-url <postgres-url>] [--fail-artifacts <dir>] [--update-fixtures]

set -euo pipefail

CI_MODE=0
EXTERNAL_PG_URL="${PHOTON_VERIFY_PG_URL:-}"
FAIL_ARTIFACTS_DIR=""
UPDATE_FIXTURES=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --ci) CI_MODE=1; shift ;;
    --update-fixtures) UPDATE_FIXTURES=1; shift ;;
    --pg-url)
      [ "$#" -ge 2 ] || { echo "ERROR: --pg-url requires a value" >&2; exit 2; }
      EXTERNAL_PG_URL="$2"; shift 2 ;;
    --fail-artifacts)
      [ "$#" -ge 2 ] || { echo "ERROR: --fail-artifacts requires a directory" >&2; exit 2; }
      FAIL_ARTIFACTS_DIR="$2"; shift 2 ;;
    --help|-h)
      echo "Usage: $0 [--ci] [--pg-url <postgres-url>] [--fail-artifacts <dir>] [--update-fixtures]"
      exit 0 ;;
    *) echo "ERROR: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

if [ -n "${PHOTON_SKIP_ISOLATION_LEVEL:-}" ]; then
  echo "ERROR: PHOTON_SKIP_ISOLATION_LEVEL is set; unset it so PostgreSQL enforces REPEATABLE READ" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$VERIFY_DIR/../.." && pwd)"
LEAN_DIR="$VERIFY_DIR/lean"
VALIDATOR="$LEAN_DIR/.lake/build/bin/photon-validator"
AUDITOR="$LEAN_DIR/.lake/build/bin/photon-audit"

export PATH="$HOME/.elan/bin:$PATH"

WORK_DIR=$(mktemp -d)
PG_BIN=""
PG_DIR=""
PG_OWNED=0

cleanup_all() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ -n "$FAIL_ARTIFACTS_DIR" ] && [ -d "$WORK_DIR" ]; then
    mkdir -p "$FAIL_ARTIFACTS_DIR"
    cp -R "$WORK_DIR"/. "$FAIL_ARTIFACTS_DIR"/ 2>/dev/null || true
    echo "Saved failing verification traces to $FAIL_ARTIFACTS_DIR" >&2
  fi
  rm -rf "$WORK_DIR"
  if [ "$PG_OWNED" -eq 1 ] && [ -n "$PG_DIR" ] && [ -d "$PG_DIR" ]; then
    if [ -n "$PG_BIN" ] && [ -x "$PG_BIN/pg_ctl" ]; then
      "$PG_BIN/pg_ctl" -D "$PG_DIR" -m immediate stop >/dev/null 2>&1 || true
    fi
    rm -rf "$PG_DIR"
  fi
}
trap cleanup_all EXIT

echo "=================================================================="
echo "  Zolana Photon — Lean 4 Formal Verification & Trace Validation"
echo "=================================================================="

# ------------------------------------------------------------------
# 1. Build Lean 4 specification, proofs, validator & complete axiom auditor
# ------------------------------------------------------------------
echo ""
echo "[1/6] Building Lean 4 proofs, photon-validator, and running complete axiom audit..."
python3 - "$LEAN_DIR/Photon" <<'PY'
import glob, os, re, sys
root = sys.argv[1]
bad = []
for path in sorted(glob.glob(os.path.join(root, "*.lean"))):
    text = open(path).read()
    text = re.sub(r'/-.*?-/', '', text, flags=re.S)
    text = re.sub(r'--.*', '', text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    for m in re.finditer(r'\b(sorry|admit|axiom)\b', text):
        bad.append(f"{path}: forbidden token '{m.group(1)}'")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY

(cd "$LEAN_DIR" && lake build)
AUDIT_OUT=$(cd "$LEAN_DIR" && lake env "$AUDITOR")
echo "  $AUDIT_OUT"

# ------------------------------------------------------------------
# 2. Build & unit-test isolated Rust harness (resolve actual binary path)
# ------------------------------------------------------------------
echo ""
echo "[2/6] Building and unit-testing photon-trace-harness..."
HARNESS=$(cd "$REPO_ROOT" && cargo build --locked -p photon-trace-harness --message-format=json \
  | python3 -c '
import json, sys
path = None
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "photon-trace-harness":
        exe = msg.get("executable")
        if exe:
            path = exe
if not path:
    sys.exit("ERROR: could not resolve photon-trace-harness executable from cargo build output")
print(path)
')
echo "  Harness binary: $HARNESS"
(cd "$REPO_ROOT" && cargo test --locked -p photon-trace-harness)

# ------------------------------------------------------------------
# 3. Generate & validate SQLite WAL traces (23 scenarios + 10 fuzz seeds)
# ------------------------------------------------------------------
echo ""
echo "[3/6] Generating & validating SQLite WAL traces..."
SQLITE_FIX_DIR="$WORK_DIR/sqlite_fixtures"
SQLITE_FUZZ_DIR="$WORK_DIR/sqlite_fuzz"
SQLITE_FUZZ_REPRO="$WORK_DIR/sqlite_fuzz_repro"
mkdir -p "$SQLITE_FIX_DIR" "$SQLITE_FUZZ_DIR" "$SQLITE_FUZZ_REPRO"

"$HARNESS" fixtures --backend sqlite --out-dir "$SQLITE_FIX_DIR"
"$HARNESS" fuzz --backend sqlite --out-dir "$SQLITE_FUZZ_DIR" --seeds 10 --rounds 80

# Verify seed determinism across two independent runs of seed 2026121701.
"$HARNESS" fuzz --backend sqlite --out-dir "$SQLITE_FUZZ_REPRO" --seeds 1 --rounds 80 >/dev/null
if ! cmp -s "$SQLITE_FUZZ_DIR/sqlite_fuzz_seed_2026121701.jsonl" \
            "$SQLITE_FUZZ_REPRO/sqlite_fuzz_seed_2026121701.jsonl"; then
  echo "ERROR: seeded fuzz trace was not byte-for-byte reproducible!" >&2
  exit 1
fi
echo "  Seed reproducibility check: PASS"

SQLITE_VAL_OUT=$("$HARNESS" validate \
  --validator "$VALIDATOR" \
  --backend sqlite \
  --fixtures-dir "$SQLITE_FIX_DIR" \
  --fuzz-dir "$SQLITE_FUZZ_DIR" \
  --expected-fuzz-count 10)
echo "  $SQLITE_VAL_OUT"

if [ "$UPDATE_FIXTURES" -eq 1 ]; then
  mkdir -p "$VERIFY_DIR/traces/fixtures"
  cp "$SQLITE_FIX_DIR"/sqlite_*.jsonl "$VERIFY_DIR/traces/fixtures/"
fi

# ------------------------------------------------------------------
# 4. Generate & validate PostgreSQL traces + concurrent schema isolation check
# ------------------------------------------------------------------
echo ""
echo "[4/6] Generating & validating PostgreSQL traces..."
PG_URL=""
PG_VAL_OUT="SKIPPED (initdb/pg_ctl not installed and no --pg-url provided)"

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
  PG_FIX_DIR_B="$WORK_DIR/pg_fixtures_concurrent"
  PG_FUZZ_DIR="$WORK_DIR/pg_fuzz"
  PG_SCHEMA_LOG="$WORK_DIR/pg_created_schemas.txt"
  mkdir -p "$PG_FIX_DIR" "$PG_FIX_DIR_B" "$PG_FUZZ_DIR"
  : > "$PG_SCHEMA_LOG"

  # Run TWO harnesses concurrently against the SAME PostgreSQL database to verify
  # distinct owned schemas, no cross-run drops, and zero leftover schemas for this run.
  PHOTON_VERIFY_SCHEMA_LOG="$PG_SCHEMA_LOG" "$HARNESS" fixtures --backend postgres --pg-url "$PG_URL" --out-dir "$PG_FIX_DIR" &
  PID_A=$!
  PHOTON_VERIFY_SCHEMA_LOG="$PG_SCHEMA_LOG" "$HARNESS" fixtures --backend postgres --pg-url "$PG_URL" --out-dir "$PG_FIX_DIR_B" >/dev/null &
  PID_B=$!
  wait "$PID_A"
  wait "$PID_B"
  echo "  Concurrent dual-harness PostgreSQL schema isolation: PASS"

  PHOTON_VERIFY_SCHEMA_LOG="$PG_SCHEMA_LOG" "$HARNESS" fuzz --backend postgres --pg-url "$PG_URL" --out-dir "$PG_FUZZ_DIR" --seeds 5 --rounds 60
  PG_VAL_OUT=$("$HARNESS" validate \
    --validator "$VALIDATOR" \
    --backend postgres \
    --fixtures-dir "$PG_FIX_DIR" \
    --fuzz-dir "$PG_FUZZ_DIR" \
    --expected-fuzz-count 5)
  echo "  $PG_VAL_OUT"

  # Verify ONLY the exact schemas created by THIS run were cleaned up (no LIKE wildcard,
  # safe on shared PostgreSQL servers with unrelated schemas or concurrent runs).
  PSQL_BIN="${PG_BIN:+$PG_BIN/psql}"
  if [ -z "$PSQL_BIN" ] && command -v psql >/dev/null 2>&1; then
    PSQL_BIN="$(command -v psql)"
  fi
  if [ -n "$PSQL_BIN" ] && [ -x "$PSQL_BIN" ]; then
    python3 - "$PSQL_BIN" "$PG_URL" "$PG_SCHEMA_LOG" <<'PY'
import subprocess, sys
psql_bin, pg_url, log_path = sys.argv[1:4]
schemas = sorted({line.strip() for line in open(log_path) if line.strip()})
if not schemas:
    sys.exit("ERROR: PHOTON_VERIFY_SCHEMA_LOG recorded zero schemas!")
# Validate strictly safe identifier characters before building exact SQL IN list.
for s in schemas:
    if not all(c.isalnum() or c == '_' for c in s):
        sys.exit(f"ERROR: unexpected schema identifier {s!r}")
in_list = ", ".join(f"'{s}'" for s in schemas)
sql = f"SELECT schema_name FROM information_schema.schemata WHERE schema_name IN ({in_list});"
res = subprocess.run([psql_bin, pg_url, "-Atc", sql], capture_output=True, text=True)
if res.returncode != 0:
    sanitized_err = res.stderr.strip().replace(pg_url, "<redacted-pg-url>")
    sys.exit(
        f"ERROR: PostgreSQL schema cleanup check failed (psql exit {res.returncode})"
        + (f": {sanitized_err}" if sanitized_err else "")
    )
leftover = [line.strip() for line in res.stdout.splitlines() if line.strip()]
if leftover:
    sys.exit(f"ERROR: {len(leftover)} schema(s) created by this run leaked: {leftover}")
print(f"  PostgreSQL schema cleanup check: PASS (0/{len(schemas)} run-owned schemas left behind)")
PY
  fi

  if [ "$UPDATE_FIXTURES" -eq 1 ]; then
    mkdir -p "$VERIFY_DIR/traces/fixtures"
    cp "$PG_FIX_DIR"/postgres_*.jsonl "$VERIFY_DIR/traces/fixtures/"
  fi
else
  echo "  $PG_VAL_OUT"
  if [ "$CI_MODE" -eq 1 ]; then
    echo "ERROR: PostgreSQL trace validation is required in --ci mode" >&2
    exit 1
  fi
fi

# ------------------------------------------------------------------
# 5. Negative controls (manifest-enforced isolated mutations)
# ------------------------------------------------------------------
echo ""
echo "[5/6] Running manifest-enforced negative-control mutations..."
MUT_OUT=$("$HARNESS" mutations --validator "$VALIDATOR")
echo "$MUT_OUT"
MUT_SUMMARY=$(echo "$MUT_OUT" | grep "Mutation positive controls:" || true)

# ------------------------------------------------------------------
# 6. Archived regression divergence & contract pins
# ------------------------------------------------------------------
echo ""
echo "[6/6] Checking archived regression traces & contract pins..."
REG_OUT=$("$HARNESS" check-regressions \
  --validator "$VALIDATOR" \
  --regressions-dir "$VERIFY_DIR/traces/regressions")
echo "$REG_OUT"
REG_SUMMARY=$(echo "$REG_OUT" | grep "Archived regression pins:" || true)

echo ""
echo "=================================================================="
echo "  Verification Summary (derived from actual run results)"
echo "=================================================================="
echo "  Lean axiom audit : $AUDIT_OUT"
echo "  SQLite           : $SQLITE_VAL_OUT"
echo "  PostgreSQL       : $PG_VAL_OUT"
echo "  Mutations        : $MUT_SUMMARY"
echo "  Regressions      : $REG_SUMMARY"
echo "=================================================================="

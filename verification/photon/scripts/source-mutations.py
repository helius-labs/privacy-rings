#!/usr/bin/env python3
"""Reproducible real Rust source-code mutation experiment for Photon (Finding #29).

Creates a temporary detached git worktree at HEAD (never modifying the caller's
working tree), verifies the UNMODIFIED baseline passes first, then applies each
real source mutation to `services/photon/src/` one at a time and runs BOTH:
  1. Existing Photon rings unit tests (`cargo test --offline -p photon-indexer --lib api::method::rings`), and
  2. Lean 4 trace validation (`photon-trace-harness fixtures` + `photon-validator --json`).

Distinguishes genuine structured model divergences (`kind == "divergence"`, exit 1)
from build errors, harness errors, parse errors (exit 2), and validator crashes/
execution failures (such as `/usr/bin/false`).

Usage:
  python3 verification/photon/scripts/source-mutations.py [--only SM01,SM07] [--validator <path>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SourceMutation:
    id: str
    file: str
    description: str
    old: str
    new: str


MUTATIONS: list[SourceMutation] = [
    SourceMutation(
        id="SM01",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_tags.rs",
        description="Reverse same-slot signature tie-break (ORDER BY signature DESC)",
        old="ORDER BY pt.slot ASC, pt.signature ASC LIMIT {lookahead}",
        new="ORDER BY pt.slot ASC, pt.signature DESC LIMIT {lookahead}",
    ),
    SourceMutation(
        id="SM02",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_tags.rs",
        description="Select only matched event rows instead of sibling events in same tx",
        old="JOIN selected chosen ON chosen.slot = pt.slot AND chosen.signature = pt.signature",
        new="JOIN selected chosen ON chosen.slot = pt.slot AND chosen.signature = pt.signature AND pt.event_index = 0",
    ),
    SourceMutation(
        id="SM03",
        file="services/photon/src/api/method/rings/common.rs",
        description="Suppress pagination_token on truncated non-final page",
        old="                rows.truncate(index);\n                return Ok(previous);",
        new="                rows.truncate(index);\n                return Ok(None);",
    ),
    SourceMutation(
        id="SM04",
        file="services/photon/src/api/method/rings/common.rs",
        description="Use >= instead of > in keyset pagination predicate (boundary duplicate)",
        old='"({alias}.slot, {alias}.signature) > ({slot}, {signature})"',
        new='"({alias}.slot, {alias}.signature) >= ({slot}, {signature})"',
    ),
    SourceMutation(
        id="SM05",
        file="services/photon/src/api/method/rings/common.rs",
        description="Emit pagination_token even when page reaches end of history",
        old="    Ok(None)\n}\n\n/// A snapshot that has not reached",
        new="    Ok(previous)\n}\n\n/// A snapshot that has not reached",
    ),
    SourceMutation(
        id="SM06",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_tags.rs",
        description="Drop result_ring filter so wrong-ring sibling events leak",
        old="      WHERE TRUE {result_ring}\n      ORDER BY pt.slot ASC, pt.signature ASC, pt.event_index ASC",
        new="      WHERE TRUE\n      ORDER BY pt.slot ASC, pt.signature ASC, pt.event_index ASC",
    ),
    SourceMutation(
        id="SM07",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_signature.rs",
        description="Reintroduce D1: omit ring_config and ring_program_id from signature lookup",
        old="            pt.proofless AS proofless,\n            pt.ring_config AS ring_config,\n            rc.program_id AS ring_program_id\n         FROM rings_transactions pt\n         LEFT JOIN ring_configs rc ON rc.ring_config = pt.ring_config",
        new="            pt.proofless AS proofless\n         FROM rings_transactions pt",
    ),
    SourceMutation(
        id="SM08",
        file="services/photon/src/api/method/rings/get_encrypted_utxos_by_tags.rs",
        description="Drop result_tags filter so non-matching sibling outputs leak in encrypted UTXOs",
        old="      WHERE {result_tags} {result_ring}\n      ORDER BY po.slot ASC",
        new="      WHERE TRUE {result_ring}\n      ORDER BY po.slot ASC",
    ),
    SourceMutation(
        id="SM09",
        file="services/photon/src/api/method/rings/common.rs",
        description="Drop upper slot bounds (lt/lte) from page_sql_conditions",
        old='        ("<", slot.lt),\n        ("<=", slot.lte),',
        new='        ("<", None),\n        ("<=", None),',
    ),
    SourceMutation(
        id="SM10",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_signature.rs",
        description="Reintroduce D2: extract context before conn.begin() in signature lookup",
        old="    let tx = conn.begin().await?;\n    crate::api::set_transaction_isolation_if_needed(&tx).await?;\n    let context = extract_context(&tx).await?;\n    let output_tree_id = newest_unpaused_tree_id(&tx).await?;",
        new="    let context = extract_context(conn).await?;\n    let output_tree_id = newest_unpaused_tree_id(conn).await?;\n    let tx = conn.begin().await?;\n    crate::api::set_transaction_isolation_if_needed(&tx).await?;",
    ),
    SourceMutation(
        id="SM11",
        file="services/photon/src/api/method/rings/get_shielded_transactions_by_tags.rs",
        description="Remove DISTINCT from selected CTE (multi-output tx duplicates)",
        old="        SELECT DISTINCT pt.slot, pt.signature FROM {from}",
        new="        SELECT pt.slot, pt.signature FROM {from}",
    ),
    SourceMutation(
        id="SM12",
        file="services/photon/src/api/method/rings/common.rs",
        description="Disable minContextSlot freshness guard in require_context",
        old="pub(super) fn require_context(context_slot: u64, page: &PageRequest) -> Result<(), PhotonApiError> {\n    if page\n        .context_floor()\n        .is_some_and(|required| context_slot < required)\n    {\n        return Err(PhotonApiError::MinimumContextSlot { context_slot });\n    }\n    Ok(())\n}",
        new="pub(super) fn require_context(_context_slot: u64, _page: &PageRequest) -> Result<(), PhotonApiError> {\n    Ok(())\n}",
    ),
]


def run_cmd(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def classify_cargo_test(res: subprocess.CompletedProcess) -> tuple[str, str]:
    """Classify `cargo test` output, distinguishing actual unit-test failures
    from compilation or execution errors (exit 101 with zero tests run)."""
    ok_match = re.search(r"test result: ok\.\s+(\d+)\s+passed;\s+0\s+failed;", res.stdout)
    fail_match = re.search(r"test result: FAILED\.\s+\d+\s+passed;\s+(\d+)\s+failed;", res.stdout)
    if res.returncode == 0 and ok_match and int(ok_match.group(1)) > 0:
        return ("MISSED", f"{ok_match.group(1)} passed")
    if res.returncode != 0 and fail_match and int(fail_match.group(1)) > 0:
        return ("CAUGHT", f"{fail_match.group(1)} test(s) failed")
    if "could not compile" in res.stderr or "error[E" in res.stderr:
        return ("BUILD_ERROR", f"cargo test compile error (exit {res.returncode})")
    return ("TEST_EXEC_ERROR", f"cargo test exited {res.returncode} without test summary")


def validate_traces_structured(validator: Path, trace_dir: Path, cwd: Path, env: dict[str, str]) -> tuple[str, str]:
    """Invoke `photon-validator --json` directly and classify the structured result.

    Returns `(category, detail)` where `category` is strictly one of:
    - `PASS`        (exit 0, valid JSON `status == "ok"`)
    - `DIVERGENCE`  (exit 1, valid JSON `kind == "divergence"`)
    - `PARSE_ERROR` (exit 2, valid JSON `kind == "parse_error"`)
    - `EXEC_ERROR`  (any crash, timeout, non-JSON output, or unexpected exit code)
    """
    traces = sorted(str(p) for p in trace_dir.glob("sqlite_*.jsonl"))
    if not traces:
        return ("EXEC_ERROR", "no fixture traces generated")
    try:
        res = run_cmd([str(validator), "--json", *traces], cwd, env=env, timeout=60)
    except subprocess.TimeoutExpired:
        return ("EXEC_ERROR", "validator timed out")

    stdout = res.stdout.strip()
    try:
        payload = json.loads(stdout)
    except Exception:
        return (
            "EXEC_ERROR",
            f"validator exited {res.returncode} without valid JSON payload (stderr={res.stderr.strip()[:120]!r})",
        )

    if res.returncode == 0 and payload.get("status") == "ok":
        return ("PASS", f"traces={payload.get('traces')} steps={payload.get('steps')}")
    if res.returncode == 1 and payload.get("kind") == "divergence":
        return (
            "DIVERGENCE",
            f"{payload.get('scenario')} op={payload.get('op')} field={payload.get('field')}",
        )
    if res.returncode == 2 and payload.get("kind") == "parse_error":
        return ("PARSE_ERROR", str(payload.get("reason", "parse_error")))
    return (
        "EXEC_ERROR",
        f"unexpected validator exit={res.returncode} payload={stdout[:120]!r}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", help="Comma-separated subset of mutation IDs (e.g. SM01,SM07)")
    parser.add_argument(
        "--validator",
        type=Path,
        default=None,
        help="Path to photon-validator binary (defaults to verification/photon/lean/.lake/build/bin/photon-validator)",
    )
    parser.add_argument(
        "--skip-photon-tests",
        action="store_true",
        help="Run only Lean trace validation (skip cargo test -p photon-indexer)",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[3]
    validator = (
        args.validator
        if args.validator is not None
        else (repo_root / "verification/photon/lean/.lake/build/bin/photon-validator")
    ).resolve()
    if not validator.is_file():
        print(f"ERROR: validator not found at {validator}; run verify.sh first", file=sys.stderr)
        return 2

    selected = MUTATIONS
    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        selected = [m for m in MUTATIONS if m.id in wanted]
        if not selected:
            print(f"ERROR: no mutations matched --only={args.only}", file=sys.stderr)
            return 2

    head_sha = run_cmd(["git", "rev-parse", "--short=12", "HEAD"], repo_root).stdout.strip()
    wt_dir = Path(tempfile.mkdtemp(prefix="photon-src-mut-"))
    target_dir = repo_root / "target-source-mutations"
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)

    print(f"Running {len(selected)} real Rust source mutations in isolated worktree at HEAD={head_sha}", flush=True)
    print(f"  worktree  : {wt_dir}", flush=True)
    print(f"  target_dir: {target_dir}", flush=True)
    print(f"  validator : {validator}", flush=True)

    try:
        res = run_cmd(["git", "worktree", "add", "--detach", str(wt_dir), "HEAD"], repo_root)
        if res.returncode != 0:
            print(f"ERROR: git worktree add failed: {res.stderr}", file=sys.stderr)
            return 2

        # 0. Verify unmodified baseline PASSES both Photon unit tests and structured Lean validator!
        print("\n[0] Verifying unmodified baseline before mutating...", flush=True)
        if not args.skip_photon_tests:
            base_pt = run_cmd(
                ["cargo", "test", "--offline", "-p", "photon-indexer", "--lib", "api::method::rings"],
                wt_dir,
                env=env,
            )
            base_pt_cat, base_pt_detail = classify_cargo_test(base_pt)
            if base_pt_cat != "MISSED":
                print(
                    f"ERROR: unmodified baseline Photon unit tests did not pass cleanly ({base_pt_cat}: {base_pt_detail}):\n{base_pt.stderr}",
                    file=sys.stderr,
                )
                return 2
        base_build = run_cmd(
            ["cargo", "build", "--offline", "-p", "photon-trace-harness"],
            wt_dir,
            env=env,
        )
        if base_build.returncode != 0:
            print(f"ERROR: unmodified baseline harness build failed:\n{base_build.stderr}", file=sys.stderr)
            return 2

        harness = target_dir / "debug/photon-trace-harness"
        base_trace_dir = Path(tempfile.mkdtemp(prefix="sm-baseline-"))
        try:
            base_gen = run_cmd(
                [str(harness), "fixtures", "--backend", "sqlite", "--out-dir", str(base_trace_dir)],
                wt_dir,
                env=env,
                timeout=60,
            )
            if base_gen.returncode != 0:
                print(f"ERROR: unmodified baseline fixture generation failed:\n{base_gen.stderr}", file=sys.stderr)
                return 2
            base_cat, base_detail = validate_traces_structured(validator, base_trace_dir, wt_dir, env)
            if base_cat != "PASS":
                print(
                    f"ERROR: unmodified baseline failed structured validation ({base_cat}: {base_detail}); refusing to run mutations",
                    file=sys.stderr,
                )
                return 2
            print(f"  Baseline verified: PASS ({base_detail})\n", flush=True)
        finally:
            shutil.rmtree(base_trace_dir, ignore_errors=True)

        rows: list[tuple[str, str, str, str, str]] = []
        tool_errors = 0
        for m in selected:
            fpath = wt_dir / m.file
            orig = fpath.read_text()
            if m.old not in orig:
                print(f"ERROR: patch target not found for {m.id} in {m.file}", file=sys.stderr)
                return 2
            fpath.write_text(orig.replace(m.old, m.new, 1))
            try:
                if args.skip_photon_tests:
                    photon_status = "SKIPPED"
                else:
                    pt = run_cmd(
                        ["cargo", "test", "--offline", "-p", "photon-indexer", "--lib", "api::method::rings"],
                        wt_dir,
                        env=env,
                    )
                    photon_status, pt_detail = classify_cargo_test(pt)
                    if photon_status not in ("CAUGHT", "MISSED"):
                        tool_errors += 1
                        print(f"  WARNING: {m.id} Photon unit tests hit {photon_status} ({pt_detail})", file=sys.stderr, flush=True)

                b = run_cmd(
                    ["cargo", "build", "--offline", "-p", "photon-trace-harness"],
                    wt_dir,
                    env=env,
                )
                if b.returncode != 0:
                    lean_status, detail = "BUILD_ERROR", "cargo build failed"
                    tool_errors += 1
                else:
                    trace_dir = Path(tempfile.mkdtemp(prefix=f"sm-{m.id}-"))
                    try:
                        try:
                            gen = run_cmd(
                                [str(harness), "fixtures", "--backend", "sqlite", "--out-dir", str(trace_dir)],
                                wt_dir,
                                env=env,
                                timeout=60,
                            )
                        except subprocess.TimeoutExpired:
                            lean_status, detail = "HARNESS_TIMEOUT", "fixtures timed out"
                            tool_errors += 1
                        else:
                            if gen.returncode != 0:
                                lean_status, detail = "HARNESS_ERROR", gen.stderr.strip().splitlines()[-1] if gen.stderr.strip() else "nonzero"
                                tool_errors += 1
                            else:
                                cat, detail = validate_traces_structured(validator, trace_dir, wt_dir, env)
                                if cat == "DIVERGENCE":
                                    lean_status = "CAUGHT (Lean divergence)"
                                elif cat == "PASS":
                                    lean_status = "MISSED"
                                else:
                                    lean_status = cat
                                    tool_errors += 1
                    finally:
                        shutil.rmtree(trace_dir, ignore_errors=True)

                rows.append((m.id, m.description, photon_status, lean_status, detail))
                print(
                    f"  {m.id}  photon_tests={photon_status:<8}  lean_validation={lean_status:<25}  [{detail}]  {m.description}",
                    flush=True,
                )
            finally:
                fpath.write_text(orig)

        print()
        print("| ID | Source Mutation | Photon Rings Unit Tests | Lean 4 Trace Validation | Detail |")
        print("|---|---|---|---|---|")
        for r in rows:
            print(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |")

        lean_caught = sum(1 for r in rows if r[3] == "CAUGHT (Lean divergence)")
        lean_missed = sum(1 for r in rows if r[3] == "MISSED")
        photon_caught = sum(1 for r in rows if r[2] == "CAUGHT")
        print(
            f"\nSummary (HEAD={head_sha}): Photon rings tests caught {photon_caught}/{len(rows)}; "
            f"Lean validator structured divergences={lean_caught}/{len(rows)}, missed={lean_missed}, tool/build/parse errors={tool_errors}."
        )
        if tool_errors > 0:
            return 2
        return 0 if lean_caught == len(rows) else 1
    finally:
        run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], repo_root)
        shutil.rmtree(wt_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

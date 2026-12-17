#!/usr/bin/env python3
"""Reproducible real Rust source-code mutation experiment for Photon (Finding #29).

Creates a temporary detached git worktree at HEAD (never modifying the caller's
working tree), applies each real source mutation to `services/photon/src/` one at
a time, and runs BOTH:
  1. Existing Photon unit tests (`cargo test --offline -p photon-indexer --lib`), and
  2. Lean 4 trace validation (`photon-trace-harness fixtures` + `validate` via
     `photon-validator --json`).

Usage:
  python3 verification/photon/scripts/source-mutations.py [--only SM01,SM07]
"""

from __future__ import annotations

import argparse
import os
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", help="Comma-separated subset of mutation IDs (e.g. SM01,SM07)")
    parser.add_argument(
        "--skip-photon-tests",
        action="store_true",
        help="Run only Lean trace validation (skip cargo test -p photon-indexer)",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[3]
    validator = repo_root / "verification/photon/lean/.lake/build/bin/photon-validator"
    if not validator.is_file():
        print(f"ERROR: validator not built at {validator}; run verify.sh first", file=sys.stderr)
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

    print(f"Running {len(selected)} real Rust source mutations in isolated worktree at HEAD={head_sha}")
    print(f"  worktree  : {wt_dir}")
    print(f"  target_dir: {target_dir}")
    print()

    try:
        res = run_cmd(["git", "worktree", "add", "--detach", str(wt_dir), "HEAD"], repo_root)
        if res.returncode != 0:
            print(f"ERROR: git worktree add failed: {res.stderr}", file=sys.stderr)
            return 2

        rows: list[tuple[str, str, str, str]] = []
        for m in selected:
            fpath = wt_dir / m.file
            orig = fpath.read_text()
            if m.old not in orig:
                print(f"ERROR: patch target not found for {m.id} in {m.file}", file=sys.stderr)
                return 2
            fpath.write_text(orig.replace(m.old, m.new, 1))
            try:
                # 1. Existing Photon lib tests (exclude the 2 slow >60s nullifier cascade unit tests? No, run rings tests fast!)
                if args.skip_photon_tests:
                    photon_status = "SKIPPED"
                else:
                    pt = run_cmd(
                        ["cargo", "test", "--offline", "-p", "photon-indexer", "--lib", "api::method::rings"],
                        wt_dir,
                        env=env,
                    )
                    photon_status = "CAUGHT" if pt.returncode != 0 else "MISSED"

                # 2. Lean trace validation against mutated Photon
                b = run_cmd(
                    ["cargo", "build", "--offline", "-p", "photon-trace-harness"],
                    wt_dir,
                    env=env,
                )
                if b.returncode != 0:
                    lean_status = "BUILD_ERR"
                else:
                    harness = target_dir / "debug/photon-trace-harness"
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
                            lean_status = "CAUGHT (timeout)"
                        else:
                            if gen.returncode != 0:
                                lean_status = "CAUGHT (harness assert)"
                            else:
                                val = run_cmd(
                                    [
                                        str(harness),
                                        "validate",
                                        "--validator",
                                        str(validator),
                                        "--backend",
                                        "sqlite",
                                        "--fixtures-dir",
                                        str(trace_dir),
                                    ],
                                    wt_dir,
                                    env=env,
                                    timeout=60,
                                )
                                lean_status = "CAUGHT (Lean validator)" if val.returncode != 0 else "MISSED"
                    finally:
                        shutil.rmtree(trace_dir, ignore_errors=True)

                rows.append((m.id, m.description, photon_status, lean_status))
                print(
                    f"  {m.id}  photon_tests={photon_status:<8}  lean_validation={lean_status:<24}  {m.description}",
                    flush=True,
                )
            finally:
                fpath.write_text(orig)

        print()
        print("| ID | Source Mutation | Photon Rings Unit Tests | Lean 4 Trace Validation |")
        print("|---|---|---|---|")
        for r in rows:
            print(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} |")

        lean_caught = sum(1 for r in rows if r[3].startswith("CAUGHT"))
        photon_caught = sum(1 for r in rows if r[2] == "CAUGHT")
        print(f"\nSummary (HEAD={head_sha}): Photon rings tests caught {photon_caught}/{len(rows)}; Lean trace validation caught {lean_caught}/{len(rows)}.")
        return 0 if lean_caught == len(rows) else 1
    finally:
        run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], repo_root)
        shutil.rmtree(wt_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

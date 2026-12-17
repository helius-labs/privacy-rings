mod db;
mod fuzz;
mod manifest;
mod minimize;
mod mutations;
mod ref_trees;
mod runner;
mod scenarios;
mod synth;
mod trace;
mod validator_client;

use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use futures::FutureExt;

use crate::db::BackendConfig;
use crate::manifest::{verify_manifest_coverage, EXPECTED_MUTATIONS, EXPECTED_SCENARIOS};
use crate::validator_client::{run_validator, ValidatorOutcome};

#[derive(Parser, Debug)]
#[command(
    name = "photon-trace-harness",
    about = "Lean 4 trace verification harness for Zolana Photon"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate all deterministic conformance fixture traces and validate coverage manifest.
    Fixtures {
        #[arg(long, default_value = "sqlite")]
        backend: String,
        #[arg(long)]
        pg_url: Option<String>,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Generate seeded randomized stateful traces.
    Fuzz {
        #[arg(long, default_value = "sqlite")]
        backend: String,
        #[arg(long)]
        pg_url: Option<String>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 10)]
        seeds: u64,
        #[arg(long, default_value_t = 80)]
        rounds: usize,
    },
    /// Validate a directory of conformance + fuzz traces against `photon-validator`
    /// and enforce the reviewed scenario manifest (no missing/duplicate/init-only traces).
    Validate {
        #[arg(long)]
        validator: PathBuf,
        #[arg(long, default_value = "sqlite")]
        backend: String,
        #[arg(long)]
        fixtures_dir: PathBuf,
        #[arg(long)]
        fuzz_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        expected_fuzz_count: usize,
    },
    /// Run all isolated negative-control mutations against `photon-validator`.
    Mutations {
        #[arg(long)]
        validator: PathBuf,
    },
    /// Verify archived regression traces from c1ed4b258 against `photon-validator`
    /// pinning exact line, step, operation, field, and mismatched values.
    CheckRegressions {
        #[arg(long)]
        validator: PathBuf,
        #[arg(long)]
        regressions_dir: PathBuf,
    },
    /// Automatically minimize a failing trace while preserving its structured divergence.
    Minimize {
        #[arg(long)]
        validator: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

fn parse_backend(backend: &str, pg_url: Option<String>) -> Result<BackendConfig> {
    match backend {
        "sqlite" => Ok(BackendConfig::Sqlite),
        "postgres" => {
            let url = pg_url.ok_or_else(|| anyhow::anyhow!("--pg-url is required for postgres"))?;
            Ok(BackendConfig::Postgres { base_url: url })
        }
        other => bail!("unsupported backend '{other}' (expected sqlite or postgres)"),
    }
}

fn collect_jsonl_files(dir: &Path, prefix: &str) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.starts_with(prefix) && name.ends_with(".jsonl") {
                files.push(p);
            }
        }
    }
    files.sort();
    Ok(files)
}

async fn run_with_pg_cleanup<F>(fut: F) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    let outcome = AssertUnwindSafe(fut).catch_unwind().await;
    // Always await any PostgreSQL schemas queued by Drops (on Ok, Err, or panic)
    // before returning or re-unwinding out of Tokio.
    let cleanup_res = db::drain_pending_pg_cleanups().await;
    match (outcome, cleanup_res) {
        (Ok(Ok(())), Ok(())) => Ok(()),
        (Ok(Err(err)), Ok(())) => Err(err),
        (Ok(Ok(())), Err(cleanup_err)) => Err(cleanup_err),
        (Ok(Err(err)), Err(cleanup_err)) => {
            Err(err.context(format!("and PostgreSQL cleanup failed: {cleanup_err:#}")))
        }
        (Err(payload), Ok(())) => panic::resume_unwind(payload),
        (Err(payload), Err(cleanup_err)) => {
            eprintln!("error: PostgreSQL cleanup failed while unwinding panic: {cleanup_err:#}");
            panic::resume_unwind(payload)
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    run_with_pg_cleanup(run_cli(cli)).await
}

async fn run_cli(cli: Cli) -> Result<()> {
    let start = Instant::now();
    match cli.cmd {
        Command::Fixtures {
            backend,
            pg_url,
            out_dir,
        } => {
            let cfg = parse_backend(&backend, pg_url)?;
            let (ids, files) = scenarios::generate_all_fixtures(&cfg, &out_dir).await?;
            println!(
                "Generated {} deterministic fixture traces [{}] in {:.2}s (manifest verified: {} scenarios)",
                files.len(),
                cfg.name(),
                start.elapsed().as_secs_f64(),
                ids.len()
            );
        }
        Command::Fuzz {
            backend,
            pg_url,
            out_dir,
            seeds,
            rounds,
        } => {
            let cfg = parse_backend(&backend, pg_url)?;
            let seed_list: Vec<u64> = (1..=seeds).map(|i| 2026121700 + i).collect();
            let files = fuzz::generate_fuzz_corpus(&cfg, &out_dir, &seed_list, rounds).await?;
            println!(
                "Generated {} randomized fuzz traces [{}] ({} rounds each) in {:.2}s",
                files.len(),
                cfg.name(),
                rounds,
                start.elapsed().as_secs_f64()
            );
        }
        Command::Validate {
            validator,
            backend,
            fixtures_dir,
            fuzz_dir,
            expected_fuzz_count,
        } => {
            let fix_files = collect_jsonl_files(&fixtures_dir, &format!("{backend}_"))?;
            let fuzz_files = match fuzz_dir {
                Some(ref dir) => collect_jsonl_files(dir, &format!("{backend}_fuzz_"))?,
                None => Vec::new(),
            };
            if fuzz_files.len() != expected_fuzz_count {
                bail!(
                    "expected {expected_fuzz_count} fuzz traces for [{backend}], found {}",
                    fuzz_files.len()
                );
            }
            let all_paths: Vec<PathBuf> =
                fix_files.iter().chain(fuzz_files.iter()).cloned().collect();
            let path_refs: Vec<&Path> = all_paths.iter().map(PathBuf::as_path).collect();
            let pass = match run_validator(&validator, &path_refs)? {
                ValidatorOutcome::Pass(p) => p,
                ValidatorOutcome::Divergence(f) => {
                    bail!(
                        "DIVERGENCE {} [{}] scenario={} line={} step={} op={} field={}: {} (expected={}, actual={})",
                        f.file, f.backend, f.scenario, f.line, f.step, f.op, f.field, f.reason, f.expected, f.actual
                    );
                }
                ValidatorOutcome::ParseError(f) => {
                    bail!("PARSE_ERROR {} line={}: {}", f.file, f.line, f.reason);
                }
            };

            // Enforce manifest & reject init-only conformance traces (Finding #22).
            let mut fixture_scenarios = Vec::new();
            for stat in &pass.results {
                if stat.steps == 0 {
                    bail!(
                        "init-only trace rejected: {} (scenario={}) had 0 steps",
                        stat.file,
                        stat.scenario
                    );
                }
                if !stat.scenario.starts_with("fuzz_seed_") {
                    fixture_scenarios.push(stat.scenario.clone());
                }
            }
            verify_manifest_coverage("validated scenario", EXPECTED_SCENARIOS, &fixture_scenarios)?;
            if pass.queries == 0 || pass.merkle_checks == 0 {
                bail!(
                    "coverage gate failed for [{backend}]: queries={} merkle_checks={} (both must be > 0)",
                    pass.queries,
                    pass.merkle_checks
                );
            }
            println!(
                "VALIDATED [{backend}]: traces={} ({} scenarios + {} fuzz) steps={} queries={} merkle_checks={} in {:.2}s",
                pass.traces,
                fixture_scenarios.len(),
                fuzz_files.len(),
                pass.steps,
                pass.queries,
                pass.merkle_checks,
                start.elapsed().as_secs_f64()
            );
        }
        Command::Mutations { validator } => {
            let outcomes = mutations::run_all_mutations(&validator).await?;
            let ids: Vec<String> = outcomes.iter().map(|o| o.id.to_string()).collect();
            verify_manifest_coverage("mutation outcome", EXPECTED_MUTATIONS, &ids)?;
            let detected = outcomes.iter().filter(|o| o.detected_by_validator).count();
            for o in &outcomes {
                let status = if o.detected_by_validator {
                    "DETECTED"
                } else {
                    "SURVIVED"
                };
                println!(
                    "  {status:8} {}  {}  [{}]",
                    o.id, o.description, o.validator_detail
                );
            }
            println!(
                "Mutation positive controls: {detected}/{} detected in {:.2}s",
                outcomes.len(),
                start.elapsed().as_secs_f64()
            );
            if detected != outcomes.len() || outcomes.is_empty() {
                bail!(
                    "{} mutation(s) failed negative control check",
                    outcomes.len() - detected
                );
            }
        }
        Command::CheckRegressions {
            validator,
            regressions_dir,
        } => {
            check_archived_regressions(&validator, &regressions_dir)?;
        }
        Command::Minimize {
            validator,
            input,
            output,
        } => {
            let res = minimize::minimize_trace(&validator, &input, &output)?;
            println!(
                "Minimized {} -> {} lines [op={} field={}] ({}) -> {}",
                res.original_lines,
                res.minimized_lines,
                res.op,
                res.field,
                res.divergence_reason,
                output.display()
            );
        }
    }
    Ok(())
}

struct ExpectedRegressionPin {
    file: &'static str,
    expect_pass: bool,
    line: usize,
    step: usize,
    op: &'static str,
    field: &'static str,
    reason_substr: &'static str,
    expected_substr: &'static str,
    actual_substr: &'static str,
}

fn check_archived_regressions(validator: &Path, dir: &Path) -> Result<()> {
    let pins = [
        // D1 (fixed in 2f1f823d8): archived pre-fix c1ed4b258 trace must STILL fail validator!
        ExpectedRegressionPin {
            file: "sqlite_reg01_sig_lookup_drops_ring_fields.min.jsonl",
            expect_pass: false,
            line: 3,
            step: 2,
            op: "query_by_signature",
            field: "events[].transaction.ring_config",
            reason_substr: "observation divergence on QueryBySignature",
            expected_substr: "ringConfig := some",
            actual_substr: "ringConfig := none",
        },
        // D3 contract pin (resolved to docs/spec.md floor() contract): gte=0 on slot 50 PASSES!
        ExpectedRegressionPin {
            file: "sqlite_reg02_gte_zero_bypasses_first_slot_guard.min.jsonl",
            expect_pass: true,
            line: 0,
            step: 0,
            op: "",
            field: "",
            reason_substr: "",
            expected_substr: "",
            actual_substr: "",
        },
        // D3 negative pin: gte=1 on slot 50 silently succeeding MUST fail validator!
        ExpectedRegressionPin {
            file: "sqlite_reg02b_gte_one_precedes_indexed.min.jsonl",
            expect_pass: false,
            line: 3,
            step: 2,
            op: "query_by_tags",
            field: "result_status",
            reason_substr: "observation divergence on QueryByTags",
            expected_substr: "historyPrecedesIndexed",
            actual_substr: "QueryResult.ok",
        },
        // D2 (fixed in bf0dc98f2): archived pre-fix c1ed4b258 torn-read trace must STILL fail validator!
        ExpectedRegressionPin {
            file: "sqlite_reg03_sig_lookup_non_atomic_context.min.jsonl",
            expect_pass: false,
            line: 5,
            step: 4,
            op: "concurrent_query_by_signature",
            field: "context",
            reason_substr:
                "concurrent signature query violated snapshot isolation (overlapCommit=true)",
            expected_substr: "slot := 4",
            actual_substr: "slot := 5",
        },
    ];

    let mut actual_files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(".min.jsonl") {
                actual_files.push(name.to_string());
            }
        }
    }
    let expected_names: Vec<&str> = pins.iter().map(|p| p.file).collect();
    verify_manifest_coverage("archived regression trace", &expected_names, &actual_files)?;

    for pin in &pins {
        let p = dir.join(pin.file);
        match run_validator(validator, &[p.as_path()])? {
            ValidatorOutcome::Pass(_) => {
                if !pin.expect_pass {
                    bail!("archived regression {} unexpectedly PASSED", pin.file);
                }
                println!("  PINNED CONTRACT PASS      : {}", pin.file);
            }
            ValidatorOutcome::ParseError(f) => {
                bail!(
                    "archived regression {} hit parse_error: {}",
                    pin.file,
                    f.reason
                );
            }
            ValidatorOutcome::Divergence(f) => {
                if pin.expect_pass {
                    bail!(
                        "pinned contract trace {} unexpectedly FAILED: {} ({}.{})",
                        pin.file,
                        f.reason,
                        f.op,
                        f.field
                    );
                }
                if f.line != pin.line
                    || f.step != pin.step
                    || f.op != pin.op
                    || f.field != pin.field
                    || !f.reason.contains(pin.reason_substr)
                    || !f.expected.contains(pin.expected_substr)
                    || !f.actual.contains(pin.actual_substr)
                {
                    bail!(
                        "archived regression {} pin mismatch:\n  expected: line={} step={} op={} field={} reason~{:?} exp~{:?} act~{:?}\n  got:      line={} step={} op={} field={} reason={:?} exp={:?} act={:?}",
                        pin.file,
                        pin.line, pin.step, pin.op, pin.field, pin.reason_substr, pin.expected_substr, pin.actual_substr,
                        f.line, f.step, f.op, f.field, f.reason, f.expected, f.actual
                    );
                }
                println!(
                    "  PINNED DIVERGENCE VERIFIED: {} (line={} step={} op={} field={})",
                    pin.file, f.line, f.step, f.op, f.field
                );
            }
        }
    }
    println!(
        "Archived regression pins: {}/{} verified",
        pins.len(),
        pins.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn panicking_future_still_drains_pg_cleanup_queue() {
        let _lock = db::test_cleanup_lock().lock().await;
        let panic_res = AssertUnwindSafe(run_with_pg_cleanup(async {
            let _guard = db::mock_pg_guard("pv_panic_drain_test");
            panic!("simulated scenario assertion panic");
        }))
        .catch_unwind()
        .await;
        assert!(panic_res.is_err(), "original panic must still propagate");
        assert_eq!(
            db::pending_cleanup_count(),
            0,
            "pending PG cleanup queue must have been drained before propagating panic"
        );
    }
}

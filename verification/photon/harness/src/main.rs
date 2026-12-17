mod db;
mod fuzz;
mod minimize;
mod mutations;
mod runner;
mod scenarios;
mod synth;
mod trace;

use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::db::BackendConfig;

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
    /// Generate all deterministic conformance fixture traces.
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
    /// Generate reproducible regression traces for discovered Photon defects.
    Regressions {
        #[arg(long, default_value = "sqlite")]
        backend: String,
        #[arg(long)]
        pg_url: Option<String>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 60)]
        probe_rounds: usize,
    },
    /// Run all 12 isolated mutation positive controls against `photon-validator`.
    Mutations {
        #[arg(long)]
        validator: PathBuf,
    },
    /// Automatically minimize a failing trace while preserving its divergence.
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
        other => anyhow::bail!("unsupported backend '{other}' (expected sqlite or postgres)"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let start = Instant::now();
    match cli.cmd {
        Command::Fixtures {
            backend,
            pg_url,
            out_dir,
        } => {
            let cfg = parse_backend(&backend, pg_url)?;
            let files = scenarios::generate_all_fixtures(&cfg, &out_dir).await?;
            println!(
                "Generated {} deterministic fixture traces [{}] in {:.2}s",
                files.len(),
                cfg.name(),
                start.elapsed().as_secs_f64()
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
        Command::Regressions {
            backend,
            pg_url,
            out_dir,
            probe_rounds,
        } => {
            let cfg = parse_backend(&backend, pg_url)?;
            let mut files = scenarios::generate_regression_traces(&cfg, &out_dir).await?;
            if let Some(trace) =
                scenarios::probe_sig_lookup_non_atomic_context(&cfg, probe_rounds).await?
            {
                let p = out_dir.join(format!(
                    "{}_reg03_sig_lookup_non_atomic_context.jsonl",
                    cfg.name()
                ));
                trace.write_to(&p)?;
                files.push(p.to_string_lossy().into_owned());
                println!(
                    "Captured live concurrent non-atomic signature lookup regression at {}",
                    p.display()
                );
            } else {
                println!(
                    "Note: concurrent non-atomic signature lookup race did not trigger within {probe_rounds} rounds on [{}]",
                    cfg.name()
                );
            }
            println!(
                "Generated {} regression traces [{}] in {:.2}s",
                files.len(),
                cfg.name(),
                start.elapsed().as_secs_f64()
            );
        }
        Command::Mutations { validator } => {
            let outcomes = mutations::run_all_mutations(&validator).await?;
            let detected = outcomes.iter().filter(|o| o.detected_by_validator).count();
            for o in &outcomes {
                let status = if o.detected_by_validator {
                    "DETECTED"
                } else {
                    "SURVIVED"
                };
                println!(
                    "  {status:8} {}  {}  ({})",
                    o.id, o.description, o.validator_reason
                );
            }
            println!(
                "Mutation positive controls: {detected}/{} detected in {:.2}s",
                outcomes.len(),
                start.elapsed().as_secs_f64()
            );
            if detected != outcomes.len() {
                anyhow::bail!(
                    "{} mutation(s) survived trace validation",
                    outcomes.len() - detected
                );
            }
        }
        Command::Minimize {
            validator,
            input,
            output,
        } => {
            let res = minimize::minimize_trace(&validator, &input, &output)?;
            println!(
                "Minimized {} -> {} lines ({}) -> {}",
                res.original_lines,
                res.minimized_lines,
                res.divergence_reason,
                output.display()
            );
        }
    }
    Ok(())
}

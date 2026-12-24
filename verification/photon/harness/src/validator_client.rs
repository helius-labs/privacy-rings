//! Shared structured client for invoking `photon-validator --json`.
//!
//! Distinguishes cleanly between:
//! - `Pass`: exit 0 with structured `status = "ok"` summary
//! - `Divergence`: exit 1 with structured `kind = "divergence"` + `op`/`field`/`reason`
//! - `ParseError`: exit 2 with structured `kind = "parse_error"`
//! - `Err(...)`: process crash, signal, non-JSON output, or unexpected exit status
//!   (such as `/usr/bin/false`), which never earns mutation or minimization credit.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context as _, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct TraceStatJson {
    pub file: String,
    pub scenario: String,
    pub steps: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidatorPass {
    pub traces: usize,
    pub steps: usize,
    pub queries: usize,
    pub merkle_checks: usize,
    pub results: Vec<TraceStatJson>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ValidatorFailure {
    pub kind: String,
    pub file: String,
    pub scenario: String,
    pub backend: String,
    pub line: usize,
    pub step: usize,
    pub op: String,
    pub field: String,
    pub reason: String,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone)]
pub enum ValidatorOutcome {
    Pass(ValidatorPass),
    Divergence(ValidatorFailure),
    ParseError(ValidatorFailure),
}

pub fn run_validator(validator_bin: &Path, trace_paths: &[&Path]) -> Result<ValidatorOutcome> {
    if trace_paths.is_empty() {
        bail!("run_validator called with no trace paths");
    }
    let out = Command::new(validator_bin)
        .arg("--json")
        .args(trace_paths)
        .output()
        .with_context(|| format!("execute validator {}", validator_bin.display()))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let code = out.status.code();

    match code {
        Some(0) => {
            let pass: ValidatorPass = serde_json::from_str(&stdout).with_context(|| {
                format!(
                    "validator exited 0 without valid JSON pass payload (stdout={stdout:?}, stderr={stderr:?})"
                )
            })?;
            Ok(ValidatorOutcome::Pass(pass))
        }
        Some(1) => {
            let fail: ValidatorFailure = serde_json::from_str(&stdout).with_context(|| {
                format!(
                    "validator exited 1 without valid JSON divergence payload (process crash or non-validator binary? stdout={stdout:?}, stderr={stderr:?})"
                )
            })?;
            if fail.kind != "divergence" {
                bail!(
                    "validator exited 1 with non-divergence kind '{}' (reason: {})",
                    fail.kind,
                    fail.reason
                );
            }
            Ok(ValidatorOutcome::Divergence(fail))
        }
        Some(2) => {
            let fail: ValidatorFailure = serde_json::from_str(&stdout).with_context(|| {
                format!(
                    "validator exited 2 without valid JSON parse_error payload (stdout={stdout:?}, stderr={stderr:?})"
                )
            })?;
            if fail.kind != "parse_error" {
                bail!(
                    "validator exited 2 with unexpected kind '{}' (reason: {})",
                    fail.kind,
                    fail.reason
                );
            }
            Ok(ValidatorOutcome::ParseError(fail))
        }
        other => {
            bail!(
                "validator exited abnormally with status {other:?} (stdout={stdout:?}, stderr={stderr:?})"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_validator_failing_executable() {
        let tmp = std::env::temp_dir().join(format!(
            "photon_validator_client_test_{}.jsonl",
            rand::random::<u64>()
        ));
        std::fs::write(&tmp, "{}\n").unwrap();
        let res = run_validator(Path::new("/usr/bin/false"), &[tmp.as_path()]);
        let _ = std::fs::remove_file(&tmp);
        assert!(
            res.is_err(),
            "a crashing/non-validator binary like /usr/bin/false must return Err, not Divergence"
        );
    }
}

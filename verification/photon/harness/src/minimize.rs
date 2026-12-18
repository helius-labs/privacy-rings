//! Automatic delta-debugging trace minimizer (Finding #24).
//!
//! Uses `validator_client::run_validator` (`photon-validator --json`) so:
//! - Crashes, signals, `/usr/bin/false`, and exit-2 parse errors are NEVER
//!   treated as model divergences (they fail immediately with `Err`).
//! - Only genuine exit-1 structured `kind == "divergence"` failures are reduced,
//!   preserving the original `(op, field, reason, expected)` divergence signature
//!   throughout reduction.
//! - Temporary working files use random names with RAII cleanup on drop.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};

use crate::validator_client::{run_validator, ValidatorFailure, ValidatorOutcome};

pub struct MinimizeResult {
    pub original_lines: usize,
    pub minimized_lines: usize,
    pub op: String,
    pub field: String,
    pub divergence_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DivergenceKey {
    op: String,
    field: String,
    reason: String,
    expected: String,
}

impl From<&ValidatorFailure> for DivergenceKey {
    fn from(f: &ValidatorFailure) -> Self {
        Self {
            op: f.op.clone(),
            field: f.field.clone(),
            reason: f.reason.clone(),
            expected: f.expected.clone(),
        }
    }
}

struct OwnedTempFile(PathBuf);

impl OwnedTempFile {
    fn new(prefix: &str) -> Self {
        let nonce: u128 = rand::random();
        Self(std::env::temp_dir().join(format!("{prefix}-{nonce:032x}.jsonl")))
    }
}

impl Drop for OwnedTempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn check_candidate(
    validator_bin: &Path,
    lines: &[String],
    tmp_path: &Path,
) -> Result<Option<DivergenceKey>> {
    fs::write(tmp_path, lines.join("\n") + "\n")?;
    match run_validator(validator_bin, &[tmp_path])? {
        ValidatorOutcome::Pass(_) => Ok(None),
        ValidatorOutcome::Divergence(fail) => Ok(Some(DivergenceKey::from(&fail))),
        // A parse error during reduction is NOT a valid reduced divergence:
        // treat candidate as not matching the target divergence.
        ValidatorOutcome::ParseError(_) => Ok(None),
    }
}

pub fn minimize_trace(
    validator_bin: &Path,
    input_path: &Path,
    output_path: &Path,
) -> Result<MinimizeResult> {
    let raw = fs::read_to_string(input_path)
        .with_context(|| format!("read failing trace {}", input_path.display()))?;
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    let original_lines = lines.len();
    if original_lines < 2 {
        bail!("trace has fewer than 2 lines");
    }

    let tmp = OwnedTempFile::new("photon-minimize");
    fs::write(&tmp.0, lines.join("\n") + "\n")?;
    let target_key = match run_validator(validator_bin, &[tmp.0.as_path()])? {
        ValidatorOutcome::Pass(_) => {
            bail!("input trace already passes validation; nothing to minimize")
        }
        ValidatorOutcome::ParseError(err) => {
            bail!(
                "input trace failed schema/parse validation at line {} ({}): refusing to minimize malformed trace",
                err.line,
                err.reason
            )
        }
        ValidatorOutcome::Divergence(fail) => DivergenceKey::from(&fail),
    };

    // Pass 1: Binary-search earliest failing prefix (keep init at index 0).
    let mut lo = 2usize;
    let mut hi = lines.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if check_candidate(validator_bin, &lines[..mid], &tmp.0)?.as_ref() == Some(&target_key) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lines.truncate(lo);

    // Pass 2: Greedily drop single redundant lines OR paired (begin_batch, commit/abort_batch)
    // lines while preserving the exact original `(op, field, reason, expected)` divergence.
    let mut changed = true;
    while changed {
        changed = false;
        let mut idx = 1usize;
        while idx + 1 < lines.len() {
            if idx + 2 < lines.len() {
                let mut cand_pair = Vec::with_capacity(lines.len() - 2);
                cand_pair.extend_from_slice(&lines[..idx]);
                cand_pair.extend_from_slice(&lines[idx + 2..]);
                if check_candidate(validator_bin, &cand_pair, &tmp.0)?.as_ref() == Some(&target_key)
                {
                    lines = cand_pair;
                    changed = true;
                    continue;
                }
            }
            let mut candidate = Vec::with_capacity(lines.len() - 1);
            candidate.extend_from_slice(&lines[..idx]);
            candidate.extend_from_slice(&lines[idx + 1..]);
            if check_candidate(validator_bin, &candidate, &tmp.0)?.as_ref() == Some(&target_key) {
                lines = candidate;
                changed = true;
            } else {
                idx += 1;
            }
        }
    }

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_path, lines.join("\n") + "\n")?;

    Ok(MinimizeResult {
        original_lines,
        minimized_lines: lines.len(),
        op: target_key.op,
        field: target_key.field,
        divergence_reason: target_key.reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimizer_rejects_crashing_or_false_validator() {
        let input = OwnedTempFile::new("photon-min-in");
        let output = OwnedTempFile::new("photon-min-out");
        fs::write(&input.0, "{\"schema_version\":1,\"kind\":\"init\"}\n{}\n").unwrap();
        let res = minimize_trace(Path::new("/usr/bin/false"), &input.0, &output.0);
        assert!(
            res.is_err(),
            "minimizer must refuse to accept /usr/bin/false as a model divergence"
        );
    }
}

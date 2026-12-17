//! Automatic delta-debugging trace minimizer (Phase 6).
//!
//! Given a failing JSONL trace and the path to `photon-validator`, reduces the
//! trace to a minimal reproducible failing history while preserving the
//! original divergence category.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context as _, Result};

pub struct MinimizeResult {
    pub original_lines: usize,
    pub minimized_lines: usize,
    pub divergence_reason: String,
}

fn validator_failure_signature(
    validator_bin: &Path,
    lines: &[String],
    tmp_path: &Path,
) -> Result<Option<(String, String)>> {
    fs::write(tmp_path, lines.join("\n") + "\n")?;
    let out = Command::new(validator_bin)
        .arg(tmp_path)
        .output()
        .with_context(|| format!("run validator {}", validator_bin.display()))?;
    if out.status.success() {
        return Ok(None);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let reason = stderr
        .lines()
        .find(|l| l.trim_start().starts_with("reason:"))
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| {
            stderr
                .lines()
                .next()
                .unwrap_or("unknown failure")
                .to_string()
        });
    // Capture both `reason:` and the full `expected:` block so minimization
    // preserves the exact original divergence rather than collapsing into a
    // different error such as `noDataIndexed`.
    let expected = stderr
        .split_once("  expected:")
        .map(|(_, rest)| {
            rest.split_once("\n  actual:")
                .map(|(exp, _)| exp.trim().to_string())
                .unwrap_or_else(|| rest.trim().to_string())
        })
        .unwrap_or_default();
    Ok(Some((reason, expected)))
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

    let tmp_path =
        std::env::temp_dir().join(format!("photon-minimize-{}.jsonl", std::process::id()));

    let Some(target_sig) = validator_failure_signature(validator_bin, &lines, &tmp_path)? else {
        let _ = fs::remove_file(&tmp_path);
        bail!("input trace already passes validation; nothing to minimize");
    };

    // Pass 1: Binary-search earliest failing prefix (keep init at index 0).
    let mut lo = 2usize;
    let mut hi = lines.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if validator_failure_signature(validator_bin, &lines[..mid], &tmp_path)?.as_ref()
            == Some(&target_sig)
        {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lines.truncate(lo);

    // Pass 2: Greedily drop single redundant lines OR paired (begin_batch, commit/abort_batch)
    // lines while preserving the exact (reason, expected) divergence.
    let mut changed = true;
    while changed {
        changed = false;
        let mut idx = 1usize;
        while idx + 1 < lines.len() {
            // Try removing a pair (e.g. begin_batch + commit_batch) first
            if idx + 2 < lines.len() {
                let mut cand_pair = Vec::with_capacity(lines.len() - 2);
                cand_pair.extend_from_slice(&lines[..idx]);
                cand_pair.extend_from_slice(&lines[idx + 2..]);
                if validator_failure_signature(validator_bin, &cand_pair, &tmp_path)?.as_ref()
                    == Some(&target_sig)
                {
                    lines = cand_pair;
                    changed = true;
                    continue;
                }
            }
            let mut candidate = Vec::with_capacity(lines.len() - 1);
            candidate.extend_from_slice(&lines[..idx]);
            candidate.extend_from_slice(&lines[idx + 1..]);
            if validator_failure_signature(validator_bin, &candidate, &tmp_path)?.as_ref()
                == Some(&target_sig)
            {
                lines = candidate;
                changed = true;
            } else {
                idx += 1;
            }
        }
    }

    let _ = fs::remove_file(&tmp_path);
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(output_path, lines.join("\n") + "\n")?;

    Ok(MinimizeResult {
        original_lines,
        minimized_lines: lines.len(),
        divergence_reason: target_sig.0,
    })
}

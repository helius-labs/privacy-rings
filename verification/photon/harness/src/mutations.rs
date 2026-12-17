//! Isolated negative-control mutation suite (M01..M20 — Findings #22, #29).
//!
//! Reuses REAL validated baseline traces produced against unmodified Photon,
//! verifies every baseline PASSES `photon-validator --json` before mutation,
//! mutates ONE specific fact per control, and requires `photon-validator --json`
//! to report a structured `kind == "divergence"` matching the exact expected
//! `op` AND `field`.
//!
//! Process errors, crashes, `/usr/bin/false`, and parse errors NEVER count as
//! mutation detections.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use serde_json::Value;

use crate::db::BackendConfig;
use crate::manifest::{verify_manifest_coverage, EXPECTED_MUTATIONS};
use crate::scenarios::{
    checkpoints, core, history, ingestion, nullifier_proofs, snapshots, state_proofs,
};
use crate::trace::TraceWriter;
use crate::validator_client::{run_validator, ValidatorOutcome};

#[derive(Debug, Clone)]
pub struct MutationOutcome {
    pub id: &'static str,
    pub description: &'static str,
    pub detected_by_validator: bool,
    pub validator_detail: String,
}

struct OwnedTempDir(PathBuf);

impl OwnedTempDir {
    fn create(prefix: &str) -> Result<Self> {
        let nonce: u128 = rand::random();
        let path = std::env::temp_dir().join(format!("{prefix}-{nonce:032x}"));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type TraceMutator = Box<dyn FnOnce(&mut Vec<Value>) -> Result<()>>;

struct MutationCase {
    id: &'static str,
    description: &'static str,
    expected_op: &'static str,
    expected_field: &'static str,
    baseline: TraceWriter,
    mutate: TraceMutator,
}

fn parse_trace_lines(tw: &TraceWriter) -> Result<Vec<Value>> {
    tw.lines()
        .iter()
        .map(|l| serde_json::from_str::<Value>(l).context("parse baseline JSONL line"))
        .collect()
}

fn write_json_lines(path: &Path, lines: &[Value]) -> Result<()> {
    let mut out = String::new();
    for v in lines {
        out.push_str(&serde_json::to_string(v)?);
        out.push('\n');
    }
    fs::write(path, out)?;
    Ok(())
}

fn first_event_mut(lines: &mut [Value], pred: impl Fn(&Value) -> bool) -> Result<&mut Value> {
    lines
        .iter_mut()
        .find(|v| pred(v))
        .ok_or_else(|| anyhow::anyhow!("matching baseline event not found for mutation"))
}

pub async fn run_all_mutations(validator_bin: &Path) -> Result<Vec<MutationOutcome>> {
    let backend = BackendConfig::Sqlite;

    // Generate REAL baseline traces from our modular scenarios (never hand-crafted fakes).
    let base_s03 = core::s03_same_slot_sig_order_and_base58(&backend).await?;
    let base_s04 = core::s04_multi_event_tx_and_siblings(&backend).await?;
    let base_s05 = core::s05_repeated_and_multi_tags_and_messages(&backend).await?;
    let base_s06 = history::s06_multi_ring_and_visibility(&backend).await?;
    let base_s10 = ingestion::s10_abort_and_restart_after_commit(&backend).await?;
    let base_s12 = core::s12_pagination_edges_and_invalid_tokens(&backend).await?;
    let base_s14 = checkpoints::s14_wallet_sync_checkpoints_and_min_ctx(&backend).await?;
    let base_s16 = state_proofs::s16_state_merkle_proofs_and_root_history(&backend).await?;
    let base_s19 = nullifier_proofs::s19_nullifier_tree_batches_and_cascades(&backend).await?;
    let snap_suite = snapshots::s17_snapshot_recovery_suite(&backend).await?;
    let base_s17_clean = snap_suite
        .into_iter()
        .find(|(id, _)| *id == "s17_snapshot_clean_restore_and_suffix")
        .expect("clean snapshot trace")
        .1;

    let clone_tw = |tw: &TraceWriter| TraceWriter::from_lines(tw.lines().to_vec());

    let cases: Vec<MutationCase> = vec![
        // M01: Base58 signature ordering instead of raw bytes
        MutationCase {
            id: "M01",
            description: "same-slot query returns sig_hi instead of sig_lo (base58 order bug)",
            expected_op: "query_by_tags",
            expected_field: "data",
            baseline: clone_tw(&base_s03),
            mutate: Box::new(|lines| {
                let p1 = first_event_mut(lines, |v| v["kind"] == "query_by_tags")?;
                // Replace page 1 item's signature with sig_hi (first byte 0x80 instead of 0x10)
                let sig = p1["actual"]["data"][0]["signature"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let swapped = format!("80{}", &sig[2..]);
                p1["actual"]["data"][0]["signature"] = Value::String(swapped.clone());
                p1["actual"]["data"][0]["events"][0]["signature"] = Value::String(swapped);
                Ok(())
            }),
        },
        // M02: Omit sibling event in multi-event tx
        MutationCase {
            id: "M02",
            description: "drop sibling event from multi-event transaction response",
            expected_op: "query_by_tags",
            expected_field: "data",
            baseline: clone_tw(&base_s04),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| v["kind"] == "query_by_tags")?;
                ev["actual"]["data"][0]["events"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
                Ok(())
            }),
        },
        // M03: Suppress pagination_token on non-final page
        MutationCase {
            id: "M03",
            description: "suppress pagination_token on a truncated non-final page",
            expected_op: "query_by_tags",
            expected_field: "pagination_token",
            baseline: clone_tw(&base_s12),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_tags" && !v["actual"]["pagination_token"].is_null()
                })?;
                ev["actual"]["pagination_token"] = Value::Null;
                Ok(())
            }),
        },
        // M04: Repeat boundary item on Page 2 (`>=` cursor bug instead of `>`)
        MutationCase {
            id: "M04",
            description: "repeat boundary transaction on page 2 (>= instead of >)",
            expected_op: "query_next_page_tags",
            expected_field: "data.len",
            baseline: clone_tw(&base_s12),
            mutate: Box::new(|lines| {
                let p1_last = lines
                    .iter()
                    .find(|v| {
                        v["kind"] == "query_by_tags" && !v["actual"]["pagination_token"].is_null()
                    })
                    .unwrap()["actual"]["data"][1]
                    .clone();
                let p2 = first_event_mut(lines, |v| v["kind"] == "query_next_page_tags")?;
                p2["actual"]["data"]
                    .as_array_mut()
                    .unwrap()
                    .insert(0, p1_last);
                Ok(())
            }),
        },
        // M05: Emit bogus pagination_token on exact-full final page
        MutationCase {
            id: "M05",
            description: "emit pagination_token on exact-full final page",
            expected_op: "query_next_page_tags",
            expected_field: "pagination_token",
            baseline: clone_tw(&base_s12),
            mutate: Box::new(|lines| {
                let p2 = first_event_mut(lines, |v| v["kind"] == "query_next_page_tags")?;
                let last = &p2["actual"]["data"].as_array().unwrap().last().unwrap();
                p2["actual"]["pagination_token"] = serde_json::json!({
                    "slot": last["slot"],
                    "signature": last["signature"],
                });
                Ok(())
            }),
        },
        // M06: Leak wrong-ring sibling event under ring filter
        MutationCase {
            id: "M06",
            description: "leak event with null ring_config under ring_prog_a filter",
            expected_op: "query_by_tags",
            expected_field: "data",
            baseline: clone_tw(&base_s06),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_tags" && !v["request"]["ring_filter"].is_null()
                })?;
                ev["actual"]["data"][0]["events"][0]["ring_config"] = Value::Null;
                Ok(())
            }),
        },
        // M07: Drop ring_config / ring_program_id on signature lookup (D1 regression!)
        MutationCase {
            id: "M07",
            description: "signature lookup drops ring_config and ring_program_id (D1)",
            expected_op: "query_by_signature",
            expected_field: "events[].transaction.ring_config",
            baseline: clone_tw(&base_s06),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_signature"
                        && v["actual"]["ok"] == true
                        && !v["actual"]["events"][0]["transaction"]["ring_config"].is_null()
                })?;
                ev["actual"]["events"][0]["transaction"]["ring_config"] = Value::Null;
                ev["actual"]["events"][0]["transaction"]["ring_program_id"] = Value::Null;
                Ok(())
            }),
        },
        // M08: Return message-tag match in getEncryptedUtxosByTags
        MutationCase {
            id: "M08",
            description: "encrypted UTXOs returns a fabricated item for a message-only tag",
            expected_op: "query_encrypted_utxos",
            expected_field: "data.len",
            baseline: clone_tw(&base_s05),
            mutate: Box::new(|lines| {
                let sample = lines
                    .iter()
                    .find(|v| {
                        v["kind"] == "query_encrypted_utxos"
                            && !v["actual"]["data"].as_array().unwrap().is_empty()
                    })
                    .unwrap()["actual"]["data"][0]
                    .clone();
                let empty_msg_query = first_event_mut(lines, |v| {
                    v["kind"] == "query_encrypted_utxos"
                        && v["actual"]["data"].as_array().unwrap().is_empty()
                })?;
                empty_msg_query["actual"]["data"]
                    .as_array_mut()
                    .unwrap()
                    .push(sample);
                Ok(())
            }),
        },
        // M09 (aligned with source-mutations.py!): Ignore upper `lte` slot bound
        MutationCase {
            id: "M09",
            description: "upper slot bound (lte: 10) ignored, returning slot-20 transaction",
            expected_op: "query_by_tags",
            expected_field: "data.len",
            baseline: clone_tw(&base_s14),
            mutate: Box::new(|lines| {
                let slot20_item = lines
                    .iter()
                    .find(|v| {
                        v["kind"] == "resume_from_checkpoint_tags"
                            && v["actual"]["ok"] == true
                            && !v["actual"]["data"].as_array().unwrap().is_empty()
                    })
                    .unwrap()["actual"]["data"][0]
                    .clone();
                let capped = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_tags" && v["request"]["slot_filter"]["lte"] == 10
                })?;
                capped["actual"]["data"]
                    .as_array_mut()
                    .unwrap()
                    .push(slot20_item);
                Ok(())
            }),
        },
        // M10: Expose uncommitted batch during begin_batch before commit
        MutationCase {
            id: "M10",
            description: "expose uncommitted slot-20 transaction before commit (dirty read)",
            expected_op: "concurrent_query_by_tags",
            expected_field: "snapshot",
            baseline: clone_tw(&base_s10),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| v["kind"] == "concurrent_query_by_tags")?;
                ev["actual"]["context"]["slot"] = serde_json::json!(20);
                Ok(())
            }),
        },
        // M11 (aligned with source-mutations.py!): Duplicate tx on multi-tag match (SQL DISTINCT bug)
        MutationCase {
            id: "M11",
            description: "duplicate transaction in tag query response (SQL DISTINCT removed)",
            expected_op: "query_by_tags",
            expected_field: "data.len",
            baseline: clone_tw(&base_s05),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| v["kind"] == "query_by_tags")?;
                let dup = ev["actual"]["data"][0].clone();
                ev["actual"]["data"].as_array_mut().unwrap().insert(0, dup);
                Ok(())
            }),
        },
        // M12: Ignore minContextSlot freshness gate
        MutationCase {
            id: "M12",
            description: "ignore minContextSlot gate and return ok instead of minimum_context_slot",
            expected_op: "query_by_tags",
            expected_field: "result_status",
            baseline: clone_tw(&base_s14),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_tags"
                        && v["actual"]["ok"] == false
                        && v["actual"]["error_kind"] == "minimum_context_slot"
                })?;
                ev["actual"] = serde_json::json!({
                    "ok": true,
                    "context": { "slot": 15, "block_time": 150 },
                    "output_tree_id": 1,
                    "data": [],
                    "pagination_token": null,
                });
                Ok(())
            }),
        },
        // M13: Corrupt State Merkle Proof root (Finding #4)
        MutationCase {
            id: "M13",
            description: "corrupt state Merkle proof root byte",
            expected_op: "check_merkle_proofs",
            expected_field: "proofs[].root",
            baseline: clone_tw(&base_s16),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "check_merkle_proofs" && v["actual"]["ok"] == true
                })?;
                let root = ev["actual"]["proofs"][0]["root"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let flipped = if let Some(rest) = root.strip_prefix("ff") {
                    format!("00{rest}")
                } else {
                    format!("ff{}", &root[2..])
                };
                ev["actual"]["proofs"][0]["root"] = Value::String(flipped);
                Ok(())
            }),
        },
        // M14: Corrupt State Merkle Proof authentication path sibling (Finding #4)
        MutationCase {
            id: "M14",
            description: "corrupt state Merkle proof authentication path sibling",
            expected_op: "check_merkle_proofs",
            expected_field: "proofs[].path",
            baseline: clone_tw(&base_s16),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "check_merkle_proofs" && v["actual"]["ok"] == true
                })?;
                ev["actual"]["proofs"][0]["path"][0] = Value::String("ab".repeat(32));
                Ok(())
            }),
        },
        // M15: Corrupt State Merkle Proof root_index (e.g. hardcoded 42 or slot % 500; Finding #5)
        MutationCase {
            id: "M15",
            description:
                "state Merkle proof returns wrong root_index (42 instead of dense history index)",
            expected_op: "check_merkle_proofs",
            expected_field: "proofs[].root_index",
            baseline: clone_tw(&base_s16),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "check_merkle_proofs" && v["actual"]["ok"] == true
                })?;
                ev["actual"]["proofs"][0]["root_index"] = serde_json::json!(42);
                Ok(())
            }),
        },
        // M16: Corrupt State Merkle Proof root_seq (Finding #5)
        MutationCase {
            id: "M16",
            description: "state Merkle proof returns stale root_seq",
            expected_op: "check_merkle_proofs",
            expected_field: "proofs[].root_seq",
            baseline: clone_tw(&base_s16),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "check_merkle_proofs" && v["actual"]["ok"] == true
                })?;
                ev["actual"]["proofs"][0]["root_seq"] = serde_json::json!(999);
                Ok(())
            }),
        },
        // M17: Corrupt Non-Inclusion Proof low_element_index on non-empty indexed nullifier tree (Findings #6, #7)
        MutationCase {
            id: "M17",
            description:
                "corrupt non-inclusion low_element_index after real nullifier batch updates",
            expected_op: "check_non_inclusion",
            expected_field: "proofs[].low_element_index",
            baseline: clone_tw(&base_s19),
            mutate: Box::new(|lines| {
                let ev = lines
                    .iter_mut()
                    .rev()
                    .find(|v| v["kind"] == "check_non_inclusion" && v["actual"]["ok"] == true)
                    .ok_or_else(|| anyhow::anyhow!("non-empty non-inclusion event not found"))?;
                let orig = ev["actual"]["proofs"][0]["low_element_index"]
                    .as_u64()
                    .unwrap();
                ev["actual"]["proofs"][0]["low_element_index"] = serde_json::json!(orig + 99);
                Ok(())
            }),
        },
        // M18: Corrupt Non-Inclusion Proof root (Finding #6)
        MutationCase {
            id: "M18",
            description: "corrupt non-inclusion proof root after real nullifier batch updates",
            expected_op: "check_non_inclusion",
            expected_field: "proofs[].root",
            baseline: clone_tw(&base_s19),
            mutate: Box::new(|lines| {
                let ev = lines
                    .iter_mut()
                    .rev()
                    .find(|v| v["kind"] == "check_non_inclusion" && v["actual"]["ok"] == true)
                    .ok_or_else(|| anyhow::anyhow!("non-empty non-inclusion event not found"))?;
                ev["actual"]["proofs"][0]["root"] = Value::String("cd".repeat(32));
                Ok(())
            }),
        },
        // M19: Clean snapshot restore drops ring registration (Finding #10)
        MutationCase {
            id: "M19",
            description: "clean snapshot restore omits ring_program_id (lost ring registration)",
            expected_op: "query_by_tags",
            expected_field: "data",
            baseline: clone_tw(&base_s17_clean),
            mutate: Box::new(|lines| {
                let ev = first_event_mut(lines, |v| {
                    v["kind"] == "query_by_tags" && !v["request"]["ring_filter"].is_null()
                })?;
                ev["actual"]["data"][0]["events"][0]["ring_program_id"] = Value::Null;
                Ok(())
            }),
        },
        // M20: Post-commit concurrent observation followed by abort_batch (Finding #20)
        MutationCase {
            id: "M20",
            description: "concurrent read observes post-commit slot 20 followed by abort_batch",
            expected_op: "abort_batch",
            expected_field: "pending_commit",
            baseline: clone_tw(&base_s10),
            mutate: Box::new(|lines| {
                // Find the slot-20 post-commit response from the end of s10 so it's a genuine post-commit view!
                let post_actual = lines
                    .iter()
                    .rev()
                    .find(|v| v["kind"] == "query_by_tags" && v["actual"]["context"]["slot"] == 20)
                    .ok_or_else(|| anyhow::anyhow!("slot-20 query not found in s10"))?["actual"]
                    .clone();
                let conc = first_event_mut(lines, |v| v["kind"] == "concurrent_query_by_tags")?;
                conc["overlap_commit"] = Value::Bool(true);
                conc["actual"] = post_actual;
                Ok(())
            }),
        },
    ];

    let mut ids = Vec::with_capacity(cases.len());
    for c in &cases {
        ids.push(c.id.to_string());
    }
    verify_manifest_coverage("mutation", EXPECTED_MUTATIONS, &ids)?;

    let work_dir = OwnedTempDir::create("photon-verify-mut")?;
    let mut outcomes = Vec::with_capacity(cases.len());

    for case in cases {
        let base_path = work_dir.0.join(format!("{}_baseline.jsonl", case.id));
        let mut_path = work_dir.0.join(format!("{}_mutated.jsonl", case.id));

        let mut lines = parse_trace_lines(&case.baseline)?;
        write_json_lines(&base_path, &lines)?;

        // 1. Control MUST pass BEFORE mutation (fail closed if baseline fails or validator crashes!).
        match run_validator(validator_bin, &[base_path.as_path()])? {
            ValidatorOutcome::Pass(_) => {}
            ValidatorOutcome::Divergence(f) => {
                bail!(
                    "baseline trace for {} unexpectedly diverged before mutation at line {} ({}.{}): {}",
                    case.id,
                    f.line,
                    f.op,
                    f.field,
                    f.reason
                );
            }
            ValidatorOutcome::ParseError(f) => {
                bail!(
                    "baseline trace for {} failed parse/schema validation: {}",
                    case.id,
                    f.reason
                );
            }
        }

        // 2. Apply single-fact mutation and require structured divergence on exact expected op & field.
        (case.mutate)(&mut lines)?;
        write_json_lines(&mut_path, &lines)?;

        let (detected, detail) = match run_validator(validator_bin, &[mut_path.as_path()])? {
            ValidatorOutcome::Pass(_) => (
                false,
                "SURVIVED: validator accepted mutated trace".to_string(),
            ),
            ValidatorOutcome::ParseError(f) => (
                false,
                format!(
                    "INVALID CONTROL: triggered parse_error instead of divergence ({})",
                    f.reason
                ),
            ),
            ValidatorOutcome::Divergence(f) => {
                let op_ok = f.op == case.expected_op;
                let field_ok = f.field == case.expected_field;
                if op_ok && field_ok {
                    (
                        true,
                        format!("op={} field={} ({})", f.op, f.field, f.reason),
                    )
                } else {
                    (
                        false,
                        format!(
                            "WRONG CAUSE: expected op={} field={}, got op={} field={} ({})",
                            case.expected_op, case.expected_field, f.op, f.field, f.reason
                        ),
                    )
                }
            }
        };

        outcomes.push(MutationOutcome {
            id: case.id,
            description: case.description,
            detected_by_validator: detected,
            validator_detail: detail,
        });
    }

    Ok(outcomes)
}

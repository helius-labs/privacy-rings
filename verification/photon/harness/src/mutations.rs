//! Isolated mutation testing — Positive Controls (Phase 7).
//!
//! Runs 12 deliberately buggy behaviors on top of real Photon SQLite execution
//! without modifying production semantics, and verifies that `photon-validator`
//! detects every single mutation.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context as _, Result};
use solana_pubkey::Pubkey;
use spr_indexer_api::{HistoryFilters, SlotFilter};

use crate::db::BackendConfig;
use crate::runner::{TagsQueryInput, TraceSession};
use crate::synth::{
    base58_reversed_sig_pair, field_hash, sig_bytes, tag_bytes, SynthBlock, SynthEvent,
    SynthEventKind, SynthMessage, SynthOutput, SynthRingReg, SynthTx,
};

#[derive(Debug, Clone)]
pub struct MutationOutcome {
    pub id: &'static str,
    pub description: &'static str,
    pub detected_by_validator: bool,
    pub validator_reason: String,
}

fn tree_a() -> Pubkey {
    Pubkey::new_from_array([0x31; 32])
}

fn ring_prog_a() -> Pubkey {
    Pubkey::new_from_array([0xA1; 32])
}

fn ring_prog_b() -> Pubkey {
    Pubkey::new_from_array([0xA2; 32])
}

fn mk_ev(
    first_leaf: u64,
    outputs: Vec<SynthOutput>,
    messages: Vec<SynthMessage>,
    kind: SynthEventKind,
) -> SynthEvent {
    SynthEvent {
        kind,
        output_tree: tree_a(),
        first_output_leaf_index: first_leaf,
        tx_viewing_pk: [0; 33],
        salt: [0; 16],
        outputs,
        messages,
        inputs: vec![],
    }
}

fn check_mutation(
    validator_bin: &Path,
    baseline_lines: &[String],
    mutated_lines: &[String],
    expected_reason_substr: &str,
    tmp: &Path,
) -> Result<(bool, String)> {
    // 1. Verify the unmutated baseline trace passes cleanly (prevents broken
    //    validators such as `/usr/bin/false` or broken baselines from passing).
    fs::write(tmp, baseline_lines.join("\n") + "\n")?;
    let base_out = Command::new(validator_bin)
        .arg(tmp)
        .output()
        .with_context(|| format!("run validator baseline {}", validator_bin.display()))?;
    let base_stdout = String::from_utf8_lossy(&base_out.stdout);
    if !base_out.status.success() || !base_stdout.contains("OK: validated 1 trace(s)") {
        let base_stderr = String::from_utf8_lossy(&base_out.stderr);
        bail!(
            "baseline trace failed validation before mutation (status={:?}): stdout={} stderr={}",
            base_out.status.code(),
            base_stdout.trim(),
            base_stderr.trim()
        );
    }

    // 2. Run the mutated trace and require a clean model divergence (exit 1)
    //    at the exact mutated line (never a crash, CLI error, or parse error).
    let expected_line = mutated_lines.len();
    fs::write(tmp, mutated_lines.join("\n") + "\n")?;
    let out = Command::new(validator_bin)
        .arg(tmp)
        .output()
        .with_context(|| format!("run validator {}", validator_bin.display()))?;
    if out.status.success() {
        return Ok((
            false,
            "SURVIVED (validator accepted mutated trace)".to_string(),
        ));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.code() != Some(1) {
        bail!(
            "validator exited abnormally on mutated trace (status={:?}): {}",
            out.status.code(),
            stderr.trim()
        );
    }
    let header = stderr.lines().next().unwrap_or_default();
    let expected_line_tag = format!(" line={expected_line} ");
    if !header.starts_with("FAIL  ") || !header.contains(&expected_line_tag) {
        bail!(
            "validator failed at unexpected location (expected line {expected_line}): {}",
            stderr.trim()
        );
    }
    let Some(reason_line) = stderr
        .lines()
        .find(|l| l.trim_start().starts_with("reason:"))
    else {
        bail!("validator failure lacked a reason line: {}", stderr.trim());
    };
    let reason = reason_line.trim().to_string();
    if reason.contains("trace parse/reduction error") || !reason.contains(expected_reason_substr) {
        bail!(
            "validator rejected mutated trace for unexpected reason (expected '{expected_reason_substr}'): {reason}"
        );
    }
    Ok((true, reason))
}

/// Mutates the last JSONL line's `actual` object in place and validates.
fn mutate_last_line(lines: &[String], f: impl FnOnce(&mut serde_json::Value)) -> Vec<String> {
    let mut out = lines.to_vec();
    let last = out.last_mut().expect("non-empty trace");
    let mut v: serde_json::Value = serde_json::from_str(last).expect("parse last trace line");
    f(&mut v);
    *last = serde_json::to_string(&v).expect("reserialize mutated trace line");
    out
}

pub async fn run_all_mutations(validator_bin: &Path) -> Result<Vec<MutationOutcome>> {
    let backend = BackendConfig::Sqlite;
    let tmp = std::env::temp_dir().join(format!("photon-mutation-{}.jsonl", std::process::id()));
    let mut results = Vec::new();

    // -----------------------------------------------------------------------
    // M01: Replace exclusive pagination boundary `>` with inclusive `>=`
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m01_inclusive_boundary", &[(tree_a(), 1, false)])
                .await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![
                SynthTx {
                    signature: sig_bytes(1, 1),
                    failed: false,
                    events: vec![mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(1, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                },
                SynthTx {
                    signature: sig_bytes(2, 2),
                    failed: false,
                    events: vec![mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(1, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                },
            ],
        })
        .await?;
        let p1 = s
            .query_by_tags(&TagsQueryInput {
                tags: vec![tag_bytes(1)],
                limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let p1_line: serde_json::Value =
            serde_json::from_str(s.trace.lines().last().unwrap()).unwrap();
        let first_item = p1_line["actual"]["data"][0].clone();
        s.query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            pagination_token: p1.pagination_token,
            limit: 1,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        // Inject inclusive boundary: page 2 returns boundary tx again!
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"] = serde_json::json!([first_item]);
            v["actual"]["pagination_token"] = p1_line["actual"]["pagination_token"].clone();
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryNextPageTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M01",
            description: "Replace exclusive pagination boundary `>` with inclusive `>=`",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M02: Sort signatures by base58 text instead of raw bytes
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m02_base58_sort", &[(tree_a(), 1, false)]).await?;
        let (lo_raw, hi_raw) = base58_reversed_sig_pair(42);
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![
                SynthTx {
                    signature: lo_raw,
                    failed: false,
                    events: vec![mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(2, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                },
                SynthTx {
                    signature: hi_raw,
                    failed: false,
                    events: vec![mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(2, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                },
            ],
        })
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            let arr = v["actual"]["data"].as_array_mut().unwrap();
            arr.reverse(); // base58 order reverses raw byte order for this pair
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M02",
            description: "Sort signatures by base58 text instead of raw bytes",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M03: Apply page limit to event rows instead of transactions (splits tx)
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m03_limit_on_events", &[(tree_a(), 1, false)]).await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![
                    mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(3, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    ),
                    mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(3, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    ),
                ],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 1,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            let evs = v["actual"]["data"][0]["events"].as_array_mut().unwrap();
            evs.truncate(1);
            v["actual"]["pagination_token"] = serde_json::json!({
                "slot": 10,
                "signature": hex::encode(sig_bytes(1, 1).as_ref()),
            });
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M03",
            description: "Apply page limit to event rows instead of transactions",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M04: Drop one sibling event from a multi-event transaction
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m04_drop_sibling", &[(tree_a(), 1, false)]).await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![
                    mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(4, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    ),
                    mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(2),
                            utxo_hash: field_hash(4, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    ),
                ],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"][0]["events"]
                .as_array_mut()
                .unwrap()
                .pop();
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M04",
            description: "Drop one sibling event from a matching transaction",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M05: Return only the first matching output for a repeated tag
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m05_first_output_only", &[(tree_a(), 1, false)]).await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![mk_ev(
                    0,
                    vec![
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(5, 1),
                            payload: vec![1],
                        },
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(5, 2),
                            payload: vec![2],
                        },
                    ],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .await?;
        s.query_encrypted_utxos(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"][0]["outputs"]
                .as_array_mut()
                .unwrap()
                .truncate(1);
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryEncryptedUtxos",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M05",
            description: "Return only the first matching output for a repeated tag",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M06: Omit message-tag matches
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m06_omit_message_tags", &[(tree_a(), 1, false)]).await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![mk_ev(
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(9),
                        utxo_hash: field_hash(6, 1),
                        payload: vec![1],
                    }],
                    vec![SynthMessage {
                        view_tag: tag_bytes(1),
                        payload: vec![99],
                    }],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"] = serde_json::json!([]);
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M06",
            description: "Omit message-tag matches in getShieldedTransactionsByTags",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M07: Ignore ring filter
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m07_ignore_ring_filter", &[(tree_a(), 1, false)])
                .await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![
                SynthTx {
                    signature: sig_bytes(1, 0),
                    failed: false,
                    events: vec![],
                    ring_regs: vec![SynthRingReg {
                        ring_program: ring_prog_a(),
                        authority: Pubkey::new_from_array([0xAA; 32]),
                    }],
                    add_noise_ix: false,
                },
                SynthTx {
                    signature: sig_bytes(2, 1),
                    failed: false,
                    events: vec![mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(7, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::RingTransact {
                            ring_program: ring_prog_a(),
                        },
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                },
            ],
        })
        .await?;
        let unfiltered = s
            .query_by_tags(&TagsQueryInput {
                tags: vec![tag_bytes(1)],
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        let unfiltered_line: serde_json::Value =
            serde_json::from_str(s.trace.lines().last().unwrap()).unwrap();
        assert_eq!(unfiltered.data.len(), 1);
        // Query for Ring B (must be empty), mutate response to return Ring A's data!
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            ring_program_id: Some(ring_prog_b()),
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"] = unfiltered_line["actual"]["data"].clone();
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M07",
            description: "Ignore ring_program_id filter on tag query",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M08: Publish indexed context slot before associated rows are visible
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m08_context_before_rows", &[(tree_a(), 1, false)])
                .await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![mk_ev(
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(8, 1),
                        payload: vec![1],
                    }],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .await?;
        let pending = s
            .begin_uncommitted_batch(&[SynthBlock {
                slot: 20,
                parent_slot: 10,
                block_time: 200,
                transactions: vec![SynthTx {
                    signature: sig_bytes(2, 2),
                    failed: false,
                    events: vec![mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(8, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                }],
            }])
            .await?;
        let _ = s
            .concurrent_query_by_tags(
                &TagsQueryInput {
                    tags: vec![tag_bytes(1)],
                    limit: 10,
                    ..Default::default()
                },
                false,
            )
            .await;
        // Mutate concurrent read to publish context.slot=20 while returning only slot 10's rows!
        let baseline = s.trace.lines().to_vec();
        s.abort_uncommitted_batch(pending).await?;
        let _ = s.finish().await;
        let mutated = mutate_last_line(&baseline, |v| {
            v["actual"]["context"]["slot"] = serde_json::json!(20);
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            &baseline,
            &mutated,
            "concurrent tag query violated snapshot isolation",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M08",
            description: "Publish context.slot=20 before slot 20's rows are visible",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M09: Advance wallet checkpoint beyond a capped read (skips slot 15!)
    // -----------------------------------------------------------------------
    {
        let mut s = TraceSession::start(
            &backend,
            "m09_checkpoint_beyond_cap",
            &[(tree_a(), 1, false)],
        )
        .await?;
        s.index_batch(&[
            SynthBlock {
                slot: 10,
                parent_slot: 9,
                block_time: 100,
                transactions: vec![SynthTx {
                    signature: sig_bytes(1, 1),
                    failed: false,
                    events: vec![mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(9, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                }],
            },
            SynthBlock {
                slot: 15,
                parent_slot: 10,
                block_time: 150,
                transactions: vec![SynthTx {
                    signature: sig_bytes(2, 2),
                    failed: false,
                    events: vec![mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(9, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                }],
            },
        ])
        .await?;
        // Capped read up to slot 10, then resume properly from gt=10, but buggy server treats checkpoint as gt=15 (dropping slot 15)!
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            slot_filter: SlotFilter {
                lte: Some(10),
                ..Default::default()
            },
            limit: 10,
            ..Default::default()
        })
        .await;
        s.resume_from_checkpoint_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            slot_filter: HistoryFilters::after_slot(10).slot,
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"] = serde_json::json!([]);
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on ResumeFromCheckpointTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M09",
            description: "Advance checkpoint past capped read (silently skipping slot 15)",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M10: Omit the final transaction in a batch
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m10_omit_final_tx", &[(tree_a(), 1, false)]).await?;
        s.index_batch(&[
            SynthBlock {
                slot: 10,
                parent_slot: 9,
                block_time: 100,
                transactions: vec![SynthTx {
                    signature: sig_bytes(1, 1),
                    failed: false,
                    events: vec![mk_ev(
                        0,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(10, 1),
                            payload: vec![1],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                }],
            },
            SynthBlock {
                slot: 11,
                parent_slot: 10,
                block_time: 110,
                transactions: vec![SynthTx {
                    signature: sig_bytes(2, 2),
                    failed: false,
                    events: vec![mk_ev(
                        1,
                        vec![SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(10, 2),
                            payload: vec![2],
                        }],
                        vec![],
                        SynthEventKind::Transact,
                    )],
                    ring_regs: vec![],
                    add_noise_ix: false,
                }],
            },
        ])
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"]["data"].as_array_mut().unwrap().pop();
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M10",
            description: "Omit the final transaction in an ingested batch",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M11: Duplicate a transaction during replay
    // -----------------------------------------------------------------------
    {
        let mut s =
            TraceSession::start(&backend, "m11_dup_on_replay", &[(tree_a(), 1, false)]).await?;
        let b1 = SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![SynthTx {
                signature: sig_bytes(1, 1),
                failed: false,
                events: vec![mk_ev(
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(11, 1),
                        payload: vec![1],
                    }],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        };
        s.index_block(&b1).await?;
        s.retry_batch(&[b1]).await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            let arr = v["actual"]["data"].as_array_mut().unwrap();
            let dup = arr[0].clone();
            arr.push(dup);
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M11",
            description: "Duplicate a transaction during block replay",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    // -----------------------------------------------------------------------
    // M12: Ignore minContextSlot
    // -----------------------------------------------------------------------
    {
        let mut s = TraceSession::start(
            &backend,
            "m12_ignore_min_context_slot",
            &[(tree_a(), 1, false)],
        )
        .await?;
        s.index_block(&SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![],
        })
        .await?;
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            min_context_slot: Some(50),
            limit: 10,
            ..Default::default()
        })
        .await;
        let trace = s.finish().await;
        let mutated = mutate_last_line(trace.lines(), |v| {
            v["actual"] = serde_json::json!({
                "ok": true,
                "context": { "slot": 10, "block_time": 100 },
                "output_tree_id": 1,
                "data": [],
                "pagination_token": null,
            });
        });
        let (detected, reason) = check_mutation(
            validator_bin,
            trace.lines(),
            &mutated,
            "observation divergence on QueryByTags",
            &tmp,
        )?;
        results.push(MutationOutcome {
            id: "M12",
            description: "Ignore minContextSlot and answer from stale snapshot",
            detected_by_validator: detected,
            validator_reason: reason,
        });
    }

    let _ = fs::remove_file(&tmp);
    Ok(results)
}

//! Deterministic challenging scenarios (Phase 6 & Phase 8) plus reproducible
//! regression traces for real discrepancies discovered in unmodified Photon.

use std::path::Path;

use anyhow::Result;
use photon_indexer::api::method::rings::{
    get_shielded_transactions_by_signature, get_shielded_transactions_by_tags,
};
use solana_pubkey::Pubkey;
use spr_indexer_api::{
    GetRingsByTagsRequest, GetShieldedTransactionsBySignatureRequest, Hash, HistoryFilters, Limit,
    PaginationToken, SerializableSignature, SlotFilter,
};

use crate::db::BackendConfig;
use crate::runner::{NullifiersQueryInput, TagsQueryInput, TraceSession};
use crate::synth::{
    base58_reversed_sig_pair, field_hash, proofless_payload, sig_bytes, tag_bytes, SynthBlock,
    SynthEvent, SynthEventKind, SynthInput, SynthMessage, SynthOutput, SynthRingReg, SynthTx,
};

fn tree_a() -> Pubkey {
    Pubkey::new_from_array([0x31; 32])
}

fn tree_b() -> Pubkey {
    Pubkey::new_from_array([0x32; 32])
}

fn ring_prog_a() -> Pubkey {
    Pubkey::new_from_array([0xA1; 32])
}

fn ring_prog_b() -> Pubkey {
    Pubkey::new_from_array([0xA2; 32])
}

fn default_trees() -> Vec<(Pubkey, u16, bool)> {
    vec![(tree_a(), 1, false), (tree_b(), 2, false)]
}

fn simple_transact_event(
    tree: Pubkey,
    first_leaf: u64,
    outputs: Vec<SynthOutput>,
    messages: Vec<SynthMessage>,
    inputs: Vec<SynthInput>,
    kind: SynthEventKind,
) -> SynthEvent {
    SynthEvent {
        kind,
        output_tree: tree,
        first_output_leaf_index: first_leaf,
        tx_viewing_pk: [0u8; 33],
        salt: [0u8; 16],
        outputs,
        messages,
        inputs,
    }
}

/// Generate all deterministic conformance fixture traces for `backend` into `out_dir`.
pub async fn generate_all_fixtures(backend: &BackendConfig, out_dir: &Path) -> Result<Vec<String>> {
    let mut written = Vec::new();
    let prefix = backend.name();

    macro_rules! run_case {
        ($name:expr, $fut:expr) => {{
            let trace = $fut.await?;
            let filename = format!("{prefix}_{}.jsonl", $name);
            let path = out_dir.join(&filename);
            trace.write_to(&path)?;
            written.push(path.to_string_lossy().into_owned());
        }};
    }

    run_case!("s01_empty_history", s01_empty_history(backend));
    run_case!(
        "s02_empty_blocks_and_skipped_slots",
        s02_empty_blocks_and_skipped_slots(backend)
    );
    run_case!(
        "s03_same_slot_sig_order_and_base58",
        s03_same_slot_sig_order_and_base58(backend)
    );
    run_case!(
        "s04_multi_event_tx_and_siblings",
        s04_multi_event_tx_and_siblings(backend)
    );
    run_case!(
        "s05_repeated_and_multi_tags_and_messages",
        s05_repeated_and_multi_tags_and_messages(backend)
    );
    run_case!(
        "s06_multi_ring_and_visibility",
        s06_multi_ring_and_visibility(backend)
    );
    run_case!(
        "s07_failed_txs_and_noise",
        s07_failed_txs_and_noise(backend)
    );
    run_case!(
        "s08_duplicate_replay_and_retries",
        s08_duplicate_replay_and_retries(backend)
    );
    run_case!(
        "s09_batch_partition_single",
        s09_batch_partitioning(backend, true)
    );
    run_case!(
        "s09_batch_partition_grouped",
        s09_batch_partitioning(backend, false)
    );
    run_case!(
        "s10_abort_and_restart_after_commit",
        s10_abort_and_restart_after_commit(backend)
    );
    run_case!(
        "s11_concurrent_reads_during_ingestion",
        s11_concurrent_reads_during_ingestion(backend)
    );
    run_case!(
        "s12_pagination_edges_and_invalid_tokens",
        s12_pagination_edges_and_invalid_tokens(backend)
    );
    run_case!(
        "s13_concurrent_ingestion_between_pages",
        s13_concurrent_ingestion_between_pages(backend)
    );
    run_case!(
        "s14_wallet_sync_checkpoints_and_min_ctx",
        s14_wallet_sync_checkpoints_and_min_ctx(backend)
    );
    run_case!(
        "s15_nullifiers_multi_tree_and_resume",
        s15_nullifiers_multi_tree_and_resume(backend)
    );
    run_case!(
        "s16_merkle_proofs_and_nullifier_queue",
        s16_merkle_proofs_and_nullifier_queue(backend)
    );
    run_case!(
        "s17_snapshot_live_baseline",
        s17_snapshot_recovery(backend, false)
    );
    run_case!(
        "s17_snapshot_restore_interrupted_and_suffix",
        s17_snapshot_recovery(backend, true)
    );
    run_case!(
        "s18_index_block_batch_atomic_rollback",
        s18_index_block_batch_atomic_rollback(backend)
    );

    Ok(written)
}

/// Generate reproducible regression traces for the real Photon discrepancies
/// discovered during verification. These traces intentionally FAIL Lean trace
/// validation against unmodified Photon until the underlying defects are fixed.
pub async fn generate_regression_traces(
    backend: &BackendConfig,
    out_dir: &Path,
) -> Result<Vec<String>> {
    let mut written = Vec::new();
    let prefix = backend.name();

    let t1 = reg01_sig_lookup_drops_ring_fields(backend).await?;
    let p1 = out_dir.join(format!("{prefix}_reg01_sig_lookup_drops_ring_fields.jsonl"));
    t1.write_to(&p1)?;
    written.push(p1.to_string_lossy().into_owned());

    let t2 = reg02_gte_zero_bypasses_first_slot_guard(backend).await?;
    let p2 = out_dir.join(format!(
        "{prefix}_reg02_gte_zero_bypasses_first_slot_guard.jsonl"
    ));
    t2.write_to(&p2)?;
    written.push(p2.to_string_lossy().into_owned());

    Ok(written)
}

// ---------------------------------------------------------------------------
// S01: Empty history
// ---------------------------------------------------------------------------
async fn s01_empty_history(backend: &BackendConfig) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(backend, "s01_empty_history", &default_trees()).await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(1, 1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_signature(sig_bytes(1, 1)).await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S02: Empty blocks & skipped slots
// ---------------------------------------------------------------------------
async fn s02_empty_blocks_and_skipped_slots(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s02_empty_blocks_and_skipped_slots",
        &default_trees(),
    )
    .await?;
    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 1000,
        transactions: vec![],
    })
    .await?;
    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("empty block query");
    // Skipped slots 11..49, next block at slot 50
    s.index_block(&SynthBlock {
        slot: 50,
        parent_slot: 10,
        block_time: 1040,
        transactions: vec![],
    })
    .await?;
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(p1.context.slot).slot,
        limit: 10,
        ..Default::default()
    })
    .await;
    // Now a real tx lands at slot 75 (skipped 51..74)
    let tx = SynthTx {
        signature: sig_bytes(2, 75),
        failed: false,
        events: vec![simple_transact_event(
            tree_a(),
            0,
            vec![SynthOutput {
                view_tag: tag_bytes(1),
                utxo_hash: field_hash(1, 100),
                payload: vec![1, 2, 3],
            }],
            vec![],
            vec![],
            SynthEventKind::Transact,
        )],
        ring_regs: vec![],
        add_noise_ix: false,
    };
    s.index_block(&SynthBlock {
        slot: 75,
        parent_slot: 50,
        block_time: 1065,
        transactions: vec![tx],
    })
    .await?;
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(50).slot,
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S03: Multiple txs in same slot; execution order != raw signature order != base58 order
// ---------------------------------------------------------------------------
async fn s03_same_slot_sig_order_and_base58(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s03_same_slot_sig_order_and_base58",
        &default_trees(),
    )
    .await?;
    let (sig_lo_raw, sig_hi_raw) = base58_reversed_sig_pair(7);
    let sig_mid = sig_bytes(0x40, 7);

    // Deliberately insert in reverse execution order: hi_raw, mid, lo_raw
    let blk = SynthBlock {
        slot: 20,
        parent_slot: 19,
        block_time: 2000,
        transactions: vec![
            SynthTx {
                signature: sig_hi_raw,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(5),
                        utxo_hash: field_hash(2, 1),
                        payload: vec![0xAA],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: sig_mid,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    1,
                    vec![SynthOutput {
                        view_tag: tag_bytes(5),
                        utxo_hash: field_hash(2, 2),
                        payload: vec![0xBB],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: sig_lo_raw,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    2,
                    vec![SynthOutput {
                        view_tag: tag_bytes(5),
                        utxo_hash: field_hash(2, 3),
                        payload: vec![0xCC],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
        ],
    };
    s.index_block(&blk).await?;

    // Full page checks exact raw-byte ordering (lo_raw, mid, hi_raw)
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(5)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(5)],
        limit: 10,
        ..Default::default()
    })
    .await;

    // Limit=1 paginates INSIDE the single slot 20!
    let mut tok = None;
    for step in 0..4 {
        let req = TagsQueryInput {
            tags: vec![tag_bytes(5)],
            pagination_token: tok,
            limit: 1,
            ..Default::default()
        };
        let page = if step == 0 {
            s.query_by_tags(&req).await
        } else {
            s.query_next_page_tags(&req).await
        };
        tok = page.and_then(|p| p.pagination_token);
        if tok.is_none() {
            break;
        }
    }
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S04: Multiple shielded events in one transaction (sibling preservation & order)
// ---------------------------------------------------------------------------
async fn s04_multi_event_tx_and_siblings(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s =
        TraceSession::start(backend, "s04_multi_event_tx_and_siblings", &default_trees()).await?;
    let sig = sig_bytes(0x10, 1);
    let blk = SynthBlock {
        slot: 30,
        parent_slot: 29,
        block_time: 3000,
        transactions: vec![SynthTx {
            signature: sig,
            failed: false,
            events: vec![
                SynthEvent {
                    kind: SynthEventKind::Transact,
                    output_tree: tree_a(),
                    first_output_leaf_index: 0,
                    tx_viewing_pk: [0x55; 33],
                    salt: [0x66; 16],
                    outputs: vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(3, 1),
                        payload: vec![1, 2],
                    }],
                    messages: vec![],
                    inputs: vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 1,
                        nullifier: field_hash(4, 1),
                    }],
                },
                SynthEvent {
                    kind: SynthEventKind::Deposit,
                    output_tree: tree_a(),
                    first_output_leaf_index: 1,
                    tx_viewing_pk: [0; 33],
                    salt: [0; 16],
                    outputs: vec![SynthOutput {
                        view_tag: tag_bytes(2),
                        utxo_hash: field_hash(3, 2),
                        payload: proofless_payload(500, 2),
                    }],
                    messages: vec![],
                    inputs: vec![],
                },
                SynthEvent {
                    kind: SynthEventKind::Transact,
                    output_tree: tree_b(),
                    first_output_leaf_index: 0,
                    tx_viewing_pk: [0; 33],
                    salt: [0; 16],
                    outputs: vec![SynthOutput {
                        view_tag: tag_bytes(3),
                        utxo_hash: field_hash(3, 3),
                        payload: vec![9, 8, 7],
                    }],
                    messages: vec![SynthMessage {
                        view_tag: tag_bytes(4),
                        payload: vec![0xDE, 0xAD],
                    }],
                    inputs: vec![],
                },
            ],
            ring_regs: vec![],
            add_noise_ix: true,
        }],
    };
    s.index_block(&blk).await?;

    // Matching only event 0's tag must return ALL 3 sibling events in order [0, 1, 2]
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 1,
        ..Default::default()
    })
    .await;
    // Matching only event 2's message tag must also return ALL 3 sibling events
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(4)],
        limit: 1,
        ..Default::default()
    })
    .await;
    // Encrypted UTXOs returns ONLY the matching output (NOT siblings)
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(2)],
        limit: 1,
        ..Default::default()
    })
    .await;
    // Signature lookup agrees completely for default-ring multi-event tx
    s.query_by_signature(sig).await;
    // Nullifier lookup returns all 3 sibling events
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(4, 1)],
        limit: 1,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S05: Repeated output tags, repeated message tags, multi-tag query deduplication
// ---------------------------------------------------------------------------
async fn s05_repeated_and_multi_tags_and_messages(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s05_repeated_and_multi_tags_and_messages",
        &default_trees(),
    )
    .await?;
    let blk = SynthBlock {
        slot: 40,
        parent_slot: 39,
        block_time: 4000,
        transactions: vec![
            // Tx1: repeated output tag(1) twice + tag(2) + message tag(3) twice
            SynthTx {
                signature: sig_bytes(0x11, 1),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(5, 1),
                            payload: vec![10],
                        },
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: field_hash(5, 2),
                            payload: vec![11],
                        },
                        SynthOutput {
                            view_tag: tag_bytes(2),
                            utxo_hash: field_hash(5, 3),
                            payload: vec![12],
                        },
                    ],
                    vec![
                        SynthMessage {
                            view_tag: tag_bytes(3),
                            payload: vec![20],
                        },
                        SynthMessage {
                            view_tag: tag_bytes(3),
                            payload: vec![21],
                        },
                    ],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            // Tx2: message-only tag(9), output has unrelated tag(8)
            SynthTx {
                signature: sig_bytes(0x12, 2),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    3,
                    vec![SynthOutput {
                        view_tag: tag_bytes(8),
                        utxo_hash: field_hash(5, 4),
                        payload: vec![30],
                    }],
                    vec![SynthMessage {
                        view_tag: tag_bytes(9),
                        payload: vec![40, 41],
                    }],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
        ],
    };
    s.index_block(&blk).await?;

    // Querying repeated + multiple tags must NOT duplicate Tx1
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1), tag_bytes(2), tag_bytes(3), tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Encrypted UTXOs for tag(1) must return BOTH matching outputs of Tx1 (not just the first!)
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Message-only tag(9): found by getShieldedTransactionsByTags, NOT by getEncryptedUtxosByTags
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(9)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(9)],
        limit: 10,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S06: Multi-ring transaction, registered vs unregistered rings, tags=[] rules
// ---------------------------------------------------------------------------
async fn s06_multi_ring_and_visibility(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s =
        TraceSession::start(backend, "s06_multi_ring_and_visibility", &default_trees()).await?;
    // Block 10: register Ring A (leave Ring B unregistered!)
    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x01, 10),
            failed: false,
            events: vec![],
            ring_regs: vec![SynthRingReg {
                ring_program: ring_prog_a(),
                authority: Pubkey::new_from_array([0xAA; 32]),
            }],
            add_noise_ix: false,
        }],
    })
    .await?;

    // Block 12: single Solana tx containing 3 events: Ring A (tag 1), Ring B (tag 2), Default (tag 1)
    let multi_ring_tx = SynthTx {
        signature: sig_bytes(0x02, 12),
        failed: false,
        events: vec![
            simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(6, 1),
                    payload: vec![1],
                }],
                vec![],
                vec![],
                SynthEventKind::RingTransact {
                    ring_program: ring_prog_a(),
                },
            ),
            simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(2),
                    utxo_hash: field_hash(6, 2),
                    payload: vec![2],
                }],
                vec![],
                vec![],
                SynthEventKind::RingDeposit {
                    ring_program: ring_prog_b(),
                },
            ),
            simple_transact_event(
                tree_a(),
                2,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(6, 3),
                    payload: vec![3],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            ),
        ],
        ring_regs: vec![],
        add_noise_ix: false,
    };
    s.index_block(&SynthBlock {
        slot: 12,
        parent_slot: 10,
        block_time: 120,
        transactions: vec![multi_ring_tx],
    })
    .await?;

    // Unfiltered tag(1): returns ALL 3 events; event 0 has ring_program_id=Some(A), event 1 has ring_config=Some(cfgB) & ring_program_id=None
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Filter by Ring A + tag(1): returns ONLY event 0
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        ring_program_id: Some(ring_prog_a()),
        limit: 10,
        ..Default::default()
    })
    .await;
    // Filter by Ring A + tag(2) (which only lives on Ring B!): must return EMPTY!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(2)],
        ring_program_id: Some(ring_prog_a()),
        limit: 10,
        ..Default::default()
    })
    .await;
    // Filter by unregistered Ring B with tags=[]: works via derived PDA!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        ring_program_id: Some(ring_prog_b()),
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![],
        ring_program_id: Some(ring_prog_b()),
        limit: 10,
        ..Default::default()
    })
    .await;
    // Empty tags WITHOUT ring_program_id must be rejected with validation_error
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        ring_program_id: None,
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![],
        ring_program_id: None,
        limit: 10,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S07: Failed transactions and non-Rings noise transactions
// ---------------------------------------------------------------------------
async fn s07_failed_txs_and_noise(backend: &BackendConfig) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(backend, "s07_failed_txs_and_noise", &default_trees()).await?;
    let failed_sig = sig_bytes(0x21, 1);
    let ok_sig = sig_bytes(0x22, 2);
    let blk = SynthBlock {
        slot: 15,
        parent_slot: 14,
        block_time: 150,
        transactions: vec![
            SynthTx {
                signature: failed_sig,
                failed: true,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(7),
                        utxo_hash: field_hash(7, 1),
                        payload: vec![0xFF],
                    }],
                    vec![],
                    vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 1,
                        nullifier: field_hash(7, 99),
                    }],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: ok_sig,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(7),
                        utxo_hash: field_hash(7, 2),
                        payload: vec![0x01],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: true,
            },
        ],
    };
    s.index_block(&blk).await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(7)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_signature(failed_sig).await;
    s.query_by_signature(ok_sig).await;
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(7, 99)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S08: Duplicate block delivery & identical batch retries
// ---------------------------------------------------------------------------
async fn s08_duplicate_replay_and_retries(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s08_duplicate_replay_and_retries",
        &default_trees(),
    )
    .await?;
    let b1 = SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x31, 1),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(8, 1),
                    payload: vec![1, 2],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    let b2 = SynthBlock {
        slot: 11,
        parent_slot: 10,
        block_time: 110,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x32, 2),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(8, 2),
                    payload: vec![3, 4],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    s.index_batch(&[b1.clone(), b2.clone()]).await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Replay identical batch via retry_batch AND replay single earlier block b1 via index_block!
    s.retry_batch(&[b1.clone(), b2.clone()]).await?;
    s.index_block(&b1).await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S09: Different batch partitionings of identical ordered history
// ---------------------------------------------------------------------------
async fn s09_batch_partitioning(
    backend: &BackendConfig,
    single_blocks: bool,
) -> Result<crate::trace::TraceWriter> {
    let label = if single_blocks {
        "s09_batch_partition_single"
    } else {
        "s09_batch_partition_grouped"
    };
    let mut s = TraceSession::start(backend, label, &default_trees()).await?;
    let blocks: Vec<SynthBlock> = (0u64..4)
        .map(|i| SynthBlock {
            slot: 100 + i * 3,
            parent_slot: if i == 0 { 99 } else { 100 + (i - 1) * 3 },
            block_time: 1000 + i64::try_from(i).unwrap() * 10,
            transactions: vec![SynthTx {
                signature: sig_bytes(0x40 + u8::try_from(i).unwrap(), i),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    i,
                    vec![SynthOutput {
                        view_tag: tag_bytes(10),
                        utxo_hash: field_hash(9, i + 1),
                        payload: vec![u8::try_from(i).unwrap()],
                    }],
                    vec![],
                    vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: i + 1,
                        nullifier: field_hash(10, i + 1),
                    }],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        })
        .collect();

    if single_blocks {
        for b in &blocks {
            s.index_block(b).await?;
        }
    } else {
        s.index_batch(&blocks[..2]).await?;
        s.index_batch(&blocks[2..]).await?;
    }

    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(10)],
        limit: 2,
        ..Default::default()
    })
    .await;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(10)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(10, 1), field_hash(10, 4)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S10: Interrupted ingestion before commit (abort) + restart after commit
// ---------------------------------------------------------------------------
async fn s10_abort_and_restart_after_commit(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s10_abort_and_restart_after_commit",
        &default_trees(),
    )
    .await?;
    let b1 = SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x50, 1),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(11, 1),
                    payload: vec![1],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    let b2 = SynthBlock {
        slot: 20,
        parent_slot: 10,
        block_time: 200,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x51, 2),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(11, 2),
                    payload: vec![2],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    s.index_block(&b1).await?;

    // Stage b2 inside a real DB transaction, verify concurrent reads see ONLY b1, then ROLLBACK!
    let pending = s.begin_uncommitted_batch(std::slice::from_ref(&b2)).await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.abort_uncommitted_batch(pending).await?;

    // After rollback, b2 is still completely invisible!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;

    // Now commit b2 cleanly, reopen fresh DB pool (restart), and verify persistence!
    let pending2 = s.begin_uncommitted_batch(&[b2]).await?;
    s.commit_uncommitted_batch(pending2).await?;
    s.reopen_db().await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S11: Concurrent queries during ingestion (pre-commit isolation + racing commit)
// ---------------------------------------------------------------------------
async fn s11_concurrent_reads_during_ingestion(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s11_concurrent_reads_during_ingestion",
        &default_trees(),
    )
    .await?;
    let b1 = SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x61, 1),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(12, 1),
                    payload: vec![1],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    let b2 = SynthBlock {
        slot: 20,
        parent_slot: 10,
        block_time: 200,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x62, 2),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(12, 2),
                    payload: vec![2],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    s.index_block(&b1).await?;

    // Phase A: Strictly before commit (writer holds uncommitted transaction with b2 inserted)
    let pending = s.begin_uncommitted_batch(&[b2]).await?;
    let q_in = TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    };
    let _ = s.concurrent_query_by_tags(&q_in, false).await;

    // Phase B: Spawn concurrent tag reader racing with `pending.commit()`
    let reader_conn = s.db.conn.clone();
    let wire_req = GetRingsByTagsRequest {
        tags: vec![Hash::from(tag_bytes(1))],
        limit: Some(Limit::new(10).unwrap()),
        ..Default::default()
    };
    let (commit_res, read_res) = tokio::join!(
        async move { pending.commit().await },
        get_shielded_transactions_by_tags(&reader_conn, wire_req),
    );
    // Record the concurrent read (allowed to see either pre-commit or post-commit snapshot,
    // NEVER a mixed or partial snapshot!) before recording commit_batch.
    s.record_concurrent_tags_result(&q_in, true, &read_res);
    s.trace.push(&serde_json::json!({
        "kind": "commit_batch",
        "ok": commit_res.is_ok(),
    }));
    commit_res?;

    // Post-commit read must deterministically see both b1 and b2
    s.query_by_tags(&q_in).await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S12: Pagination limits (1, 2, 1000), exact-full page, invalid tokens & limits
// ---------------------------------------------------------------------------
async fn s12_pagination_edges_and_invalid_tokens(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s12_pagination_edges_and_invalid_tokens",
        &default_trees(),
    )
    .await?;
    let b1 = SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: (0u64..4)
            .map(|i| SynthTx {
                signature: sig_bytes(0x10 + u8::try_from(i).unwrap(), i),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    i,
                    vec![SynthOutput {
                        view_tag: tag_bytes(22),
                        utxo_hash: field_hash(13, i + 1),
                        payload: vec![u8::try_from(i).unwrap()],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            })
            .collect(),
    };
    s.index_block(&b1).await?;

    // Limit = 2 -> page 1 has token, page 2 has exact 2 items and token = None!
    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(22)],
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("page 1");
    let _p2 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(22)],
            pagination_token: p1.pagination_token,
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("page 2");

    // Maximum supported limit = 1000
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(22)],
        limit: spr_indexer_api::PAGE_LIMIT,
        ..Default::default()
    })
    .await;

    // Invalid limits (0 and 1001)
    for bad_lim in [0u64, spr_indexer_api::PAGE_LIMIT + 1] {
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(22)],
            limit: bad_lim,
            ..Default::default()
        })
        .await;
    }

    // Noncanonical & invalid pagination tokens
    for bad_tok in [
        format!("1:010:{}", "1".repeat(64)),
        format!("2:10:{}", "1".repeat(64)),
        "1:10:not_base58_0OIl".to_string(),
        format!("1:18446744073709551616:{}", "1".repeat(64)),
    ] {
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(22)],
            raw_token_str: Some(bad_tok),
            limit: 2,
            ..Default::default()
        })
        .await;
    }

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S13: New blocks arriving between page 1 and page 2
// ---------------------------------------------------------------------------
async fn s13_concurrent_ingestion_between_pages(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s13_concurrent_ingestion_between_pages",
        &default_trees(),
    )
    .await?;
    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![
            SynthTx {
                signature: sig_bytes(0x01, 1),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(33),
                        utxo_hash: field_hash(14, 1),
                        payload: vec![1],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: sig_bytes(0x02, 2),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    1,
                    vec![SynthOutput {
                        view_tag: tag_bytes(33),
                        utxo_hash: field_hash(14, 2),
                        payload: vec![2],
                    }],
                    vec![],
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
            tags: vec![tag_bytes(33)],
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 1");

    // New block lands at slot 15 BEFORE page 2!
    s.index_block(&SynthBlock {
        slot: 15,
        parent_slot: 10,
        block_time: 150,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x03, 3),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                2,
                vec![SynthOutput {
                    view_tag: tag_bytes(33),
                    utxo_hash: field_hash(14, 3),
                    payload: vec![3],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    })
    .await?;

    let p2 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(33)],
            pagination_token: p1.pagination_token,
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 2");
    let _p3 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(33)],
            pagination_token: p2.pagination_token,
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 3");

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S14: Wallet sync, checkpoints, minContextSlot, nonzero starting slot, new tags
// ---------------------------------------------------------------------------
async fn s14_wallet_sync_checkpoints_and_min_ctx(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s14_wallet_sync_checkpoints_and_min_ctx",
        &default_trees(),
    )
    .await?;
    // History starts at nonzero slot 50!
    s.index_block(&SynthBlock {
        slot: 50,
        parent_slot: 49,
        block_time: 500,
        transactions: vec![
            SynthTx {
                signature: sig_bytes(0x01, 50),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(15, 1),
                        payload: vec![1],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: sig_bytes(0x02, 50),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    1,
                    vec![SynthOutput {
                        view_tag: tag_bytes(2), // unseen tag during initial scan
                        utxo_hash: field_hash(15, 2),
                        payload: vec![2],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
        ],
    })
    .await?;

    // Future minContextSlot (51 > 50) -> -32016
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        min_context_slot: Some(51),
        limit: 10,
        ..Default::default()
    })
    .await;
    // Exact minContextSlot (50 == 50) -> ok
    let scan1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            min_context_slot: Some(50),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("scan 1");
    // Stale minContextSlot (10 <= 50) -> ok
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        min_context_slot: Some(10),
        limit: 10,
        ..Default::default()
    })
    .await;

    // Resuming below first_block (50): gt=48 needs slot 49 < 50 -> rejected!
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(48).slot,
        limit: 10,
        ..Default::default()
    })
    .await;
    // Token at slot 49 < 50 -> rejected!
    s.query_next_page_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        pagination_token: Some(PaginationToken::new(49, sig_bytes(0x01, 1))),
        limit: 10,
        ..Default::default()
    })
    .await;
    // gt=49 needs slot 50 >= 50 -> accepted!
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(49).slot,
        limit: 10,
        ..Default::default()
    })
    .await;

    // New block arrives at slot 60
    s.index_block(&SynthBlock {
        slot: 60,
        parent_slot: 50,
        block_time: 600,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x03, 60),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                2,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(15, 3),
                    payload: vec![3],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    })
    .await?;

    // Resume tag(1) from scan1.context.slot (50) finds slot 60
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(scan1.context.slot).slot,
        limit: 10,
        ..Default::default()
    })
    .await;
    // Newly discovered tag(2) must scan from beginning (no gt filter) to see slot 50!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(2)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Slot range boundaries [gte=50, lt=60] excludes slot 60
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: SlotFilter {
            gte: Some(50),
            lt: Some(60),
            ..Default::default()
        },
        limit: 10,
        ..Default::default()
    })
    .await;

    // Upper slot bounds at i64::MAX succeed while i64::MAX + 1 fail SQL i64 binding
    // across all three paginated history endpoints.
    let i64_max = i64::MAX as u64;
    let i64_over = i64_max + 1;
    for (lt, lte) in [
        (Some(i64_max), None),
        (None, Some(i64_max)),
        (Some(i64_over), None),
        (None, Some(i64_over)),
    ] {
        let sf = SlotFilter {
            lt,
            lte,
            ..Default::default()
        };
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            slot_filter: sf,
            limit: 10,
            ..Default::default()
        })
        .await;
        s.query_encrypted_utxos(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            slot_filter: sf,
            limit: 10,
            ..Default::default()
        })
        .await;
        s.query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: vec![field_hash(15, 999)],
            slot_filter: sf,
            limit: 10,
            ..Default::default()
        })
        .await;
    }

    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S15: Nullifier queries across multiple trees, dedup, pagination, cross-stream resume
// ---------------------------------------------------------------------------
async fn s15_nullifiers_multi_tree_and_resume(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s15_nullifiers_multi_tree_and_resume",
        &default_trees(),
    )
    .await?;
    let n1 = field_hash(20, 1);
    let n2 = field_hash(20, 2);
    let n3 = field_hash(20, 3);
    let n_unspent = field_hash(20, 99);

    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x70, 1),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(21, 1),
                    payload: vec![1],
                }],
                vec![],
                vec![
                    SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 1,
                        nullifier: n1,
                    },
                    SynthInput {
                        tree: tree_b(),
                        input_queue_seq: 1,
                        nullifier: n2,
                    },
                ],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    })
    .await?;

    // Empty nullifiers rejected
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Matching both n1 and n2 in one tx must not duplicate it
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![n1, n2],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Unspent nullifier returns empty page and establishes checkpoint at slot 10
    let empty = s
        .query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: vec![n_unspent],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("empty nullifier scan");

    // Later spend at slot 25
    s.index_block(&SynthBlock {
        slot: 25,
        parent_slot: 10,
        block_time: 250,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x71, 2),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(21, 2),
                    payload: vec![2],
                }],
                vec![],
                vec![SynthInput {
                    tree: tree_a(),
                    input_queue_seq: 2,
                    nullifier: n3,
                }],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    })
    .await?;

    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![n1, n3],
        slot_filter: HistoryFilters::after_slot(empty.context.slot).slot,
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S16: Phase 8 Merkle inclusion proofs, slot-final root, nullifier queue & non-inclusion
// ---------------------------------------------------------------------------
async fn s16_merkle_proofs_and_nullifier_queue(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s16_merkle_proofs_and_nullifier_queue",
        &default_trees(),
    )
    .await?;
    let leaf0 = field_hash(30, 1);
    let leaf1 = field_hash(30, 2);
    let leaf2 = field_hash(30, 3);
    let nul1 = field_hash(31, 1);
    let nul2 = field_hash(31, 2);
    let absent_nul = field_hash(31, 999);

    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![
            SynthTx {
                signature: sig_bytes(0x80, 1),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: leaf0,
                            payload: vec![1],
                        },
                        SynthOutput {
                            view_tag: tag_bytes(1),
                            utxo_hash: leaf1,
                            payload: vec![2],
                        },
                    ],
                    vec![],
                    vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 1,
                        nullifier: nul1,
                    }],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
            SynthTx {
                signature: sig_bytes(0x81, 2),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    2,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: leaf2,
                        payload: vec![3],
                    }],
                    vec![],
                    vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 2,
                        nullifier: nul2,
                    }],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            },
        ],
    })
    .await?;

    // All three same-slot outputs share the slot-final root at root_seq = 10
    s.check_merkle_proofs(tree_a(), &[leaf0, leaf1, leaf2])
        .await;
    // Empty leaf list and out-of-field leaf fail closed (validate_proof_leaves)
    s.check_merkle_proofs(tree_a(), &[]).await;
    s.check_merkle_proofs(tree_a(), &[[0xff; 32]]).await;
    // Unknown leaf fails closed
    s.check_merkle_proofs(tree_a(), &[field_hash(30, 777)])
        .await;
    // Nullifier queue returns contiguous seq [1, 2], allows i64::MAX, and rejects i64::MAX + 1
    s.check_nullifier_queue(tree_a(), 1, 10).await;
    s.check_nullifier_queue(tree_a(), 2, 10).await;
    s.check_nullifier_queue(tree_a(), i64::MAX as u64, 10).await;
    s.check_nullifier_queue(tree_a(), (i64::MAX as u64) + 1, 10)
        .await;
    // Non-inclusion rejects empty leaves, out-of-field, reserved bounds (0 and p-1), and queued nul1
    s.check_non_inclusion(tree_a(), &[]).await;
    s.check_non_inclusion(tree_a(), &[[0xff; 32]]).await;
    s.check_non_inclusion(tree_a(), &[[0x00; 32]]).await;
    s.check_non_inclusion(
        tree_a(),
        &[photon_indexer::common::bn254::BN254_FIELD_SIZE_MINUS_ONE_BYTES],
    )
    .await;
    s.check_non_inclusion(tree_a(), &[nul1]).await;
    s.check_non_inclusion(tree_a(), &[absent_nul]).await;

    // Empty block at slot 20 advances context.slot to 20 while state tree root_seq stays 10!
    s.index_block(&SynthBlock {
        slot: 20,
        parent_slot: 10,
        block_time: 200,
        transactions: vec![],
    })
    .await?;
    s.check_merkle_proofs(tree_a(), &[leaf0, leaf2]).await;

    // Tree rotation: pause tree_b (id=2), introduce tree_c (id=3, unpaused) and check output_tree_id!
    let tree_c = Pubkey::new_from_array([0x33; 32]);
    s.set_tree_meta(&[
        (tree_a(), 1, false),
        (tree_b(), 2, true),
        (tree_c, 3, false),
    ])
    .await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ---------------------------------------------------------------------------
// S17: Phase 8 Snapshot recovery equivalence (Path A live vs Path B snapshot + retry + suffix)
// ---------------------------------------------------------------------------
async fn s17_snapshot_recovery(
    backend: &BackendConfig,
    via_snapshot: bool,
) -> Result<crate::trace::TraceWriter> {
    let label = if via_snapshot {
        "s17_snapshot_restore_interrupted_and_suffix"
    } else {
        "s17_snapshot_live_baseline"
    };
    let mut s = TraceSession::start(backend, label, &default_trees()).await?;

    let prefix = vec![
        SynthBlock {
            slot: 10,
            parent_slot: 9,
            block_time: 100,
            transactions: vec![
                // Non-Rings noise tx (stripped by snapshotter!)
                SynthTx {
                    signature: sig_bytes(0x01, 10),
                    failed: false,
                    events: vec![],
                    ring_regs: vec![],
                    add_noise_ix: true,
                },
                // Ring registration (kept by snapshotter!)
                SynthTx {
                    signature: sig_bytes(0x02, 10),
                    failed: false,
                    events: vec![],
                    ring_regs: vec![SynthRingReg {
                        ring_program: ring_prog_a(),
                        authority: Pubkey::new_from_array([0xAA; 32]),
                    }],
                    add_noise_ix: false,
                },
            ],
        },
        SynthBlock {
            slot: 15,
            parent_slot: 10,
            block_time: 150,
            transactions: vec![SynthTx {
                signature: sig_bytes(0x03, 15),
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(40, 1),
                        payload: vec![1, 2],
                    }],
                    vec![],
                    vec![SynthInput {
                        tree: tree_a(),
                        input_queue_seq: 1,
                        nullifier: field_hash(41, 1),
                    }],
                    SynthEventKind::RingTransact {
                        ring_program: ring_prog_a(),
                    },
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        },
        // Empty block preserved by snapshotter
        SynthBlock {
            slot: 18,
            parent_slot: 15,
            block_time: 180,
            transactions: vec![],
        },
    ];
    let suffix = vec![SynthBlock {
        slot: 25,
        parent_slot: 18,
        block_time: 250,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x04, 25),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                1,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(40, 2),
                    payload: vec![3, 4],
                }],
                vec![],
                vec![SynthInput {
                    tree: tree_a(),
                    input_queue_seq: 2,
                    nullifier: field_hash(41, 2),
                }],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    }];

    if via_snapshot {
        // Simulate interrupted snapshot recovery: first block applied before crash,
        // then full snapshot replayed idempotently from disk!
        s.index_block(&prefix[0]).await?;
        s.reopen_db().await?;
        s.restore_snapshot_via_disk(&prefix).await?;
        s.index_batch(&suffix).await?;
    } else {
        let mut all = prefix.clone();
        all.extend(suffix.clone());
        s.index_batch(&all).await?;
    }

    // Identical queries on both paths validate full observational + Merkle equivalence
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        ring_program_id: Some(ring_prog_a()),
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(41, 1), field_hash(41, 2)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.check_merkle_proofs(tree_a(), &[field_hash(40, 1), field_hash(40, 2)])
        .await;
    s.check_nullifier_queue(tree_a(), 1, 10).await;

    Ok(s.finish().await)
}

// ===========================================================================
// S18: Real `index_block_batch` atomicity under persistence failure
// ===========================================================================
/// Exercises the REAL `index_block_batch` with a second block whose output
/// collides on `(output_tree, leaf_index)` inside `persist_rings_transactions`
/// AFTER `index_block_metadatas` has already executed. Under a true single-TX
/// `index_block_batch`, `blocks` rolls back too and `context.slot` stays at 10;
/// if `blocks` were committed in a separate transaction (M08), `context.slot`
/// would leak to 20 with missing rows!
async fn s18_index_block_batch_atomic_rollback(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s18_index_block_batch_atomic_rollback",
        &default_trees(),
    )
    .await?;
    let b1 = SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x77, 1),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(77, 1),
                    payload: vec![1],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    s.index_block(&b1).await?;

    // Conflicting block at slot 20: distinct signature, but collides on
    // `(output_tree=tree_a, leaf_index=0)` -> fails inside `persist_rings_transactions`!
    let conflicting_b2 = SynthBlock {
        slot: 20,
        parent_slot: 10,
        block_time: 200,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x78, 2),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0, // duplicate leaf_index=0 triggers UNIQUE constraint failure!
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(77, 2),
                    payload: vec![2],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    };
    let (bad_info, _) = conflicting_b2.build();
    let res =
        photon_indexer::ingester::index_block_batch(&s.db.conn, &vec![bad_info], &s.rpc).await;
    assert!(
        res.is_err(),
        "conflicting leaf_index batch must fail inside persist_state_update"
    );

    // Since index_block_batch failed, committed state MUST still be at slot 10!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

// ===========================================================================
// REPRODUCIBLE REGRESSION TRACES FOR REAL PHOTON IMPLEMENTATION DEFECTS
// ===========================================================================

/// Regression 1 (Implementation Defect — Property 16 violation):
/// `get_shielded_transactions_by_signature` omits `ring_config` and
/// `LEFT JOIN ring_configs` from its SQL SELECT, silently returning
/// `ring_config = None, ring_program_id = None` for ring transactions while
/// `get_shielded_transactions_by_tags` returns both fields accurately!
async fn reg01_sig_lookup_drops_ring_fields(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "reg01_sig_lookup_drops_ring_fields",
        &default_trees(),
    )
    .await?;
    let ring_tx_sig = sig_bytes(0x91, 1);
    s.index_block(&SynthBlock {
        slot: 10,
        parent_slot: 9,
        block_time: 100,
        transactions: vec![
            SynthTx {
                signature: sig_bytes(0x90, 0),
                failed: false,
                events: vec![],
                ring_regs: vec![SynthRingReg {
                    ring_program: ring_prog_a(),
                    authority: Pubkey::new_from_array([0xAA; 32]),
                }],
                add_noise_ix: false,
            },
            SynthTx {
                signature: ring_tx_sig,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    0,
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(90, 1),
                        payload: vec![7],
                    }],
                    vec![],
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
    // History query succeeds and matches model (ring_config=Some(..), ring_program_id=Some(A))
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Signature query DROPS ring_config and ring_program_id -> Lean validator catches divergence!
    s.query_by_signature(ring_tx_sig).await;
    Ok(s.finish().await)
}

/// Regression 2 (Implementation Edge-Case Defect — Property 34):
/// On an index whose first indexed block is slot 50, `filters.slot.gte = Some(1)`
/// is rejected with `"the requested history precedes the indexed history"`,
/// whereas `filters.slot.gte = Some(0)` silently succeeds because
/// `ensure_resume_indexed` derives `needed` from `SlotFilter::floor()` which
/// maps `0u64.checked_sub(1)` to `None`!
async fn reg02_gte_zero_bypasses_first_slot_guard(
    backend: &BackendConfig,
) -> Result<crate::trace::TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "reg02_gte_zero_bypasses_first_slot_guard",
        &default_trees(),
    )
    .await?;
    s.index_block(&SynthBlock {
        slot: 50,
        parent_slot: 49,
        block_time: 500,
        transactions: vec![SynthTx {
            signature: sig_bytes(0x92, 50),
            failed: false,
            events: vec![simple_transact_event(
                tree_a(),
                0,
                vec![SynthOutput {
                    view_tag: tag_bytes(1),
                    utxo_hash: field_hash(91, 1),
                    payload: vec![8],
                }],
                vec![],
                vec![],
                SynthEventKind::Transact,
            )],
            ring_regs: vec![],
            add_noise_ix: false,
        }],
    })
    .await?;
    // gte=1 is properly rejected (first_block = 50)
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: SlotFilter {
            gte: Some(1),
            ..Default::default()
        },
        limit: 10,
        ..Default::default()
    })
    .await;
    // gte=0 silently succeeds on unmodified Photon -> Lean validator catches divergence!
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: SlotFilter {
            gte: Some(0),
            ..Default::default()
        },
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

/// Optional stress probe for Defect 3: `get_shielded_transactions_by_signature`
/// reads `extract_context(conn)` BEFORE `conn.begin()`. Under concurrent block
/// commits, it can return a transaction whose `slot > context.slot`!
/// Returns `Some(trace)` if a non-atomic observation is captured within `rounds`.
pub async fn probe_sig_lookup_non_atomic_context(
    backend: &BackendConfig,
    rounds: usize,
) -> Result<Option<crate::trace::TraceWriter>> {
    let mut s = TraceSession::start(
        backend,
        "reg03_sig_lookup_non_atomic_context",
        &default_trees(),
    )
    .await?;
    s.index_block(&SynthBlock {
        slot: 1,
        parent_slot: 0,
        block_time: 10,
        transactions: vec![],
    })
    .await?;

    for r in 0..rounds {
        let slot = u64::try_from(r + 2).unwrap();
        let sig = sig_bytes(0x95, slot);
        let blk = SynthBlock {
            slot,
            parent_slot: slot - 1,
            block_time: i64::try_from(slot * 10).unwrap(),
            transactions: vec![SynthTx {
                signature: sig,
                failed: false,
                events: vec![simple_transact_event(
                    tree_a(),
                    u64::try_from(r).unwrap(),
                    vec![SynthOutput {
                        view_tag: tag_bytes(1),
                        utxo_hash: field_hash(95, slot),
                        payload: vec![1],
                    }],
                    vec![],
                    vec![],
                    SynthEventKind::Transact,
                )],
                ring_regs: vec![],
                add_noise_ix: false,
            }],
        };
        let pending = s.begin_uncommitted_batch(&[blk]).await?;
        let conn = s.db.conn.clone();
        // Fire several concurrent signature lookups racing commit
        let (commit_res, r1, r2, r3, r4) = tokio::join!(
            async move { pending.commit().await },
            get_shielded_transactions_by_signature(
                &conn,
                GetShieldedTransactionsBySignatureRequest {
                    tx_signature: SerializableSignature(sig),
                }
            ),
            get_shielded_transactions_by_signature(
                &conn,
                GetShieldedTransactionsBySignatureRequest {
                    tx_signature: SerializableSignature(sig),
                }
            ),
            get_shielded_transactions_by_signature(
                &conn,
                GetShieldedTransactionsBySignatureRequest {
                    tx_signature: SerializableSignature(sig),
                }
            ),
            get_shielded_transactions_by_signature(
                &conn,
                GetShieldedTransactionsBySignatureRequest {
                    tx_signature: SerializableSignature(sig),
                }
            ),
        );
        for res in [&r1, &r2, &r3, &r4] {
            if let Ok(resp) = res {
                if resp
                    .transactions
                    .iter()
                    .any(|it| it.transaction.slot > resp.context.slot)
                {
                    s.record_concurrent_sig_result(sig, true, res);
                    s.trace.push(&serde_json::json!({
                        "kind": "commit_batch",
                        "ok": commit_res.is_ok(),
                    }));
                    commit_res?;
                    return Ok(Some(s.finish().await));
                }
            }
        }
        s.trace.push(&serde_json::json!({
            "kind": "commit_batch",
            "ok": commit_res.is_ok(),
        }));
        commit_res?;
    }
    let _ = s.finish().await;
    Ok(None)
}

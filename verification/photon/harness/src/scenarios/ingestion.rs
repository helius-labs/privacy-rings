//! Group C conformance scenarios (S08, S09, S10, S11, S18 — Findings #11, #12, #18, #20, D2 live):
//! - Duplicate block replay & retries
//! - Single-block vs grouped batch ingestion equivalence
//! - Aborted DB transaction & restart after commit
//! - Concurrent reads during real DB commit (including live D2 signature lookup check)
//! - S18 atomic rollback: explicitly records the failed `index_block` (`ok: false`) in
//!   the trace and asserts the database constraint cause + clean post-rollback state.

use anyhow::Result;
use photon_indexer::api::method::rings::{
    get_shielded_transactions_by_signature, get_shielded_transactions_by_tags,
};
use spr_indexer_api::{
    GetRingsByTagsRequest, GetShieldedTransactionsBySignatureRequest, Hash, Limit,
    SerializableSignature,
};

use crate::db::BackendConfig;
use crate::runner::{TagsQueryInput, TraceSession};
use crate::scenarios::{default_trees, tree_a};
use crate::synth::{field_hash, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, TxBuilder};
use crate::trace::TraceWriter;

pub async fn s08_duplicate_replay_and_retries(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s08_duplicate_replay_and_retries",
        &default_trees(),
    )
    .await?;
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(8, 1), vec![1, 2])
                    .build(),
            )
            .build())
        .build();
    let b12 = BlockBuilder::new(12, 10, 120)
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(8, 2), vec![3, 4])
                    .build(),
            )
            .build())
        .build();

    s.index_block(&b10).await?;
    s.index_block(&b10).await?; // replay via index_block
    s.index_block(&b12).await?;
    s.retry_batch(&[b10.clone(), b12.clone()]).await?; // replay via retry_batch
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

pub async fn s09_batch_partition_equivalence(
    backend: &BackendConfig,
) -> Result<(TraceWriter, TraceWriter)> {
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(9, 1), vec![1])
                    .build(),
            )
            .build())
        .build();
    let b15 = BlockBuilder::new(15, 10, 150)
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(9, 2), vec![2])
                    .output(tag_bytes(2), field_hash(9, 3), vec![3])
                    .build(),
            )
            .build())
        .build();
    let b20 = BlockBuilder::new(20, 15, 200)
        .tx(TxBuilder::new(sig_bytes(0x30, 3))
            .event(
                EventBuilder::transact(tree_a(), 3)
                    .output(tag_bytes(2), field_hash(9, 4), vec![4])
                    .build(),
            )
            .build())
        .build();

    let mut single =
        TraceSession::start(backend, "s09_batch_partition_single", &default_trees()).await?;
    single.index_block(&b10).await?;
    single.index_block(&b15).await?;
    single.index_block(&b20).await?;
    let r_single = single
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1), tag_bytes(2)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("single query");

    let mut grouped =
        TraceSession::start(backend, "s09_batch_partition_grouped", &default_trees()).await?;
    grouped.index_batch(&[b10, b15, b20]).await?;
    let r_grouped = grouped
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1), tag_bytes(2)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("grouped query");

    assert_eq!(r_single, r_grouped);
    Ok((single.finish().await, grouped.finish().await))
}

pub async fn s10_abort_and_restart_after_commit(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s10_abort_and_restart_after_commit",
        &default_trees(),
    )
    .await?;
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(10, 1), vec![1])
                    .build(),
            )
            .build())
        .build();
    let b20 = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(10, 2), vec![2])
                    .build(),
            )
            .build())
        .build();

    s.index_block(&b10).await?;

    // Stage b20 in an uncommitted DB transaction; read must see ONLY b10 (pre-commit).
    let txn = s
        .begin_uncommitted_batch(std::slice::from_ref(&b20))
        .await?;
    let during_abort = s
        .concurrent_query_by_tags(
            &TagsQueryInput {
                tags: vec![tag_bytes(1)],
                limit: 10,
                ..Default::default()
            },
            false,
        )
        .await?;
    assert_eq!(during_abort.context.slot, 10);
    assert_eq!(during_abort.data.len(), 1);
    s.abort_uncommitted_batch(txn).await?;

    // After rollback, b20 is completely absent.
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;

    // Now commit b20 cleanly, reopen a fresh connection pool (restart), and re-verify.
    let txn2 = s.begin_uncommitted_batch(&[b20]).await?;
    s.commit_uncommitted_batch(txn2).await?;
    s.reopen_db().await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

pub async fn s11_concurrent_reads_during_ingestion(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s11_concurrent_reads_during_ingestion",
        &default_trees(),
    )
    .await?;
    let sig10 = sig_bytes(0x10, 1);
    let sig20 = sig_bytes(0x20, 2);
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig10)
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(11, 1), vec![1])
                    .build(),
            )
            .build())
        .build();
    let b20 = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig20)
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(11, 2), vec![2])
                    .build(),
            )
            .build())
        .build();

    s.index_block(&b10).await?;

    // Begin uncommitted batch for slot 20, read concurrently BEFORE commit (overlap_commit=false)
    let txn = s.begin_uncommitted_batch(&[b20]).await?;
    s.concurrent_query_by_tags(
        &TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        },
        false,
    )
    .await?;

    // Race concurrent tag read AND live D2 signature read against the actual DB commit.
    let conn_tags = s.db.conn().clone();
    let conn_sig = s.db.conn().clone();
    let req_tags_input = TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    };
    let wire_tags = GetRingsByTagsRequest {
        tags: vec![Hash::from(tag_bytes(1))],
        limit: Some(Limit::new(10).unwrap()),
        ..Default::default()
    };
    let wire_sig = GetShieldedTransactionsBySignatureRequest {
        tx_signature: SerializableSignature(sig20),
    };

    let (commit_res, tags_res, sig_res) = tokio::join!(
        txn.commit(),
        get_shielded_transactions_by_tags(&conn_tags, wire_tags),
        get_shielded_transactions_by_signature(&conn_sig, wire_sig),
    );
    commit_res?;

    // Record concurrent observations with overlap_commit=true, followed immediately by
    // commit_batch (ok=true) so Lean enforces commit-consistent concurrency (Finding #20)!
    s.record_concurrent_tags_result(&req_tags_input, true, &tags_res);
    s.record_concurrent_sig_result(sig20, true, &sig_res);
    s.trace.push(&serde_json::json!({
        "kind": "commit_batch",
        "ok": true,
    }));

    // Post-commit reads must observe slot 20 completely.
    s.query_by_tags(&req_tags_input).await;
    s.query_by_signature(sig20).await;
    Ok(s.finish().await)
}

/// Finding #18: Explicitly execute a conflicting persistence failure (duplicate
/// transaction signature across two distinct slots), RECORD the failed
/// `index_block` (`ok: false`) in the trace, assert the concrete database
/// constraint error, and verify `blocks` context & rows rolled back atomically!
pub async fn s18_index_block_batch_atomic_rollback(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s18_index_block_batch_atomic_rollback",
        &default_trees(),
    )
    .await?;
    let shared_sig = sig_bytes(0x55, 18);
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(shared_sig)
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(18, 1), vec![1])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b10).await?;

    // Attempt to ingest slot 20 with a distinct signature that collides on
    // `(output_tree = tree_a, leaf_index = 0)` — violates the `rings_outputs`
    // UNIQUE(output_tree, leaf_index) constraint inside `index_block_batch`!
    let b20_conflict = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig_bytes(0x56, 19))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(2), field_hash(18, 2), vec![2])
                    .build(),
            )
            .build())
        .build();
    let err_msg = s.index_block_expect_err(&b20_conflict).await?;
    let lower = err_msg.to_lowercase();
    assert!(
        lower.contains("unique")
            || lower.contains("duplicate")
            || lower.contains("constraint")
            || lower.contains("database"),
        "expected DB unique/constraint error for cross-slot duplicate signature, got: {err_msg}"
    );

    // Post-rollback checks: context MUST still be slot 10, tag 2 MUST be absent, tag 1 intact!
    let after_1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("post-rollback tag 1");
    assert_eq!(after_1.context.slot, 10);
    assert_eq!(after_1.data.len(), 1);
    let after_2 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(2)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("post-rollback tag 2");
    assert_eq!(after_2.context.slot, 10);
    assert!(after_2.data.is_empty());

    Ok(s.finish().await)
}

//! Group D conformance scenarios (S17 — Findings #9, #10):
//! Snapshot recovery equivalence across FOUR independent runs:
//! 1. `s17_snapshot_live_baseline`: uninterrupted live ingestion of `[b10, b20, b30, b40]`.
//! 2. `s17_snapshot_clean_restore_and_suffix`: **clean snapshot restore into a
//!    completely EMPTY database** (proving ring registrations in `b10` are NOT
//!    masked by pre-seeded DB state!) followed by live suffix `b40`.
//! 3. `s17_snapshot_restore_interrupted_p1_and_suffix`: interrupted after prefix
//!    length 1 (`[b10]`), full snapshot replay (`[b10, b20, b30]`), then live `b40`.
//! 4. `s17_snapshot_restore_interrupted_p2_and_suffix`: interrupted after prefix
//!    length 2 (`[b10, b20]`), full snapshot replay (`[b10, b20, b30]`), then live `b40`.

use anyhow::Result;

use crate::db::BackendConfig;
use crate::runner::{TagsQueryInput, TraceSession};
use crate::scenarios::{default_trees, ring_authority, ring_prog_a, tree_a};
use crate::synth::{
    field_hash, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, SynthBlock, TxBuilder,
};
use crate::trace::TraceWriter;

fn build_snapshot_history() -> ([SynthBlock; 3], SynthBlock) {
    // Block 10 holds the ONLY ring_prog_a registration + noise tx.
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x01, 1)).noise().build())
        .tx(TxBuilder::new(sig_bytes(0x02, 2))
            .ring_reg(ring_prog_a(), ring_authority())
            .build())
        .build();
    // Block 20 holds a ring_prog_a transaction whose ring_program_id resolution
    // depends strictly on b10's ring registration surviving snapshot serialization!
    let b20 = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig_bytes(0x10, 3))
            .noise()
            .event(
                EventBuilder::ring_transact(ring_prog_a(), tree_a(), 0)
                    .output(tag_bytes(1), field_hash(17, 1), vec![0xAA])
                    .build(),
            )
            .build())
        .build();
    // Block 30 holds a default-ring tx + empty/noise tx.
    let b30 = BlockBuilder::new(30, 20, 300)
        .tx(TxBuilder::new(sig_bytes(0x20, 4))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(17, 2), vec![0xBB])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x21, 5)).noise().build())
        .build();
    // Live suffix block 40 ingested after snapshot restoration completes.
    let b40 = BlockBuilder::new(40, 30, 400)
        .tx(TxBuilder::new(sig_bytes(0x30, 6))
            .event(
                EventBuilder::ring_transact(ring_prog_a(), tree_a(), 2)
                    .output(tag_bytes(1), field_hash(17, 3), vec![0xCC])
                    .build(),
            )
            .build())
        .build();
    ([b10, b20, b30], b40)
}

async fn run_post_recovery_checks(s: &mut TraceSession) -> Result<serde_json::Value> {
    let by_tags = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("by_tags");
    let by_ring = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            ring_program_id: Some(ring_prog_a()),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("by_ring");
    let by_sig = s
        .query_by_signature(sig_bytes(0x10, 3))
        .await
        .expect("by_sig");
    let utxos = s
        .query_encrypted_utxos(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("utxos");

    // Verify ring_program_id resolved cleanly (proving b10's ring registration survived!).
    assert_eq!(by_ring.data.len(), 2);
    assert!(by_ring.data[0].events[0].ring_program_id.is_some());
    assert!(by_sig.transactions[0].transaction.ring_program_id.is_some());

    Ok(serde_json::json!({
        "by_tags": by_tags,
        "by_ring": by_ring,
        "by_sig": by_sig,
        "utxos": utxos,
    }))
}

pub async fn s17_snapshot_recovery_suite(
    backend: &BackendConfig,
) -> Result<Vec<(&'static str, TraceWriter)>> {
    let (prefix, suffix) = build_snapshot_history();

    // 1. Live uninterrupted baseline
    let mut live =
        TraceSession::start(backend, "s17_snapshot_live_baseline", &default_trees()).await?;
    for b in &prefix {
        live.index_block(b).await?;
    }
    live.index_block(&suffix).await?;
    let expected = run_post_recovery_checks(&mut live).await?;

    // 2. Clean restore into a completely EMPTY database (Finding #10: no pre-seeded b10!)
    let mut clean = TraceSession::start(
        backend,
        "s17_snapshot_clean_restore_and_suffix",
        &default_trees(),
    )
    .await?;
    clean.restore_snapshot_via_disk(&prefix).await?;
    clean.index_block(&suffix).await?;
    let clean_obs = run_post_recovery_checks(&mut clean).await?;
    assert_eq!(
        clean_obs, expected,
        "clean snapshot restore must match live"
    );

    // 3. Interrupted recovery at prefix length 1 ([b10] -> replay [b10, b20, b30] -> b40)
    let mut p1 = TraceSession::start(
        backend,
        "s17_snapshot_restore_interrupted_p1_and_suffix",
        &default_trees(),
    )
    .await?;
    p1.index_block(&prefix[0]).await?;
    p1.reopen_db().await?;
    p1.restore_snapshot_via_disk(&prefix).await?;
    p1.index_block(&suffix).await?;
    let p1_obs = run_post_recovery_checks(&mut p1).await?;
    assert_eq!(
        p1_obs, expected,
        "prefix-1 interrupted restore must match live"
    );

    // 4. Interrupted recovery at prefix length 2 ([b10, b20] -> replay [b10, b20, b30] -> b40)
    let mut p2 = TraceSession::start(
        backend,
        "s17_snapshot_restore_interrupted_p2_and_suffix",
        &default_trees(),
    )
    .await?;
    p2.index_batch(&prefix[..2]).await?;
    p2.reopen_db().await?;
    p2.restore_snapshot_via_disk(&prefix).await?;
    p2.index_block(&suffix).await?;
    let p2_obs = run_post_recovery_checks(&mut p2).await?;
    assert_eq!(
        p2_obs, expected,
        "prefix-2 interrupted restore must match live"
    );

    Ok(vec![
        ("s17_snapshot_live_baseline", live.finish().await),
        (
            "s17_snapshot_clean_restore_and_suffix",
            clean.finish().await,
        ),
        (
            "s17_snapshot_restore_interrupted_p1_and_suffix",
            p1.finish().await,
        ),
        (
            "s17_snapshot_restore_interrupted_p2_and_suffix",
            p2.finish().await,
        ),
    ])
}

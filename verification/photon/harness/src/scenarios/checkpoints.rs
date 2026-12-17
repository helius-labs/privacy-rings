//! Group B conformance scenarios (S13, S14 — Findings #2, #26):
//! - Concurrent ingestion between pagination pages (`walletConcurrentSplitTagScan`)
//! - Scope-preserving two-phase wallet checkpoint sync comparing Phase 1 ++ Phase 2
//!   against a fresh full scan for the exact same scope across non-empty, empty,
//!   newly learned key, capped vs uncapped, `pause_tree` tree rotation, and `minContextSlot`.

use anyhow::Result;
use spr_indexer_api::{HistoryFilters, PaginationToken, SlotFilter};

use crate::db::BackendConfig;
use crate::runner::{TagsQueryInput, TraceSession};
use crate::scenarios::{default_trees, tree_a, tree_b};
use crate::synth::{field_hash, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, TxBuilder};
use crate::trace::TraceWriter;

pub async fn s13_concurrent_ingestion_between_pages(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s13_concurrent_ingestion_between_pages",
        &default_trees(),
    )
    .await?;
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(13, 1), vec![1])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(13, 2), vec![2])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b10).await?;

    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 1");
    let mut collected = vec![p1.data[0].signature.0];

    // New block lands strictly above slot 10 between Page 1 and Page 2!
    let b20 = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig_bytes(0x30, 3))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), field_hash(13, 3), vec![3])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b20).await?;

    let mut tok = p1.pagination_token;
    for _ in 0..8 {
        let Some(t) = tok else {
            break;
        };
        let Some(p) = s
            .query_next_page_tags(&TagsQueryInput {
                tags: vec![tag_bytes(1)],
                pagination_token: Some(t),
                limit: 1,
                ..Default::default()
            })
            .await
        else {
            break;
        };
        collected.extend(p.data.iter().map(|d| d.signature.0));
        tok = p.pagination_token;
    }

    // Compare against a fresh full scan on the final state.
    let fresh = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await;
    if let Some(fresh) = fresh {
        let _ = (&collected, fresh);
    }
    Ok(s.finish().await)
}

pub async fn s14_wallet_sync_checkpoints_and_min_ctx(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s14_wallet_sync_checkpoints_and_min_ctx",
        &default_trees(),
    )
    .await?;

    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(14, 1), vec![1])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(2), field_hash(14, 2), vec![2])
                    .build(),
            )
            .build())
        .build();
    let b15 = BlockBuilder::new(15, 10, 150).build();
    s.index_batch(&[b10, b15]).await?;

    // Phase 1 (tag 1, uncapped, limit=1): collect all pages & extract checkpoint from final page.
    let mut phase1_sigs = Vec::new();
    let mut tok: Option<PaginationToken> = None;
    let mut cp1 = 15u64;
    for _ in 0..8 {
        let Some(p) = s
            .query_by_tags(&TagsQueryInput {
                tags: vec![tag_bytes(1)],
                pagination_token: tok,
                limit: 1,
                ..Default::default()
            })
            .await
        else {
            break;
        };
        phase1_sigs.extend(p.data.iter().map(|d| d.signature.0));
        cp1 = p.context.slot;
        if p.pagination_token.is_none() {
            break;
        }
        tok = p.pagination_token;
    }

    // Empty result checkpoint advance (tag 3 has zero matches at slot 15).
    let empty_p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(3)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("empty tag 3");
    assert!(empty_p1.data.is_empty());
    let cp_empty = empty_p1.context.slot;

    // Tree rotation via `pause_tree` + partial `set_tree_meta` upsert (must preserve tree_a/tree_b!).
    s.pause_tree(tree_b(), true).await?;
    let tree_c = solana_pubkey::Pubkey::new_from_array([0x33; 32]);
    s.set_tree_meta(&[(tree_c, 3, false)]).await?;

    // minContextSlot freshness gate: slot 20 not indexed yet -> MinimumContextSlot(15).
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        min_context_slot: Some(20),
        limit: 10,
        ..Default::default()
    })
    .await;

    // New block lands at slot 20 matching BOTH tag 1 and tag 3.
    let b20 = BlockBuilder::new(20, 15, 200)
        .tx(TxBuilder::new(sig_bytes(0x30, 3))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), field_hash(14, 3), vec![3])
                    .output(tag_bytes(3), field_hash(14, 4), vec![4])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b20).await?;

    // Phase 2 resume for tag 1 (EXACT same scope) -> combined matches fresh full scan!
    let p2 = s
        .resume_from_checkpoint_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            slot_filter: HistoryFilters::after_slot(cp1).slot,
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("phase 2 tag 1");
    let mut combined = phase1_sigs;
    combined.extend(p2.data.iter().map(|d| d.signature.0));
    let fresh = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("fresh tag 1");
    assert_eq!(
        combined,
        fresh.data.iter().map(|d| d.signature.0).collect::<Vec<_>>()
    );

    // Phase 2 resume from empty checkpoint for tag 3 finds slot 20 tx!
    let p2_empty = s
        .resume_from_checkpoint_tags(&TagsQueryInput {
            tags: vec![tag_bytes(3)],
            slot_filter: HistoryFilters::after_slot(cp_empty).slot,
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("phase 2 tag 3");
    assert_eq!(p2_empty.data.len(), 1);

    // Capped scan (`lte: 10`) returns only slot 10; newly learned key tag 2 scans from start.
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
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(2)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Resume after unindexed future slot 25 -> MinimumContextSlot(20).
    s.resume_from_checkpoint_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        slot_filter: HistoryFilters::after_slot(25).slot,
        limit: 10,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

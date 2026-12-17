//! Group A conformance scenarios (S06, S15 — Findings #13, #14, #15, #25, D1 live):
//! - Ring-scoped selection & visibility (tag-only-in-other-ring excluded, empty-tags-with-ring)
//! - Live D1 passing check across signature lookup, tag history, and nullifier history
//! - Nullifier-only transactions, multi-tree nullifiers, repeated matching outputs
//! - Multi-page pagination (limit 1 & 2, same-slot boundary, exact-full final page)
//!   on BOTH `getShieldedTransactionsByNullifiers` AND `getEncryptedUtxosByTags`
//! - D3 nonzero-start contract checks (`gte: 0`, omitted, `gte: 1`, `gt: 0`, token below first)

use anyhow::Result;
use spr_indexer_api::{HistoryFilters, PaginationToken, SlotFilter};

use crate::db::BackendConfig;
use crate::runner::{NullifiersQueryInput, TagsQueryInput, TraceSession};
use crate::scenarios::{default_trees, ring_authority, ring_prog_a, ring_prog_b, tree_a, tree_b};
use crate::synth::{
    field_hash, proofless_payload, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, TxBuilder,
};
use crate::trace::TraceWriter;

pub async fn s06_multi_ring_and_visibility(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s =
        TraceSession::start(backend, "s06_multi_ring_and_visibility", &default_trees()).await?;
    let sig_mixed = sig_bytes(0x10, 1);
    let sig_other_ring_tag = sig_bytes(0x20, 2);
    let sig_unreg_ring = sig_bytes(0x30, 3);
    let sig_default = sig_bytes(0x40, 4);

    let blk = BlockBuilder::at(10)
        // Register ONLY ring_prog_a (ring_prog_b remains unregistered).
        .tx(TxBuilder::new(sig_bytes(0x05, 99))
            .ring_reg(ring_prog_a(), ring_authority())
            .build())
        // Mixed tx: event 0 in ring_prog_a (tag 1), event 1 in ring_prog_b (tag 2), event 2 default (tag 3).
        .tx(TxBuilder::new(sig_mixed)
            .event(
                EventBuilder::ring_transact(ring_prog_a(), tree_a(), 0)
                    .output(tag_bytes(1), field_hash(6, 1), vec![0xA1])
                    .input(tree_a(), 1, field_hash(6, 101))
                    .build(),
            )
            .event(
                EventBuilder::ring_deposit(ring_prog_b(), tree_a(), 1)
                    .output(tag_bytes(2), field_hash(6, 2), proofless_payload(10, 2))
                    .build(),
            )
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(3), field_hash(6, 3), vec![0xD1])
                    .build(),
            )
            .build())
        // Finding #13: tx has an event in ring_prog_a (tag 9, non-matching) AND an event in
        // ring_prog_b carrying tag 1 — querying (tags=[tag 1], ring=ring_prog_a) MUST NOT select it!
        .tx(TxBuilder::new(sig_other_ring_tag)
            .event(
                EventBuilder::ring_transact(ring_prog_a(), tree_a(), 3)
                    .output(tag_bytes(9), field_hash(6, 4), vec![0xA9])
                    .build(),
            )
            .event(
                EventBuilder::ring_transact(ring_prog_b(), tree_a(), 4)
                    .output(tag_bytes(1), field_hash(6, 5), vec![0xB1])
                    .build(),
            )
            .build())
        // Unregistered ring_prog_b tx (verifies ring_config = Some, ring_program_id = None).
        .tx(TxBuilder::new(sig_unreg_ring)
            .event(
                EventBuilder::ring_transact(ring_prog_b(), tree_a(), 5)
                    .output(tag_bytes(7), field_hash(6, 6), vec![0xB7])
                    .build(),
            )
            .build())
        // Default-ring tx
        .tx(TxBuilder::new(sig_default)
            .event(
                EventBuilder::transact(tree_a(), 6)
                    .output(tag_bytes(1), field_hash(6, 7), vec![0xD2])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&blk).await?;

    // 1. Tag 1 scoped to ring_prog_a must return ONLY sig_mixed (NOT sig_other_ring_tag, NOT sig_default)
    //    and ONLY the ring_prog_a event!
    let r_a = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            ring_program_id: Some(ring_prog_a()),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("ring_a query");
    assert_eq!(r_a.data.len(), 1);
    assert_eq!(r_a.data[0].signature.0, sig_mixed);
    assert_eq!(r_a.data[0].events.len(), 1);

    // 2. Empty tags WITH ring_prog_a selects all ring_prog_a txs (sig_mixed & sig_other_ring_tag).
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        ring_program_id: Some(ring_prog_a()),
        limit: 10,
        ..Default::default()
    })
    .await;
    // Empty tags WITHOUT ring filter is rejected.
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        ring_program_id: None,
        limit: 10,
        ..Default::default()
    })
    .await;

    // 3. Encrypted UTXOs scoped to ring_prog_b (empty tags -> all ring_prog_b outputs).
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![],
        ring_program_id: Some(ring_prog_b()),
        limit: 10,
        ..Default::default()
    })
    .await;

    // 4. Live D1 verification: signature lookup on default, registered custom ring, and
    //    unregistered custom ring matches tag & nullifier history ring attribution!
    s.query_by_signature(sig_mixed).await;
    s.query_by_signature(sig_unreg_ring).await;
    s.query_by_signature(sig_default).await;
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: vec![field_hash(6, 101)],
        limit: 10,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

pub async fn s15_nullifiers_multi_tree_and_resume(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s15_nullifiers_multi_tree_and_resume",
        &default_trees(),
    )
    .await?;
    let n1 = field_hash(15, 1);
    let n2 = field_hash(15, 2);
    let n3 = field_hash(15, 3);
    let n4 = field_hash(15, 4);
    let n5 = field_hash(15, 5);

    // Nonzero starting slot = 50 (exercises D3 contract & multi-page pagination).
    let b50 = BlockBuilder::new(50, 49, 500)
        // Nullifier-only discoverable tx (unique tag 99 never queried by tags; Finding #14).
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(99), field_hash(15, 11), vec![1])
                    .input(tree_a(), 1, n1)
                    .build(),
            )
            .build())
        // Same-slot second tx with repeated matching outputs for tag 1 + nullifier n2 on tree_b.
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_b(), 0)
                    .output(tag_bytes(1), field_hash(15, 12), vec![2, 1])
                    .output(tag_bytes(1), field_hash(15, 13), vec![2, 2])
                    .output(tag_bytes(2), field_hash(15, 14), vec![2, 3])
                    .input(tree_b(), 1, n2)
                    .build(),
            )
            .build())
        .build();
    let b60 = BlockBuilder::new(60, 50, 600)
        .tx(TxBuilder::new(sig_bytes(0x30, 3))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(15, 15), vec![3])
                    .input(tree_a(), 2, n3)
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x40, 4))
            .event(
                EventBuilder::transact(tree_b(), 3)
                    .output(tag_bytes(1), field_hash(15, 16), vec![4])
                    .input(tree_b(), 2, n4)
                    .build(),
            )
            .build())
        .build();
    s.index_batch(&[b50, b60]).await?;

    // Signature lookup on nullifier-only tx (Finding #14).
    s.query_by_signature(sig_bytes(0x10, 1)).await;

    // Multi-page pagination on `getShieldedTransactionsByNullifiers` (Finding #25):
    // 4 matching txs across slots 50 (2 txs -> same-slot boundary!) and 60 (2 txs).
    // Pass 1: limit=1 (4 pages -> 3 tokens followed to None).
    let scope_nuls = vec![n1, n2, n3, n4, n5];
    let mut tok: Option<PaginationToken> = None;
    let mut pages_nuls = 0usize;
    loop {
        let resp = s
            .query_by_nullifiers(&NullifiersQueryInput {
                nullifiers: scope_nuls.clone(),
                pagination_token: tok,
                limit: 1,
                ..Default::default()
            })
            .await
            .expect("nullifiers page");
        pages_nuls += 1;
        if resp.pagination_token.is_none() {
            break;
        }
        tok = resp.pagination_token;
    }
    assert_eq!(pages_nuls, 4);

    // Pass 2: limit=2 -> exact-full final page (page 2 has pagination_token = None!).
    let np1 = s
        .query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: scope_nuls.clone(),
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("nuls p1");
    let np2 = s
        .query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: scope_nuls.clone(),
            pagination_token: np1.pagination_token,
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("nuls p2");
    assert!(np2.pagination_token.is_none());
    let cp_slot = np2.context.slot;

    // Multi-page pagination on `getEncryptedUtxosByTags` (Finding #25):
    // 3 matching txs for tag 1 (tx2 has 2 matching outputs + 1 excluded sibling!).
    let mut utxo_tok: Option<PaginationToken> = None;
    let mut utxo_pages = 0usize;
    loop {
        let resp = s
            .query_encrypted_utxos(&TagsQueryInput {
                tags: vec![tag_bytes(1)],
                pagination_token: utxo_tok,
                limit: 1,
                ..Default::default()
            })
            .await
            .expect("utxo page");
        utxo_pages += 1;
        if resp.pagination_token.is_none() {
            break;
        }
        utxo_tok = resp.pagination_token;
    }
    assert_eq!(utxo_pages, 3);

    // Same-scope checkpoint resume on nullifiers (Finding #26): ingest slot 70 spending n5,
    // resume with EXACT same `scope_nuls` after `cp_slot`.
    let b70 = BlockBuilder::new(70, 60, 700)
        .tx(TxBuilder::new(sig_bytes(0x50, 5))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), field_hash(15, 17), vec![5])
                    .input(tree_a(), 3, n5)
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b70).await?;
    let resumed = s
        .query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: scope_nuls.clone(),
            slot_filter: HistoryFilters::after_slot(cp_slot).slot,
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("resumed nullifiers");
    assert_eq!(resumed.data.len(), 1);
    assert_eq!(resumed.data[0].slot, 70);

    // D3 nonzero-start history guard checks (`first_block = 50`):
    // - omitted lower bound -> ok
    // - gte = 0 -> ok (docs/spec.md floor() == None)
    // - gte = 1 -> history_precedes_indexed
    // - gt = 0 -> history_precedes_indexed
    // - token(slot=49) -> history_precedes_indexed
    for sf in [
        SlotFilter {
            gte: Some(0),
            ..Default::default()
        },
        SlotFilter {
            gte: Some(1),
            ..Default::default()
        },
        SlotFilter {
            gt: Some(0),
            ..Default::default()
        },
    ] {
        s.query_by_nullifiers(&NullifiersQueryInput {
            nullifiers: scope_nuls.clone(),
            slot_filter: sf,
            limit: 10,
            ..Default::default()
        })
        .await;
    }
    s.query_by_nullifiers(&NullifiersQueryInput {
        nullifiers: scope_nuls,
        pagination_token: Some(PaginationToken::new(49, sig_bytes(0x01, 1))),
        limit: 10,
        ..Default::default()
    })
    .await;

    Ok(s.finish().await)
}

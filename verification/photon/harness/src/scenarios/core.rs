//! Core conformance scenarios (S01–S05, S07, S12):
//! Default-ring tag history, empty history, raw-byte signature ordering,
//! multi-event transactions, repeated/message tags, failed txs/noise,
//! pagination boundaries, SQL i64 bounds, and independent wire-token vectors.

use anyhow::Result;
use spr_indexer_api::{PaginationToken, SlotFilter};

use crate::db::BackendConfig;
use crate::runner::{NullifiersQueryInput, TagsQueryInput, TraceSession};
use crate::scenarios::{default_trees, tree_a};
use crate::synth::{
    base58_reversed_sig_pair, field_hash, proofless_payload, sig_bytes, tag_bytes, BlockBuilder,
    EventBuilder, TxBuilder,
};
use crate::trace::TraceWriter;

pub async fn s01_empty_history(backend: &BackendConfig) -> Result<TraceWriter> {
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
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_signature(sig_bytes(1, 1)).await;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 0,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

pub async fn s02_empty_blocks_and_skipped_slots(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s02_empty_blocks_and_skipped_slots",
        &default_trees(),
    )
    .await?;
    s.index_block(&BlockBuilder::new(10, 9, 100).build())
        .await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    s.index_block(&BlockBuilder::new(25, 10, 250).build())
        .await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    let b30 = BlockBuilder::new(30, 25, 300)
        .tx(TxBuilder::new(sig_bytes(0x20, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(2, 1), vec![1, 2])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b30).await?;
    s.index_block(&BlockBuilder::new(40, 30, 400).build())
        .await?;
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

pub async fn s03_same_slot_sig_order_and_base58(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s03_same_slot_sig_order_and_base58",
        &default_trees(),
    )
    .await?;
    let (sig_lo, sig_hi) = base58_reversed_sig_pair(42);
    let sig_mid = sig_bytes(0x40, 42);
    // Deliberately insert in non-sorted execution order: hi, lo, mid.
    let blk = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_hi)
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(3, 1), vec![0xA1])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_lo)
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(3, 2), vec![0xA2])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_mid)
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), field_hash(3, 3), vec![0xA3])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&blk).await?;

    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 1");
    assert_eq!(p1.data[0].signature.0, sig_lo);
    let p2 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            pagination_token: p1.pagination_token,
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 2");
    assert_eq!(p2.data[0].signature.0, sig_mid);
    let p3 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            pagination_token: p2.pagination_token,
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 3");
    assert_eq!(p3.data[0].signature.0, sig_hi);
    assert!(p3.pagination_token.is_none());
    Ok(s.finish().await)
}

pub async fn s04_multi_event_tx_and_siblings(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s =
        TraceSession::start(backend, "s04_multi_event_tx_and_siblings", &default_trees()).await?;
    let sig1 = sig_bytes(0x10, 1);
    let sig2 = sig_bytes(0x20, 2);
    let blk = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig1)
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .viewing([0x21; 33], [0x31; 16])
                    .output(tag_bytes(1), field_hash(4, 1), vec![1, 1])
                    .build(),
            )
            .event(
                EventBuilder::deposit(tree_a(), 1)
                    .output(tag_bytes(2), field_hash(4, 2), proofless_payload(50, 2))
                    .build(),
            )
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(3), field_hash(4, 3), vec![3, 3])
                    .message(tag_bytes(9), vec![0x99])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig2)
            .event(
                EventBuilder::transact(tree_a(), 3)
                    .output(tag_bytes(1), field_hash(4, 4), vec![4, 4])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&blk).await?;

    // Page limit=1 must return ALL 3 sibling events of sig1 without splitting.
    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 1,
            ..Default::default()
        })
        .await
        .expect("page 1");
    assert_eq!(p1.data.len(), 1);
    assert_eq!(p1.data[0].events.len(), 3);
    s.query_next_page_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        pagination_token: p1.pagination_token,
        limit: 1,
        ..Default::default()
    })
    .await;
    s.query_by_signature(sig1).await;
    // Encrypted UTXOs must return ONLY the matching output (not siblings with tag 2/3).
    s.query_encrypted_utxos(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
        limit: 10,
        ..Default::default()
    })
    .await;
    Ok(s.finish().await)
}

pub async fn s05_repeated_and_multi_tags_and_messages(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s05_repeated_and_multi_tags_and_messages",
        &default_trees(),
    )
    .await?;
    let blk = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x11, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(5, 1), vec![1])
                    .output(tag_bytes(2), field_hash(5, 2), vec![2])
                    .message(tag_bytes(3), vec![3])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x22, 2))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(4), field_hash(5, 3), vec![4])
                    .message(tag_bytes(5), vec![5, 5])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x33, 3))
            .event(
                EventBuilder::transact(tree_a(), 3)
                    .output(tag_bytes(1), field_hash(5, 4), vec![6])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&blk).await?;

    // Multiple requested tags matching multiple outputs/messages in tx1 -> no duplicate tx1.
    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1), tag_bytes(2), tag_bytes(3)],
        limit: 10,
        ..Default::default()
    })
    .await;
    // Message-only tag matches by_tags, must NOT match encrypted_utxos.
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
    // Shared tag across two distinct transactions returns both.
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

pub async fn s07_failed_txs_and_noise(backend: &BackendConfig) -> Result<TraceWriter> {
    let mut s = TraceSession::start(backend, "s07_failed_txs_and_noise", &default_trees()).await?;
    let failed_sig = sig_bytes(0x10, 1);
    let ok_sig = sig_bytes(0x20, 2);
    let blk = BlockBuilder::at(10)
        .tx(TxBuilder::new(failed_sig)
            .failed()
            .noise()
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(7, 1), vec![0xFF])
                    .input(tree_a(), 1, field_hash(7, 99))
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x15, 3)).noise().build())
        .tx(TxBuilder::new(ok_sig)
            .noise()
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(7, 2), vec![0x01])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&blk).await?;

    s.query_by_tags(&TagsQueryInput {
        tags: vec![tag_bytes(1)],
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

pub async fn s12_pagination_edges_and_invalid_tokens(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s12_pagination_edges_and_invalid_tokens",
        &default_trees(),
    )
    .await?;
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(12, 1), vec![1])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x20, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(12, 2), vec![2])
                    .build(),
            )
            .build())
        .build();
    let b20 = BlockBuilder::new(20, 10, 200)
        .tx(TxBuilder::new(sig_bytes(0x30, 3))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), field_hash(12, 3), vec![3])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x40, 4))
            .event(
                EventBuilder::transact(tree_a(), 3)
                    .output(tag_bytes(1), field_hash(12, 4), vec![4])
                    .build(),
            )
            .build())
        .build();
    s.index_batch(&[b10, b20]).await?;

    // Exact-full last page (4 items, limit=2 -> 2 pages, page 2 has pagination_token = None).
    let p1 = s
        .query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("page 1");
    let tok1 = p1.pagination_token.expect("has page 2");
    // Exercise a VALID canonical raw wire token string round-tripped through Photon & Lean!
    let valid_wire_tok = tok1.to_string();
    let p2 = s
        .query_next_page_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            raw_token_str: Some(valid_wire_tok),
            limit: 2,
            ..Default::default()
        })
        .await
        .expect("page 2");
    assert!(p2.pagination_token.is_none());

    // Independent wire-token rejection matrix (Finding #3 + 47-byte base58 vector!):
    let valid_sig_b58 = sig_bytes(0x10, 1).to_string();
    let bad_tokens = [
        format!("2:10:{valid_sig_b58}"),                   // wrong version
        format!("1:010:{valid_sig_b58}"),                  // leading zero slot
        format!("1:18446744073709551616:{valid_sig_b58}"), // u64 overflow
        "1:10:not_a_valid_sig".to_string(),                // short / invalid chars
        format!("1:10:{}", "0".repeat(64)),                // non-base58 char '0'
        format!("1:10:{}", "2".repeat(64)), // 64 '2's -> decodes to 47 bytes, NOT 64!
    ];
    for raw in bad_tokens {
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            raw_token_str: Some(raw),
            limit: 10,
            ..Default::default()
        })
        .await;
    }

    // Invalid limits & excessive key counts
    for lim in [0u64, 1001] {
        s.query_by_tags(&TagsQueryInput {
            tags: vec![tag_bytes(1)],
            limit: lim,
            ..Default::default()
        })
        .await;
    }
    // Upper slot bounds above i64::MAX must be rejected across endpoints.
    for sf in [
        SlotFilter {
            lt: Some(i64::MAX as u64 + 1),
            ..Default::default()
        },
        SlotFilter {
            lte: Some(u64::MAX),
            ..Default::default()
        },
    ] {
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
    }

    // Valid token string format check via PaginationToken::new round-trip
    let _canon = PaginationToken::new(10, sig_bytes(0x10, 1)).to_string();
    Ok(s.finish().await)
}

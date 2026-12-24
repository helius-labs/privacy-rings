//! Group F conformance scenario (S19 — Findings #5, #6, #7, #16, #17, #19):
//! Real indexed nullifier tree batch updates, cascades, replays, gaps, root
//! mismatches, independent 40-level Poseidon non-inclusion proofs, root-history
//! indices (`root_seq % 100`), nullifier queue checks, and `pause_tree`.

use anyhow::Result;
use photon_indexer::common::bn254::BN254_FIELD_SIZE_MINUS_ONE_BYTES;
use photon_indexer::ingester::index_block_batch;
use solana_pubkey::Pubkey;

use crate::db::BackendConfig;
use crate::runner::TraceSession;
use crate::scenarios::{default_trees, tree_a};
use crate::synth::{
    field_hash, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, SynthNullifierBatch, TxBuilder,
};
use crate::trace::TraceWriter;

fn ordered_bn254_val(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..32].copy_from_slice(&v.to_be_bytes());
    b
}

pub async fn s19_nullifier_tree_batches_and_cascades(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    // Configure zkp_batch_size = 2 so single batches append 2 nullifiers and a
    // 2-batch cascade appends 4 nullifiers in one real NullifierTreeUpdateEvent!
    let mut s = TraceSession::start_with_batch_size(
        backend,
        "s19_nullifier_tree_batches_and_cascades",
        &default_trees(),
        2,
    )
    .await?;

    let unknown_tree = Pubkey::new_from_array([0x98; 32]);
    let zero_leaf = [0u8; 32];
    let max_leaf = BN254_FIELD_SIZE_MINUS_ONE_BYTES;
    let out_of_field = [0xFFu8; 32];

    // 1. Empty-DB & boundary validation checks (typed errors — Finding #19)
    s.check_nullifier_queue(tree_a(), 0, 10).await; // no_data_indexed
    s.check_nullifier_queue(tree_a(), 0, 0).await; // invalid_limit
    s.check_nullifier_queue(tree_a(), 0, 1001).await; // invalid_limit
    s.check_non_inclusion(tree_a(), &[ordered_bn254_val(50)])
        .await; // no_data_indexed
    s.check_non_inclusion(tree_a(), &[]).await; // validation_error
    s.check_non_inclusion(tree_a(), &[out_of_field]).await; // validation_error
    s.check_non_inclusion(tree_a(), &vec![ordered_bn254_val(50); 65])
        .await; // validation_error

    // 2. Queue 6 nullifiers (seq 1..=6) in non-monotonic value order:
    //    seq 1 -> 500, seq 2 -> 100, seq 3 -> 900, seq 4 -> 300, seq 5 -> 700, seq 6 -> 200
    let n1 = ordered_bn254_val(500);
    let n2 = ordered_bn254_val(100);
    let n3 = ordered_bn254_val(900);
    let n4 = ordered_bn254_val(300);
    let n5 = ordered_bn254_val(700);
    let n6 = ordered_bn254_val(200);

    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), field_hash(0x19, 1), vec![1])
                    .input(tree_a(), 1, n1)
                    .input(tree_a(), 2, n2)
                    .build(),
            )
            .build())
        .build();
    let b15 = BlockBuilder::new(15, 10, 150)
        .tx(TxBuilder::new(sig_bytes(0x15, 2))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), field_hash(0x19, 2), vec![2])
                    .input(tree_a(), 3, n3)
                    .input(tree_a(), 4, n4)
                    .input(tree_a(), 5, n5)
                    .input(tree_a(), 6, n6)
                    .build(),
            )
            .build())
        .build();
    s.index_batch(&[b10, b15]).await?;

    // Check nullifier queue reads + start_seq > i64::MAX validation error
    s.check_nullifier_queue(tree_a(), 1, 10).await;
    s.check_nullifier_queue(tree_a(), 3, 2).await;
    s.check_nullifier_queue(tree_a(), i64::MAX as u64 + 1, 10)
        .await;

    // Sentinel-tree non-inclusion proof (root_seq=0, root_index=0) + typed rejections
    s.check_non_inclusion(tree_a(), &[ordered_bn254_val(50), ordered_bn254_val(600)])
        .await;
    s.check_non_inclusion(tree_a(), &[n1]).await; // queued -> validation_error
    s.check_non_inclusion(unknown_tree, &[ordered_bn254_val(50)])
        .await; // invalid_pubkey
    s.check_non_inclusion(tree_a(), &[zero_leaf]).await; // record_not_found
    s.check_non_inclusion(tree_a(), &[max_leaf]).await; // record_not_found

    // 3. Apply REAL Batch 1 (old_next_index=1, zkp_batch_size=2, num_update=1, seq=1):
    //    inserts leaf 1 (500) and leaf 2 (100)!
    let root_after_b1 = s
        .ref_nullifier_tree(&tree_a())
        .preview_batch_root(1, 2, 1)
        .expect("preview batch 1 root");
    let b20 = BlockBuilder::new(20, 15, 200)
        .tx(TxBuilder::new(sig_bytes(0x20, 3))
            .nullifier_batch(SynthNullifierBatch {
                tree: tree_a(),
                zkp_batch_size: 2,
                old_next_index: 1,
                start_sequence_number: 1,
                first_root_index: 1,
                num_update: 1,
                first_zkp_batch_index: 0,
                new_root: root_after_b1,
            })
            .build())
        .build();
    s.index_block(&b20).await?;

    // Verify non-empty tree non-inclusion proofs across ALL THREE intervals of {0, 100, 500, MAX}:
    //   50  ∈ (0, 100)       -> low_idx=0, high_idx=2
    //   250 ∈ (100, 500)     -> low_idx=2, high_idx=1
    //   800 ∈ (500, BN254_M) -> low_idx=1, high_idx=0
    s.check_non_inclusion(
        tree_a(),
        &[
            ordered_bn254_val(50),
            ordered_bn254_val(250),
            ordered_bn254_val(800),
        ],
    )
    .await;

    // 4. Gap batch (old_next_index=5 while next_leaf=3) MUST fail closed in BOTH Photon & Lean!
    let b22_gap = BlockBuilder::new(22, 20, 220)
        .tx(TxBuilder::new(sig_bytes(0x22, 4))
            .nullifier_batch(SynthNullifierBatch {
                tree: tree_a(),
                zkp_batch_size: 2,
                old_next_index: 5,
                start_sequence_number: 3,
                first_root_index: 3,
                num_update: 1,
                first_zkp_batch_index: 2,
                new_root: root_after_b1,
            })
            .build())
        .build();
    let gap_err = s.index_block_expect_err(&b22_gap).await?;
    assert!(
        gap_err.contains("next leaf is 3"),
        "expected gap error referencing next leaf 3, got: {gap_err}"
    );

    // 5. Cryptographic root-mismatch test against Photon directly (must fail & leave DB unchanged!).
    let mut bad_root = s
        .ref_nullifier_tree(&tree_a())
        .preview_batch_root(3, 4, 3)
        .expect("preview cascade root");
    bad_root[0] ^= 0x01;
    let b23_bad_root = BlockBuilder::new(23, 20, 230)
        .tx(TxBuilder::new(sig_bytes(0x23, 5))
            .nullifier_batch(SynthNullifierBatch {
                tree: tree_a(),
                zkp_batch_size: 2,
                old_next_index: 3,
                start_sequence_number: 2,
                first_root_index: 2,
                num_update: 2,
                first_zkp_batch_index: 1,
                new_root: bad_root,
            })
            .build())
        .build();
    let (bad_info, _) = b23_bad_root.build();
    let root_err = index_block_batch(s.db.conn(), &vec![bad_info], &s.rpc)
        .await
        .expect_err("corrupted nullifier new_root must be rejected")
        .to_string();
    assert!(
        root_err.to_lowercase().contains("nullifier root mismatch"),
        "expected nullifier root mismatch error, got: {root_err}"
    );

    // 6. Apply REAL 2-batch CASCADE (old_next_index=3, zkp_batch_size=2, num_update=2,
    //    start_sequence_number=2 -> final sequence_number=3, root_index=3)!
    //    Inserts leaf 3 (900), leaf 4 (300), leaf 5 (700), leaf 6 (200) in one cascaded event.
    let root_after_cascade = s
        .ref_nullifier_tree(&tree_a())
        .preview_batch_root(3, 4, 3)
        .expect("preview cascade root");
    let b30_cascade = BlockBuilder::new(30, 20, 300)
        .tx(TxBuilder::new(sig_bytes(0x30, 6))
            .nullifier_batch(SynthNullifierBatch {
                tree: tree_a(),
                zkp_batch_size: 2,
                old_next_index: 3,
                start_sequence_number: 2,
                first_root_index: 2,
                num_update: 2,
                first_zkp_batch_index: 1,
                new_root: root_after_cascade,
            })
            .build())
        .build();
    s.index_block(&b30_cascade).await?;

    // Verify non-inclusion proofs across ALL 7 intervals of {0, 100, 200, 300, 500, 700, 900, MAX}
    // at root_seq = 3, root_index = 3!
    s.check_non_inclusion(
        tree_a(),
        &[
            ordered_bn254_val(50),  // (0, 100)
            ordered_bn254_val(150), // (100, 200)
            ordered_bn254_val(250), // (200, 300)
            ordered_bn254_val(400), // (300, 500)
            ordered_bn254_val(600), // (500, 700)
            ordered_bn254_val(800), // (700, 900)
            ordered_bn254_val(950), // (900, MAX)
        ],
    )
    .await;

    // 7. Replays (both earlier Batch 1 AND latest Cascade) are idempotent!
    s.retry_batch(&[b20]).await?;
    s.retry_batch(&[b30_cascade]).await?;
    s.check_non_inclusion(tree_a(), &[ordered_bn254_val(400)])
        .await;

    // 8. Exercise `pause_tree` directly (traced to Action.pauseTree!).
    s.pause_tree(tree_a(), true).await?;
    s.pause_tree(tree_a(), false).await?;

    Ok(s.finish().await)
}

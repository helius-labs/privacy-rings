//! Group E conformance scenario (S16 — Findings #4, #5, #8, #19):
//! Independent synthetic Poseidon State Merkle Tree (H=32, dense history capacity 500):
//! - Verifies exact Poseidon root, 32-element path, height, leaf_index, tree,
//!   slot-final `root_seq`, and dense `root_index` (NOT slot modulo, NOT hardcoded 42)
//! - Exercises skipped/empty slots (must NOT advance dense root_index) and
//!   same-slot multi-tx updates (overwrite the same dense entry)
//! - Exercises repeated requested leaves (`[h1, h1]`)
//! - Exercises duplicate stored output hashes across two leaf indices -> rejected
//!   with typed `validation_error` (Finding #8)
//! - Exercises empty DB (`no_data_indexed`), unknown tree (`invalid_pubkey`),
//!   missing leaf (`record_not_found`), empty/65-leaf/out-of-field (`validation_error`)

use anyhow::Result;
use solana_pubkey::Pubkey;

use crate::db::BackendConfig;
use crate::runner::TraceSession;
use crate::scenarios::{default_trees, tree_a, tree_b};
use crate::synth::{field_hash, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, TxBuilder};
use crate::trace::TraceWriter;

pub async fn s16_state_merkle_proofs_and_root_history(
    backend: &BackendConfig,
) -> Result<TraceWriter> {
    let mut s = TraceSession::start(
        backend,
        "s16_state_merkle_proofs_and_root_history",
        &default_trees(),
    )
    .await?;

    let h1 = field_hash(0x16, 1);
    let h2 = field_hash(0x16, 2);
    let h3 = field_hash(0x16, 3);
    let h_dup = field_hash(0x16, 99);
    let h_missing = field_hash(0x16, 777);
    let out_of_field = [0xFFu8; 32];
    let unknown_tree = Pubkey::new_from_array([0x99; 32]);

    // 1. Empty DB -> no_data_indexed; invalid leaves -> validation_error
    s.check_merkle_proofs(tree_a(), &[h1]).await;
    s.check_merkle_proofs(tree_a(), &[]).await;
    s.check_merkle_proofs(tree_a(), &[out_of_field]).await;
    s.check_merkle_proofs(tree_a(), &vec![h1; 65]).await;

    // 2. Updating slot 10 (tree_a dense root_index becomes 1)
    let b10 = BlockBuilder::at(10)
        .tx(TxBuilder::new(sig_bytes(0x10, 1))
            .event(
                EventBuilder::transact(tree_a(), 0)
                    .output(tag_bytes(1), h1, vec![1])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b10).await?;
    assert_eq!(s.ref_state_tree(&tree_a()).root_index(), 1);
    s.check_merkle_proofs(tree_a(), &[h1]).await;

    // 3. Empty/skipped slot 15 and tree_b-only slot 18 MUST NOT advance tree_a's dense root_index!
    s.index_block(&BlockBuilder::new(15, 10, 150).build())
        .await?;
    let b18 = BlockBuilder::new(18, 15, 180)
        .tx(TxBuilder::new(sig_bytes(0x18, 2))
            .event(
                EventBuilder::transact(tree_b(), 0)
                    .output(tag_bytes(2), field_hash(0x16, 20), vec![2])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b18).await?;
    assert_eq!(s.ref_state_tree(&tree_a()).root_index(), 1);
    s.check_merkle_proofs(tree_a(), &[h1]).await;

    // 4. Updating slot 25 with TWO transactions appending to tree_a:
    //    both same-slot updates share dense root_index = 2 (NOT 3 and NOT 25 % 500)!
    let b25 = BlockBuilder::new(25, 18, 250)
        .tx(TxBuilder::new(sig_bytes(0x25, 3))
            .event(
                EventBuilder::transact(tree_a(), 1)
                    .output(tag_bytes(1), h2, vec![3])
                    .build(),
            )
            .build())
        .tx(TxBuilder::new(sig_bytes(0x26, 4))
            .event(
                EventBuilder::transact(tree_a(), 2)
                    .output(tag_bytes(1), h3, vec![4])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b25).await?;
    assert_eq!(s.ref_state_tree(&tree_a()).root_index(), 2);

    // Multi-leaf proof AND repeated requested leaf `[h1, h1]`!
    s.check_merkle_proofs(tree_a(), &[h1, h2, h3]).await;
    s.check_merkle_proofs(tree_a(), &[h1, h1]).await;

    // Typed error checks on non-empty DB: unknown tree -> invalid_pubkey, missing leaf -> record_not_found
    s.check_merkle_proofs(unknown_tree, &[h1]).await;
    s.check_merkle_proofs(tree_a(), &[h_missing]).await;

    // 5. Finding #8: Duplicate stored output hash (`h_dup` at leaf 3 AND leaf 4 in tree_a)
    //    must be rejected with typed `validation_error`, while unique leaves still succeed!
    let b30 = BlockBuilder::new(30, 25, 300)
        .tx(TxBuilder::new(sig_bytes(0x30, 5))
            .event(
                EventBuilder::transact(tree_a(), 3)
                    .output(tag_bytes(1), h_dup, vec![5])
                    .output(tag_bytes(1), h_dup, vec![6])
                    .build(),
            )
            .build())
        .build();
    s.index_block(&b30).await?;
    assert_eq!(s.ref_state_tree(&tree_a()).root_index(), 3);
    s.check_merkle_proofs(tree_a(), &[h_dup]).await;
    s.check_merkle_proofs(tree_a(), &[h1, h3]).await;

    Ok(s.finish().await)
}

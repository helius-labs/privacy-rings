//! Kani proof that a nullifier PDA may close exactly when every accepted root
//! contains its nullifier. It is an induction over applied updates: `init`
//! establishes [`invariant`], and each update keeps it.
//!
//! A root is modeled as the number of leaves it holds, and `slot` is any slot
//! of the root history, so what holds for it holds for all of them.
//!
//! Run with `just prove-close-before-index`.

#![cfg(kani)]

use spr_tree::nullifier_tree::{
    batch::{BatchState, CachedTreeUpdate},
    constants::NULLIFIER_TREE_ZKP_BATCHES,
    layout::NullifierTreeLayout,
};
use zerocopy::FromZeros;

const ROOTS: u64 = NULLIFIER_TREE_ZKP_BATCHES as u64;
const HEIGHT: u32 = 40;

type Tree = NullifierTreeLayout<NULLIFIER_TREE_ZKP_BATCHES>;

fn any_below(end: u64) -> u64 {
    let value = kani::any();
    kani::assume(value < end);
    value
}

fn root_holding(leaves: u64) -> [u8; 32] {
    let mut root = [0u8; 32];
    root[..8].copy_from_slice(&leaves.to_le_bytes());
    root
}

/// Leaves held by the root in `slot`. An empty slot reads as zero, and no spend
/// can name it.
fn leaves_at(tree: &Tree, slot: u64) -> u64 {
    let root = tree.root_history.roots[slot as usize];
    u64::from_le_bytes(root[..8].try_into().unwrap())
}

/// Every update adds one root and `zkp_batch_size` leaves, so a root written
/// `age` updates ago holds that many batches less than the tree.
fn leaves_by_age(tree: &Tree, slot: u64) -> u64 {
    let age = (tree.root_history.current_index + ROOTS - 1 - slot) % ROOTS;
    tree.next_index.saturating_sub(age * tree.zkp_batch_size)
}

/// The oldest root holds at least the initial leaf.
fn close_before_index_is_covered(tree: &Tree) -> bool {
    let oldest = tree
        .next_index
        .saturating_sub((ROOTS - 1) * tree.zkp_batch_size);
    tree.close_before_index <= oldest.max(1)
}

fn initialized_tree(zkp_batch_size: u64) -> Tree {
    let mut tree = Tree::new_zeroed();
    tree.init(ROOTS * zkp_batch_size, zkp_batch_size, HEIGHT)
        .unwrap();
    tree
}

fn invariant(tree: &Tree, slot: u64) -> bool {
    leaves_at(tree, slot) == leaves_by_age(tree, slot) && close_before_index_is_covered(tree)
}

#[kani::proof]
#[kani::unwind(33)]
fn init_establishes_the_invariant() {
    let mut tree = initialized_tree(4999);
    assert!(tree.root_by_index(0).is_some());
    tree.root_history.roots[0] = root_holding(1);
    assert!(invariant(&tree, any_below(ROOTS)));
}

/// One update from any state the invariant allows, which includes every
/// `close_before_index` the full-batch rule can have left.
fn update_keeps_the_invariant(zkp_batch_size: u64) {
    let slot = any_below(ROOTS);
    let mut tree = initialized_tree(zkp_batch_size);
    tree.next_index = 1 + any_below(tree.capacity - zkp_batch_size);
    tree.root_history.current_index = any_below(ROOTS);
    tree.close_before_index = kani::any();
    kani::assume(close_before_index_is_covered(&tree));
    let newest = (tree.root_history.current_index + ROOTS - 1) % ROOTS;
    tree.root_history.roots[newest as usize] = root_holding(tree.next_index);
    tree.root_history.roots[slot as usize] = root_holding(leaves_by_age(&tree, slot));
    let previous = tree.close_before_index;

    // The rule does not depend on the position in the batch. The last one also
    // completes the batch.
    let zkp_batch = ROOTS - 1;
    let batch = &mut tree.batches[0];
    batch.set_state(BatchState::Full);
    batch.set_num_full_zkp_batches(ROOTS);
    batch.set_num_inserted_zkp_batches(zkp_batch);
    batch.set_cached_tree_update(
        zkp_batch as usize,
        CachedTreeUpdate {
            old_root: kani::any(),
            new_root: root_holding(tree.next_index + zkp_batch_size),
            occupied: 1,
        },
    );
    let applied = tree.apply_cached_tree_updates([0u8; 32]).unwrap().is_some();
    kani::cover!(applied, "the update is applied");
    kani::cover!(!applied, "an update from a wrong root is evicted");

    assert!(invariant(&tree, slot));
    assert!(tree.close_before_index >= previous);

    let queue_index: u64 = kani::any();
    let closable = queue_index < tree.close_before_index;
    let leaves = leaves_at(&tree, slot);
    if leaves != 0 {
        kani::assert(!closable || queue_index < leaves, "closes too early");
        if applied && slot == tree.root_history.current_index {
            kani::assert(closable || queue_index >= leaves, "closes too late");
        }
    }
}

#[kani::proof]
#[kani::unwind(33)]
fn update_keeps_the_invariant_at_mainnet_size() {
    update_keeps_the_invariant(4999);
}

#[kani::proof]
#[kani::unwind(33)]
fn update_keeps_the_invariant_at_localnet_size() {
    update_keeps_the_invariant(10);
}

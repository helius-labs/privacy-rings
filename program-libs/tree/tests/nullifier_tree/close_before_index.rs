//! Safety of `close_before_index`, checked against a model that never computes
//! it: the model records how many leaves the tree held when each root was
//! appended.
//!
//! A nullifier PDA may close only if every root a spend can still name already
//! contains the nullifier. Updates are cached directly with fake roots, so no
//! prover runs.

use std::collections::HashMap;

use crate::common::{init_tree_account_data, load_tree_account_data};
use rand::{rngs::StdRng, seq::SliceRandom, SeedableRng};
use spr_tree::nullifier_tree::{
    access::get_merkle_tree_account_size,
    batch::CachedTreeUpdate,
    constants::{NULLIFIER_TREE_INIT_ROOT_40, NUM_BATCHES},
    layout::NullifierTreeLayout,
};

const TREE_PUBKEY: [u8; 32] = [7u8; 32];
/// Larger zkp batches are not queued value by value.
const MAX_QUEUED_ZKP_BATCH_SIZE: u64 = 10;

/// Root after `update` updates.
fn root(update: u64) -> [u8; 32] {
    if update == 0 {
        return NULLIFIER_TREE_INIT_ROOT_40;
    }
    let mut root = [0u8; 32];
    root[0] = 1;
    root[24..].copy_from_slice(&update.to_be_bytes());
    root
}

/// A tree with `C` accepted roots next to the model of its history.
struct Model<const C: usize> {
    data: Vec<u8>,
    zkp_batch_size: u64,
    applied: u64,
    /// Leaves in the tree when each root was appended.
    leaves_at_root: HashMap<[u8; 32], u64>,
    last_close_before_index: u64,
}

impl<const C: usize> Model<C> {
    fn new(zkp_batch_size: u64) -> Self {
        let mut data = vec![0u8; get_merkle_tree_account_size::<C>()];
        init_tree_account_data::<C>(&mut data, C as u64 * zkp_batch_size, zkp_batch_size, 40)
            .unwrap();
        let mut model = Self {
            data,
            zkp_batch_size,
            applied: 0,
            leaves_at_root: HashMap::from([(root(0), 1)]),
            last_close_before_index: 0,
        };
        model.fill_batch();
        model.assert_safe();
        model
    }

    fn tree(&mut self) -> &mut NullifierTreeLayout<C> {
        load_tree_account_data::<C>(&mut self.data).unwrap()
    }

    fn close_before_index(&mut self) -> u64 {
        self.tree().close_before_index
    }

    /// Nullifiers whose PDA may close: queue indices start at 1.
    fn closable(&mut self) -> u64 {
        self.close_before_index().saturating_sub(1)
    }

    /// Queue one batch through the program's insert path, which reuses an
    /// `Inserted` batch. Large batches queue one value and then jump to `Full`.
    fn fill_batch(&mut self) {
        let batch_size = C as u64 * self.zkp_batch_size;
        let queued_values = if self.zkp_batch_size > MAX_QUEUED_ZKP_BATCH_SIZE {
            1
        } else {
            batch_size
        };
        let tree = self.tree();
        for _ in 0..queued_values {
            let mut nullifier = [0u8; 32];
            nullifier[24..].copy_from_slice(&tree.queue_next_index.to_be_bytes());
            tree.insert_nullifier_into_queue(&nullifier).unwrap();
        }
        if queued_values < batch_size {
            tree.queue_next_index += batch_size - queued_values;
            let batch = tree.get_current_batch_mut().unwrap();
            batch.set_num_inserted(0);
            batch.set_num_full_zkp_batches(C as u64);
            batch.advance_state_to_full().unwrap();
            tree.increment_currently_processing_batch_index_if_full()
                .unwrap();
        }
    }

    /// Cache the proof of update `update`, numbered from 1.
    fn cache(&mut self, update: u64, old_root: [u8; 32]) {
        let batch = (update - 1) as usize / C % NUM_BATCHES;
        let zkp_batch = (update - 1) as usize % C;
        self.tree().batches[batch].set_cached_tree_update(
            zkp_batch,
            CachedTreeUpdate {
                old_root,
                new_root: root(update),
                occupied: 1,
            },
        );
    }

    /// Apply what is cached, extend the model, and check it.
    fn apply_cached(&mut self) -> u64 {
        let event = self.tree().apply_cached_tree_updates(TREE_PUBKEY).unwrap();
        let num_update = event.map_or(0, |event| u64::from(event.num_update));
        for _ in 0..num_update {
            self.applied += 1;
            let leaves = 1 + self.applied * self.zkp_batch_size;
            self.leaves_at_root.insert(root(self.applied), leaves);
        }
        let leaves = 1 + self.applied * self.zkp_batch_size;
        assert_eq!(self.tree().next_index, leaves);
        self.assert_safe();
        num_update
    }

    /// Apply one update in order, queueing the batch after next when needed.
    fn step(&mut self) {
        if self.applied > 0 && self.applied.is_multiple_of(C as u64) {
            self.fill_batch();
        }
        let update = self.applied + 1;
        self.cache(update, root(update - 1));
        assert_eq!(self.apply_cached(), 1);
    }

    fn step_to(&mut self, update: u64) {
        while self.applied < update {
            self.step();
        }
    }

    /// Leaves held by the oldest root a spend can still name.
    fn leaves_in_every_accepted_root(&mut self) -> u64 {
        let accepted: Vec<[u8; 32]> = (0..C as u16)
            .filter_map(|index| self.tree().root_by_index(index))
            .collect();
        assert_eq!(accepted.len() as u64, (self.applied + 1).min(C as u64));
        accepted
            .iter()
            .map(|root| *self.leaves_at_root.get(root).expect("root in the model"))
            .min()
            .unwrap()
    }

    fn assert_safe(&mut self) {
        let covered = self.leaves_in_every_accepted_root();
        let (applied, last_close_before_index) = (self.applied, self.last_close_before_index);
        let close_before_index = self.close_before_index();
        assert!(
            close_before_index <= covered,
            "update {applied}: PDAs below {close_before_index} may close, but an accepted root holds only the leaves below {covered}"
        );
        assert!(
            close_before_index >= last_close_before_index,
            "update {applied}: close_before_index went from {last_close_before_index} back to {close_before_index}"
        );
        self.last_close_before_index = close_before_index;
    }

    /// What the full-batch rule had written by now: the start of the last fully
    /// applied batch.
    fn full_batch_close_before_index(&self) -> u64 {
        match self.applied / C as u64 {
            0 => 0,
            full_batches => 1 + (full_batches - 1) * C as u64 * self.zkp_batch_size,
        }
    }
}

/// Applies updates one by one through three batches, so both batches are
/// reused, and checks the boundaries around each full root-history cycle.
fn rolls_with_the_root_history<const C: usize>(zkp_batch_size: u64) {
    let c = C as u64;
    let mut model = Model::<C>::new(zkp_batch_size);
    for (updates, closable_zkp_batches) in [
        (c - 1, 0),
        (c, 1),
        (c + 1, 2),
        (2 * c, c + 1),
        (2 * c + 1, c + 2),
        (3 * c + 1, 2 * c + 2),
    ] {
        model.step_to(updates);
        assert_eq!(
            model.closable(),
            closable_zkp_batches * zkp_batch_size,
            "after {updates} updates"
        );
    }
}

#[test]
fn close_before_index_rolls_with_the_root_history() {
    rolls_with_the_root_history::<2>(1);
    rolls_with_the_root_history::<4>(1);
    rolls_with_the_root_history::<5>(4);
    rolls_with_the_root_history::<100>(10);
}

#[test]
fn close_before_index_rolls_with_the_root_history_at_mainnet_size() {
    rolls_with_the_root_history::<100>(4999);
}

/// A single accepted root is always the latest one, which holds every applied
/// leaf.
#[test]
fn close_before_index_follows_a_single_root() {
    let mut model = Model::<1>::new(4);
    for update in 1..=5 {
        model.step();
        assert_eq!(model.closable(), update * 4);
    }
}

/// Proofs of a batch land in random order and are applied in cascades. A proof
/// from a wrong starting root is evicted and leaves `close_before_index` in
/// place.
fn stays_safe_out_of_order<const C: usize>(zkp_batch_size: u64, seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut model = Model::<C>::new(zkp_batch_size);
    let mut largest_cascade = 0;
    for batch in 0..4u64 {
        if batch > 0 {
            model.fill_batch();
        }
        let first = batch * C as u64 + 1;

        let close_before_index = model.close_before_index();
        model.cache(first, [9u8; 32]);
        assert_eq!(model.apply_cached(), 0);
        assert_eq!(model.close_before_index(), close_before_index);

        let mut updates: Vec<u64> = (first..first + C as u64).collect();
        updates.shuffle(&mut rng);
        for update in updates {
            model.cache(update, root(update - 1));
            largest_cascade = largest_cascade.max(model.apply_cached());
        }
        assert_eq!(model.applied, (batch + 1) * C as u64);
    }
    assert!(largest_cascade > 1, "seed {seed} produced no cascade");
    assert_eq!(model.closable(), (3 * C as u64 + 1) * zkp_batch_size);
}

#[test]
fn close_before_index_stays_safe_when_proofs_land_out_of_order() {
    for seed in 0..50 {
        stays_safe_out_of_order::<4>(1, seed);
        stays_safe_out_of_order::<7>(4, seed);
    }
    stays_safe_out_of_order::<100>(4999, 0);
}

/// The first proof of a batch lands last, so one call applies the whole batch.
#[test]
fn close_before_index_covers_a_whole_batch_cascade() {
    let mut model = Model::<4>::new(4);
    for batch in 0..3u64 {
        if batch > 0 {
            model.fill_batch();
        }
        let first = batch * 4 + 1;
        for update in (first + 1..first + 4).rev() {
            model.cache(update, root(update - 1));
            assert_eq!(model.apply_cached(), 0);
        }
        model.cache(first, root(first - 1));
        assert_eq!(model.apply_cached(), 4);
        assert_eq!(model.closable(), (batch * 4 + 1) * 4);
    }
}

/// The program is upgraded after `upgrade_at` updates of the full-batch rule:
/// the first update after it brings `close_before_index` up to date.
fn catches_up_after_an_upgrade<const C: usize>(zkp_batch_size: u64, upgrade_at: u64) {
    let c = C as u64;
    let mut model = Model::<C>::new(zkp_batch_size);
    model.step_to(upgrade_at);
    let full_batch_close_before_index = model.full_batch_close_before_index();
    model.tree().close_before_index = full_batch_close_before_index;
    model.last_close_before_index = full_batch_close_before_index;
    model.assert_safe();

    for update in upgrade_at + 1..=upgrade_at + 2 * c + 1 {
        model.step();
        assert_eq!(
            model.closable(),
            (update + 1).saturating_sub(c) * zkp_batch_size,
            "upgraded at {upgrade_at}, after {update} updates"
        );
    }
}

#[test]
fn close_before_index_catches_up_after_an_upgrade_from_the_full_batch_rule() {
    for upgrade_at in 0..=13 {
        catches_up_after_an_upgrade::<4>(1, upgrade_at);
        catches_up_after_an_upgrade::<4>(4, upgrade_at);
    }
    for upgrade_at in [0, 99, 100, 150, 199, 200, 201] {
        catches_up_after_an_upgrade::<100>(4999, upgrade_at);
    }
}

//! Independent synthetic Poseidon reference trees for State (H=32) and
//! Indexed Nullifier (H=40) verification (Findings #4, #5, #6, #7).
//!
//! Constructed SOLELY from synthetic source blocks before or alongside Photon
//! ingestion—never reading Photon's `state_trees` or `indexed_trees` tables.

use std::collections::HashMap;

use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use num_bigint::BigUint;
use photon_indexer::common::bn254::BN254_FIELD_SIZE_MINUS_ONE_BYTES;

pub const STATE_HEIGHT: usize = 32;
pub const STATE_ROOT_HISTORY_CAPACITY: u16 = 500;
pub const NULLIFIER_HEIGHT: usize = 40;

fn poseidon_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Poseidon::<Fr>::new_circom(2).expect("poseidon circom2");
    hasher
        .hash_bytes_be(&[left.as_slice(), right.as_slice()])
        .expect("poseidon hash")
}

fn build_zero_hashes(height: usize) -> Vec<[u8; 32]> {
    let mut z = Vec::with_capacity(height + 1);
    z.push([0u8; 32]);
    for _ in 0..height {
        let prev = *z.last().unwrap();
        z.push(poseidon_pair(&prev, &prev));
    }
    z
}

#[derive(Debug, Clone)]
struct SparsePoseidonTree {
    height: usize,
    zeros: Vec<[u8; 32]>,
    nodes: HashMap<(usize, u64), [u8; 32]>,
}

impl SparsePoseidonTree {
    fn new(height: usize) -> Self {
        Self {
            height,
            zeros: build_zero_hashes(height),
            nodes: HashMap::new(),
        }
    }

    fn get(&self, level: usize, idx: u64) -> [u8; 32] {
        self.nodes
            .get(&(level, idx))
            .copied()
            .unwrap_or(self.zeros[level])
    }

    fn set_leaf(&mut self, leaf_index: u64, hash: [u8; 32]) {
        self.nodes.insert((0, leaf_index), hash);
        let mut idx = leaf_index;
        for level in 0..self.height {
            let sib_idx = idx ^ 1;
            let cur = self.get(level, idx);
            let sib = self.get(level, sib_idx);
            let parent = if idx & 1 == 0 {
                poseidon_pair(&cur, &sib)
            } else {
                poseidon_pair(&sib, &cur)
            };
            idx >>= 1;
            self.nodes.insert((level + 1, idx), parent);
        }
    }

    fn root(&self) -> [u8; 32] {
        self.get(self.height, 0)
    }

    fn proof_path(&self, leaf_index: u64) -> Vec<[u8; 32]> {
        let mut path = Vec::with_capacity(self.height);
        let mut idx = leaf_index;
        for level in 0..self.height {
            path.push(self.get(level, idx ^ 1));
            idx >>= 1;
        }
        path
    }
}

/// Independent synthetic State Merkle Tree (H=32) with dense slot-based root
/// history ring (capacity 500, index 0 = initial empty root, +1 per distinct
/// updating slot; skipped slots consume no entry; same-slot updates overwrite).
#[derive(Debug, Clone)]
pub struct RefStateTree {
    smt: SparsePoseidonTree,
    history: Vec<[u8; 32]>,
    cursor: u16,
    last_updating_slot: Option<u64>,
    leaf_indices_by_hash: HashMap<[u8; 32], Vec<u64>>,
}

impl RefStateTree {
    pub fn new() -> Self {
        let smt = SparsePoseidonTree::new(STATE_HEIGHT);
        let init_root = smt.root();
        let mut history = vec![[0u8; 32]; usize::from(STATE_ROOT_HISTORY_CAPACITY)];
        history[0] = init_root;
        Self {
            smt,
            history,
            cursor: 0,
            last_updating_slot: None,
            leaf_indices_by_hash: HashMap::new(),
        }
    }

    pub fn apply_block_outputs(&mut self, slot: u64, outputs: &[(u64, [u8; 32])]) {
        if outputs.is_empty() {
            return;
        }
        for &(leaf_idx, hash) in outputs {
            self.smt.set_leaf(leaf_idx, hash);
            let entry = self.leaf_indices_by_hash.entry(hash).or_default();
            if !entry.contains(&leaf_idx) {
                entry.push(leaf_idx);
            }
        }
        if self.last_updating_slot != Some(slot) {
            self.cursor = (self.cursor + 1) % STATE_ROOT_HISTORY_CAPACITY;
            self.last_updating_slot = Some(slot);
        }
        self.history[usize::from(self.cursor)] = self.smt.root();
    }

    pub fn root(&self) -> [u8; 32] {
        self.smt.root()
    }

    pub fn root_index(&self) -> u16 {
        self.cursor
    }

    pub fn proof_path(&self, leaf_index: u64) -> Vec<[u8; 32]> {
        self.smt.proof_path(leaf_index)
    }

    pub fn unique_leaf_index(&self, hash: &[u8; 32]) -> Option<u64> {
        let idxs = self.leaf_indices_by_hash.get(hash)?;
        if idxs.len() == 1 {
            Some(idxs[0])
        } else {
            None
        }
    }

    /// Returns `(root_index, root)` pairs representing the authoritative
    /// on-chain dense root history ring for seeding `RootIndexCache`.
    pub fn history_entries(&self) -> Vec<(u16, [u8; 32])> {
        let count = if self.last_updating_slot.is_none() {
            1
        } else {
            usize::from(STATE_ROOT_HISTORY_CAPACITY)
        };
        (0..count)
            .filter_map(|i| {
                let r = self.history[i];
                (i == 0 || r != [0u8; 32]).then_some((u16::try_from(i).unwrap(), r))
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct RefIndexedElem {
    pub leaf_index: u64,
    pub value: [u8; 32],
    pub next_index: u64,
    pub next_value: [u8; 32],
}

/// Independent synthetic Indexed Nullifier Tree (H=40, root history capacity 100)
/// initialized with the zeroeth exclusion sentinel `(0, [0; 32], 0, BN254_MAX)`.
#[derive(Debug, Clone)]
pub struct RefNullifierTree {
    smt: SparsePoseidonTree,
    elems: Vec<RefIndexedElem>,
    next_leaf: u64,
    root_seq: u64,
    queued: HashMap<u64, [u8; 32]>,
}

impl RefNullifierTree {
    pub fn new() -> Self {
        let mut smt = SparsePoseidonTree::new(NULLIFIER_HEIGHT);
        let sentinel = RefIndexedElem {
            leaf_index: 0,
            value: [0u8; 32],
            next_index: 0,
            next_value: BN254_FIELD_SIZE_MINUS_ONE_BYTES,
        };
        smt.set_leaf(0, poseidon_pair(&sentinel.value, &sentinel.next_value));
        Self {
            smt,
            elems: vec![sentinel],
            next_leaf: 1,
            root_seq: 0,
            queued: HashMap::new(),
        }
    }

    pub fn record_queued(&mut self, seq: u64, nullifier: [u8; 32]) {
        self.queued.insert(seq, nullifier);
    }

    pub fn root(&self) -> [u8; 32] {
        self.smt.root()
    }

    /// Preview applying `appended` queued nullifiers starting at `old_next_index`
    /// without mutating `self`, returning the exact resulting root so synthetic
    /// `NullifierTreeUpdateEvent` builders can stamp authentic on-chain roots!
    pub fn preview_batch_root(
        &self,
        old_next_index: u64,
        appended: u64,
        sequence_number: u64,
    ) -> Option<[u8; 32]> {
        let mut clone = self.clone();
        clone.apply_batch(old_next_index, appended, sequence_number)?;
        Some(clone.root())
    }

    pub fn apply_batch(
        &mut self,
        old_next_index: u64,
        appended: u64,
        sequence_number: u64,
    ) -> Option<()> {
        if appended == 0 {
            return None;
        }
        let end_leaf = old_next_index.checked_add(appended)?;
        if self.next_leaf == old_next_index {
            for offset in 0..appended {
                let seq = old_next_index + offset;
                let val = *self.queued.get(&seq)?;
                self.insert_one(val)?;
            }
            self.root_seq = sequence_number;
            Some(())
        } else if self.next_leaf < end_leaf {
            None
        } else {
            // Replay: verify all leaves match queued values.
            for offset in 0..appended {
                let seq = old_next_index + offset;
                let val = *self.queued.get(&seq)?;
                let existing = self.elems.iter().find(|e| e.leaf_index == seq)?;
                if existing.value != val {
                    return None;
                }
            }
            if self.next_leaf == end_leaf {
                self.root_seq = sequence_number;
            }
            Some(())
        }
    }

    fn insert_one(&mut self, value: [u8; 32]) -> Option<()> {
        let v_big = BigUint::from_bytes_be(&value);
        let max_big = BigUint::from_bytes_be(&BN254_FIELD_SIZE_MINUS_ONE_BYTES);
        if v_big == BigUint::ZERO || v_big >= max_big {
            return None;
        }
        if self.elems.iter().any(|e| e.value == value) {
            return None;
        }
        let pos = self.elems.iter().position(|e| {
            let lo = BigUint::from_bytes_be(&e.value);
            let hi = BigUint::from_bytes_be(&e.next_value);
            lo < v_big && v_big < hi
        })?;
        let new_idx = self.next_leaf;
        let old_next_index = self.elems[pos].next_index;
        let old_next_value = self.elems[pos].next_value;
        self.elems[pos].next_index = new_idx;
        self.elems[pos].next_value = value;
        let updated_low_idx = self.elems[pos].leaf_index;
        let updated_low_hash = poseidon_pair(&self.elems[pos].value, &self.elems[pos].next_value);

        let new_elem = RefIndexedElem {
            leaf_index: new_idx,
            value,
            next_index: old_next_index,
            next_value: old_next_value,
        };
        let new_hash = poseidon_pair(&new_elem.value, &new_elem.next_value);
        self.elems.push(new_elem);
        self.next_leaf += 1;

        self.smt.set_leaf(updated_low_idx, updated_low_hash);
        self.smt.set_leaf(new_idx, new_hash);
        Some(())
    }

    pub fn non_inclusion_path(&self, leaf: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
        let v_big = BigUint::from_bytes_be(leaf);
        let low = self.elems.iter().find(|e| {
            let lo = BigUint::from_bytes_be(&e.value);
            let hi = BigUint::from_bytes_be(&e.next_value);
            lo < v_big && v_big < hi
        })?;
        Some(self.smt.proof_path(low.leaf_index))
    }
}

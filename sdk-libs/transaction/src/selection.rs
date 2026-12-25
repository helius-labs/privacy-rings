//! Which UTXOs a spend takes.
//!
//! A spend takes default-ring UTXOs of one asset, the largest first, at most
//! [`MAX_SPEND_INPUTS`] of them and from at most [`MAX_INPUT_TREES`] trees,
//! since a proof resolves roots for that many. A balance that needs more
//! UTXOs or more trees is merged first: a merge takes plain UTXOs of one tree,
//! the smallest first, which [`select_merge`] picks.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashSet},
};

use solana_address::Address;
use spr_interface::MAX_INPUT_TREES;

use crate::{
    error::TransactionError,
    instructions::{
        merge::MAX_PLAIN_MERGE_INPUTS,
        transact::{MAX_SPEND_INPUTS, SPP_SUPPORTED_SHAPES},
    },
    utxo::WalletUtxo,
};

/// Whether a default-ring spend can select `utxo`: nonzero and not bound to a
/// custom ring.
pub fn is_spend_eligible(utxo: &WalletUtxo) -> bool {
    utxo.utxo.amount > 0 && utxo.is_default_ring_spendable()
}

/// The most UTXOs a single spend with `outputs` proof output slots can take,
/// bounded by the widest pinned shape for that width and [`MAX_SPEND_INPUTS`].
pub fn max_spend_inputs_for_outputs(outputs: usize) -> usize {
    SPP_SUPPORTED_SHAPES
        .iter()
        .filter(|shape| shape.n_outputs() >= outputs)
        .map(|shape| shape.n_inputs())
        .max()
        .unwrap_or(0)
        .min(MAX_SPEND_INPUTS)
}

/// The largest amount a single spend of `asset` can cover from `utxos`,
/// excluding nullifiers in `excluded`, within `max_inputs` (capped at
/// [`MAX_SPEND_INPUTS`]) and [`MAX_INPUT_TREES`]. Matches [`select_spend_with_limit`].
pub fn max_spendable_amount<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
    excluded: &HashSet<[u8; 32]>,
    max_inputs: usize,
) -> u64 {
    let cap = max_inputs.min(MAX_SPEND_INPUTS);
    if cap == 0 {
        return 0;
    }
    let mut free: Vec<&WalletUtxo> = candidates(utxos, asset)
        .into_iter()
        .filter(|utxo| !excluded.contains(&utxo.nullifier))
        .collect();
    free.sort_by_key(|utxo| Reverse(utxo.utxo.amount));
    max_compatible_amount(&free, cap)
}

struct TreeCandidates<'a> {
    tree_id: u16,
    /// Up to `cap` largest UTXOs on `tree_id`, sorted descending by amount.
    utxos: Vec<&'a WalletUtxo>,
    /// Exact sum of `utxos`, upper-bounding this tree's contribution to any subset.
    total: u128,
}

/// Groups `free_desc` (sorted descending by amount) by tree, keeping at most
/// the `cap` largest UTXOs per tree, ordered by highest tree total first so
/// subset searches can prune branches whose optimistic upper bound cannot win.
fn top_utxos_by_tree<'a>(free_desc: &[&'a WalletUtxo], cap: usize) -> Vec<TreeCandidates<'a>> {
    if cap == 0 {
        return Vec::new();
    }
    let mut by_tree: BTreeMap<u16, Vec<&'a WalletUtxo>> = BTreeMap::new();
    for &utxo in free_desc {
        let entry = by_tree.entry(utxo.tree_id()).or_default();
        if entry.len() < cap {
            entry.push(utxo);
        }
    }
    let mut trees: Vec<TreeCandidates<'a>> = by_tree
        .into_iter()
        .map(|(tree_id, utxos)| {
            let total = utxos.iter().map(|utxo| u128::from(utxo.utxo.amount)).sum();
            TreeCandidates {
                tree_id,
                utxos,
                total,
            }
        })
        .collect();
    trees.sort_by_key(|tree| (Reverse(tree.total), tree.tree_id));
    trees
}

/// Yields up to `limit` largest UTXOs across the trees indexed by `subset`,
/// breaking equal-amount ties by lower tree ID.
struct MergeTop<'a> {
    trees: &'a [TreeCandidates<'a>],
    subset: [usize; MAX_INPUT_TREES],
    cursors: [usize; MAX_INPUT_TREES],
    remaining: usize,
}

impl<'a> MergeTop<'a> {
    fn new(
        trees: &'a [TreeCandidates<'a>],
        subset: [usize; MAX_INPUT_TREES],
        limit: usize,
    ) -> Self {
        Self {
            trees,
            subset,
            cursors: [0; MAX_INPUT_TREES],
            remaining: limit,
        }
    }
}

impl<'a> Iterator for MergeTop<'a> {
    type Item = &'a WalletUtxo;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut best: Option<(usize, u16, &'a WalletUtxo)> = None;
        for slot in 0..MAX_INPUT_TREES {
            let tree = &self.trees[self.subset[slot]];
            if let Some(&utxo) = tree.utxos.get(self.cursors[slot]) {
                let better = best.is_none_or(|(_, best_tree_id, best_utxo)| {
                    utxo.utxo.amount > best_utxo.utxo.amount
                        || (utxo.utxo.amount == best_utxo.utxo.amount
                            && tree.tree_id < best_tree_id)
                });
                if better {
                    best = Some((slot, tree.tree_id, utxo));
                }
            }
        }
        let (slot, _, utxo) = best?;
        self.cursors[slot] += 1;
        self.remaining -= 1;
        Some(utxo)
    }
}

/// Visits every `MAX_INPUT_TREES`-subset of `trees` (sorted by `total`
/// descending) whose member totals sum to at least `min_total`. Each visit
/// returns the updated `min_total` threshold for subsequent pruning.
struct TreeSubsetSearch<'a, F> {
    trees: &'a [TreeCandidates<'a>],
    chosen: [usize; MAX_INPUT_TREES],
    min_total: u128,
    visit: F,
}

impl<'a, F> TreeSubsetSearch<'a, F>
where
    F: FnMut([usize; MAX_INPUT_TREES]) -> u128,
{
    fn run(trees: &'a [TreeCandidates<'a>], min_total: u128, visit: F) {
        let mut search = Self {
            trees,
            chosen: [0; MAX_INPUT_TREES],
            min_total,
            visit,
        };
        search.recurse(0, 0, 0);
    }

    fn recurse(&mut self, start: usize, depth: usize, chosen_total: u128) {
        if depth == MAX_INPUT_TREES {
            self.min_total = (self.visit)(self.chosen);
            return;
        }
        let needed = MAX_INPUT_TREES - depth;
        if self.trees.len().saturating_sub(start) < needed {
            return;
        }
        let end = self.trees.len() - needed;
        for i in start..=end {
            // `trees` is sorted by `total` descending, so the next `needed`
            // entries bound the total of any subset extending `chosen` from `>= i`.
            let optimistic = chosen_total
                + self.trees[i..i + needed]
                    .iter()
                    .map(|tree| tree.total)
                    .sum::<u128>();
            if optimistic < self.min_total {
                break;
            }
            self.chosen[depth] = i;
            self.recurse(i + 1, depth + 1, chosen_total + self.trees[i].total);
        }
    }
}

fn sorted_tree_ids(
    trees: &[TreeCandidates<'_>],
    subset: [usize; MAX_INPUT_TREES],
) -> [u16; MAX_INPUT_TREES] {
    let mut ids = [0u16; MAX_INPUT_TREES];
    for (slot, &index) in subset.iter().enumerate() {
        ids[slot] = trees[index].tree_id;
    }
    ids.sort_unstable();
    ids
}

/// Maximum total amount of up to `cap` UTXOs from `free_desc` (sorted descending
/// by amount) spanning at most [`MAX_INPUT_TREES`] distinct trees, clamped to
/// `u64::MAX` (the widest single-spend amount [`select_spend_with_limit`] accepts).
fn max_compatible_amount(free_desc: &[&WalletUtxo], cap: usize) -> u64 {
    let trees = top_utxos_by_tree(free_desc, cap);
    if trees.len() <= MAX_INPUT_TREES {
        return free_desc
            .iter()
            .take(cap)
            .fold(0u64, |acc, utxo| acc.saturating_add(utxo.utxo.amount));
    }
    let mut best_sum = 0u128;
    TreeSubsetSearch::run(&trees, 1, |subset| {
        let sum: u128 = MergeTop::new(&trees, subset, cap)
            .map(|utxo| u128::from(utxo.utxo.amount))
            .sum();
        best_sum = best_sum.max(sum);
        if best_sum >= u128::from(u64::MAX) {
            u128::MAX
        } else {
            best_sum + 1
        }
    });
    u64::try_from(best_sum).unwrap_or(u64::MAX)
}

/// Selects the compatible subset of at most [`MAX_INPUT_TREES`] trees from
/// `free_desc` (sorted descending by amount) that covers `amount` within
/// `max_inputs` using the fewest inputs, breaking ties by larger covered sum
/// and then by lower sorted tree IDs.
fn select_fewest_compatible_inputs(
    free_desc: &[&WalletUtxo],
    amount: u64,
    max_inputs: usize,
) -> Option<Vec<WalletUtxo>> {
    struct BestSubset {
        count: usize,
        sum: u128,
        tree_ids: [u16; MAX_INPUT_TREES],
        subset: [usize; MAX_INPUT_TREES],
    }

    let target = u128::from(amount);
    let trees = top_utxos_by_tree(free_desc, max_inputs);
    let mut best: Option<BestSubset> = None;
    TreeSubsetSearch::run(&trees, target, |subset| {
        let limit = best.as_ref().map_or(max_inputs, |current| current.count);
        let mut sum = 0u128;
        for (index, utxo) in MergeTop::new(&trees, subset, limit).enumerate() {
            sum += u128::from(utxo.utxo.amount);
            let count = index + 1;
            if sum >= target {
                let tree_ids = sorted_tree_ids(&trees, subset);
                let better = best.as_ref().is_none_or(|current| {
                    (count, Reverse(sum), tree_ids)
                        < (current.count, Reverse(current.sum), current.tree_ids)
                });
                if better {
                    best = Some(BestSubset {
                        count,
                        sum,
                        tree_ids,
                        subset,
                    });
                }
                break;
            }
        }
        target
    });
    let best = best?;
    Some(
        MergeTop::new(&trees, best.subset, best.count)
            .cloned()
            .collect(),
    )
}

/// The UTXOs a default-ring spend of `amount` of `asset` takes from `utxos`:
/// the largest first, until they cover `amount`. Zero-amount UTXOs are left
/// out: they add an input and nothing to the amount.
pub fn select_spend<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
    amount: u64,
) -> Result<Vec<WalletUtxo>, TransactionError> {
    select(candidates(utxos, asset), asset, amount, MAX_SPEND_INPUTS)
}

/// [`select_spend`] without the UTXOs whose nullifier is in `excluded`, such
/// as the UTXOs of a spend that is prepared but not sent yet. When the other
/// UTXOs do not hold `amount` and the excluded ones would cover it, this
/// fails with [`TransactionError::SpendNeedsExcludedUtxos`]. A balance that
/// needs a merge first is reported as such, excluded UTXOs or not.
pub fn select_spend_excluding<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
    amount: u64,
    excluded: &HashSet<[u8; 32]>,
) -> Result<Vec<WalletUtxo>, TransactionError> {
    select_spend_with_limit(utxos, asset, amount, excluded, MAX_SPEND_INPUTS)
}

/// [`select_spend_excluding`] bounded by at most `max_inputs` UTXOs (capped at
/// [`MAX_SPEND_INPUTS`]).
pub fn select_spend_with_limit<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
    amount: u64,
    excluded: &HashSet<[u8; 32]>,
    max_inputs: usize,
) -> Result<Vec<WalletUtxo>, TransactionError> {
    let cap = max_inputs.min(MAX_SPEND_INPUTS);
    let candidates = candidates(utxos, asset);
    let free = candidates
        .iter()
        .copied()
        .filter(|utxo| !excluded.contains(&utxo.nullifier))
        .collect();
    select(free, asset, amount, cap).map_err(|error| {
        let short = matches!(
            error,
            TransactionError::InsufficientBalance { .. }
                | TransactionError::NoSpendableBalance { .. }
        );
        if short && select(candidates, asset, amount, cap).is_ok() {
            TransactionError::SpendNeedsExcludedUtxos { amount }
        } else {
            error
        }
    })
}

/// The UTXOs a merge of `asset` takes from `utxos`: the plain ones of the tree
/// that holds the most of them, the smallest first, at most `max_inputs`
/// (capped at [`MAX_PLAIN_MERGE_INPUTS`]), leaving out those whose nullifier is in
/// `excluded`, such as the UTXOs of a prepared spend. Zero-amount UTXOs are
/// left out. Fails with [`TransactionError::NothingToMerge`] when fewer than
/// two remain.
///
/// A merge publishes one input tree, so a balance on two trees is merged one
/// tree at a time; the fuller tree goes first.
pub fn select_merge<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
    max_inputs: usize,
    excluded: &HashSet<[u8; 32]>,
) -> Result<Vec<WalletUtxo>, TransactionError> {
    let mut trees: BTreeMap<u16, Vec<&WalletUtxo>> = BTreeMap::new();
    for utxo in utxos.into_iter().filter(|utxo| {
        utxo.utxo.asset.asset == asset
            && utxo.utxo.amount > 0
            && utxo.is_plain()
            && !excluded.contains(&utxo.nullifier)
    }) {
        trees.entry(utxo.tree_id()).or_default().push(utxo);
    }
    // The lowest tree id wins a tie, so the choice does not depend on order.
    let mut selected = trees
        .into_values()
        .rev()
        .max_by_key(Vec::len)
        .unwrap_or_default();
    selected.sort_by_key(|utxo| utxo.utxo.amount);
    selected.truncate(max_inputs.min(MAX_PLAIN_MERGE_INPUTS));
    if selected.len() < 2 {
        return Err(TransactionError::NothingToMerge { asset });
    }
    Ok(selected.into_iter().cloned().collect())
}

fn candidates<'a>(
    utxos: impl IntoIterator<Item = &'a WalletUtxo>,
    asset: Address,
) -> Vec<&'a WalletUtxo> {
    utxos
        .into_iter()
        .filter(|utxo| utxo.utxo.asset.asset == asset && is_spend_eligible(utxo))
        .collect()
}

fn select(
    mut utxos: Vec<&WalletUtxo>,
    asset: Address,
    amount: u64,
    max_inputs: usize,
) -> Result<Vec<WalletUtxo>, TransactionError> {
    if amount == 0 {
        return Err(TransactionError::ZeroSpendAmount);
    }
    if utxos.is_empty() {
        return Err(TransactionError::NoSpendableBalance { asset });
    }
    let target = u128::from(amount);
    // Accumulate in `u128` so wallets whose balance exceeds `u64::MAX` remain
    // spendable, matching `max_spendable_amount` and `ConfidentialTransaction`'s
    // `i128` input accounting. Stopping as soon as `covered >= target` keeps
    // change (`covered - target`) strictly below `u64::MAX`.
    let available: u128 = utxos.iter().map(|utxo| u128::from(utxo.utxo.amount)).sum();
    if available < target {
        return Err(TransactionError::InsufficientBalance {
            requested: amount,
            available: u64::try_from(available).unwrap_or(u64::MAX),
        });
    }
    utxos.sort_by_key(|utxo| Reverse(utxo.utxo.amount));
    let mut selected = Vec::new();
    let mut covered = 0u128;
    for utxo in utxos.iter().copied().take(max_inputs) {
        covered += u128::from(utxo.utxo.amount);
        selected.push(utxo);
        if covered >= target {
            let mut trees: Vec<u16> = selected.iter().map(|utxo| utxo.tree_id()).collect();
            trees.sort_unstable();
            trees.dedup();
            if trees.len() <= MAX_INPUT_TREES {
                return Ok(selected.into_iter().cloned().collect());
            }
            if let Some(picked) = select_fewest_compatible_inputs(&utxos, amount, max_inputs) {
                return Ok(picked);
            }
            return Err(TransactionError::TooManyInputTrees {
                got: trees.len(),
                max: MAX_INPUT_TREES,
            });
        }
    }
    Err(TransactionError::SpendNeedsMerge { amount, max_inputs })
}

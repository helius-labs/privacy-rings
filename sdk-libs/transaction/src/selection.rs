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
    let mut distinct_trees: Vec<u16> = free.iter().map(|utxo| utxo.tree_id()).collect();
    distinct_trees.sort_unstable();
    distinct_trees.dedup();
    if distinct_trees.len() <= MAX_INPUT_TREES {
        return free
            .iter()
            .take(cap)
            .fold(0u64, |sum, utxo| sum.saturating_add(utxo.utxo.amount));
    }
    let mut best = 0u64;
    let mut chosen = Vec::with_capacity(MAX_INPUT_TREES);
    max_over_tree_subsets(&free, &distinct_trees, cap, 0, &mut chosen, &mut best);
    best
}

fn max_over_tree_subsets(
    free_desc: &[&WalletUtxo],
    trees: &[u16],
    cap: usize,
    start: usize,
    chosen: &mut Vec<u16>,
    best: &mut u64,
) {
    if chosen.len() == MAX_INPUT_TREES {
        let sum = free_desc
            .iter()
            .filter(|utxo| chosen.contains(&utxo.tree_id()))
            .take(cap)
            .fold(0u64, |acc, utxo| acc.saturating_add(utxo.utxo.amount));
        *best = (*best).max(sum);
        return;
    }
    for i in start..trees.len() {
        chosen.push(trees[i]);
        max_over_tree_subsets(free_desc, trees, cap, i + 1, chosen, best);
        chosen.pop();
    }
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
    let available = utxos
        .iter()
        .try_fold(0u64, |total, utxo| total.checked_add(utxo.utxo.amount))
        .ok_or(TransactionError::SelectedBalanceOverflow)?;
    if available < amount {
        return Err(TransactionError::InsufficientBalance {
            requested: amount,
            available,
        });
    }
    utxos.sort_by_key(|utxo| Reverse(utxo.utxo.amount));
    let mut selected = Vec::new();
    let mut covered = 0u64;
    for utxo in utxos.into_iter().take(max_inputs) {
        // At most `available`, which did not overflow.
        covered += utxo.utxo.amount;
        selected.push(utxo.clone());
        if covered >= amount {
            let mut trees: Vec<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
            trees.sort_unstable();
            trees.dedup();
            if trees.len() > MAX_INPUT_TREES {
                return Err(TransactionError::TooManyInputTrees {
                    got: trees.len(),
                    max: MAX_INPUT_TREES,
                });
            }
            return Ok(selected);
        }
    }
    Err(TransactionError::SpendNeedsMerge { amount, max_inputs })
}

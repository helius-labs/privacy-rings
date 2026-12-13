//! Balance views, device input limits and short-lived UTXO reads.

use std::{cmp::Reverse, collections::HashSet};

use spr_interface::MAX_INPUT_TREES;
use spr_transaction::{AssetBalance, SpendableDecryptionResult, WalletUtxo};

#[cfg(doc)]
use super::account::WalletConfig;
use super::{block_time, spend::max_spend_inputs, utxos::is_free, Wallet};
use crate::{activity::ActivityEntry, asset::mint_name, error::WalletError};

/// The private balances, one per asset held, and the history, newest first.
/// UTXOs in [`Self::unresolved_assets`] are excluded from both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletOverview {
    pub balances: Vec<TokenBalance>,
    pub activity: Vec<ActivityEntry>,
    pub unresolved_assets: UnresolvedAssets,
}

/// Assets of wallet UTXOs that could not be resolved after refreshing the
/// pool's registrations.
///
/// Their UTXOs are excluded from balances and activity. This also includes
/// mints excluded by [`WalletConfig::mints`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedAssets {
    /// Unresolved asset ids, sorted and deduplicated. These are supplied by
    /// senders and may not correspond to a registered asset.
    pub asset_ids: Vec<u64>,
    /// Base58 mints from deposits or merge outputs with no known asset id.
    pub mints: Vec<String>,
}

/// A spendable private balance. `mint` is `None` for SOL.
///
/// `amount` is what the indexer has confirmed for this wallet, `reserved`
/// included: a payment or change on its way appears once its transaction is
/// confirmed and indexed. Reservations live in this open wallet's memory
/// only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBalance {
    pub mint: Option<String>,
    pub amount: u64,
    /// How many spendable UTXOs the amount is in: what a spend of all of it
    /// takes, and what a merge reduces.
    pub utxos: u64,
    /// The part of `amount` in UTXOs this wallet's prepared spends hold.
    pub reserved: u64,
    /// One entry per proof width the pinned shapes offer (2, 4, 8 and 16
    /// outputs), ascending. A spend with `k` private outputs proves with
    /// `k + 1` outputs, its change included, and public outputs take no
    /// slot: a withdrawal, a withdrawal with one private fee, or a send to
    /// one wallet reads the entry with `outputs: 2`, a send to one wallet
    /// with a fee the entry with `outputs: 4`. The limits include any
    /// application fee the spend pays.
    pub limits: Vec<SpendLimit>,
}

/// The most one spend of up to `outputs` outputs, change included, can take
/// now without a merge: from the unreserved UTXOs, largest first, within the
/// UTXO cap of that width and two trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendLimit {
    pub outputs: u64,
    pub amount: u64,
}

/// `balance` with what prepared spends reserve of it and its limit per proof
/// width, each capped at `configured_cap` UTXOs.
pub(super) fn token_balance(
    balance: &AssetBalance,
    reserved: &HashSet<[u8; 32]>,
    configured_cap: usize,
) -> TokenBalance {
    TokenBalance {
        mint: mint_name(&balance.mint),
        amount: balance.amount,
        utxos: balance.utxos.len() as u64,
        reserved: balance
            .utxos
            .iter()
            .filter(|utxo| reserved.contains(&utxo.nullifier))
            .map(|utxo| utxo.utxo.amount)
            .sum(),
        limits: proof_widths()
            .into_iter()
            .map(|outputs| SpendLimit {
                outputs: outputs as u64,
                amount: spend_limit(
                    &balance.utxos,
                    reserved,
                    configured_cap.min(max_spend_inputs(outputs)),
                ),
            })
            .collect(),
    }
}

/// The distinct output counts of the pinned shapes, ascending.
pub(super) fn proof_widths() -> Vec<usize> {
    let mut widths: Vec<usize> = spr_client::SPP_SUPPORTED_SHAPES
        .iter()
        .map(|shape| shape.n_outputs())
        .collect();
    widths.sort_unstable();
    widths.dedup();
    widths
}

/// The most a spend of up to `cap` UTXOs can take from `utxos`, those in
/// `reserved` left out, as selection would take them: the largest first,
/// stopping before a UTXO past the cap or on a third tree. Every amount up
/// to it selects; one more fails.
pub(super) fn spend_limit(utxos: &[WalletUtxo], reserved: &HashSet<[u8; 32]>, cap: usize) -> u64 {
    let mut candidates: Vec<&WalletUtxo> = utxos
        .iter()
        .filter(|utxo| is_free(utxo, reserved))
        .collect();
    candidates.sort_by_key(|utxo| Reverse(utxo.utxo.amount));
    let mut trees: Vec<u16> = Vec::with_capacity(MAX_INPUT_TREES);
    let mut limit = 0u64;
    for utxo in candidates.into_iter().take(cap) {
        if !trees.contains(&utxo.tree_id()) {
            if trees.len() == MAX_INPUT_TREES {
                break;
            }
            trees.push(utxo.tree_id());
        }
        limit = limit.saturating_add(utxo.utxo.amount);
    }
    limit
}

impl Wallet {
    /// Spendable private balances, read from the indexer now: one per asset
    /// held in SOL and the mints the wallet knows, each with what prepared
    /// spends reserve of it and the most one spend can take per proof width.
    pub fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        let spendable = self.spendable()?;
        self.token_balances(&spendable)
    }

    /// [`Self::balances`] and [`Self::activity`] from one read of the
    /// indexer, and the assets of UTXOs that could not be included in either.
    pub fn overview(&self) -> Result<WalletOverview, WalletError> {
        let scan = self.scan()?;
        Ok(WalletOverview {
            balances: self.token_balances(&scan.spendable)?,
            activity: block_time::entries(self, &scan)?,
            unresolved_assets: UnresolvedAssets {
                asset_ids: scan.history.unknown_asset_ids.iter().copied().collect(),
                mints: scan
                    .history
                    .unknown_mints
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
        })
    }

    /// [`TokenBalance`]s of `spendable`, against the UTXOs prepared spends
    /// reserve now.
    fn token_balances(
        &self,
        spendable: &SpendableDecryptionResult,
    ) -> Result<Vec<TokenBalance>, WalletError> {
        let reserved = self.reserved()?;
        Ok(spendable
            .balances
            .assets
            .iter()
            .map(|balance| token_balance(balance, &reserved, self.max_spend_inputs))
            .collect())
    }

    /// Spendable private balance of SOL (`mint` `None`) or `mint`, read from
    /// the indexer now.
    pub fn private_balance(&self, mint: Option<String>) -> Result<u64, WalletError> {
        // A mint the pool has not registered holds nothing: zero, not a
        // failure.
        let asset = self.assets().asset(&self.client, mint.as_deref())?;
        Ok(self
            .spendable()?
            .balances
            .get_balance(asset.mint)
            .map_or(0, |balance| balance.amount))
    }

    /// Transaction history, read from the indexer now, newest first: one
    /// entry per asset each transaction moved, in SOL and every mint
    /// [`Self::balances`] reports.
    ///
    /// The indexer does not say which spends were withdrawals: a spend whose
    /// outputs are all this wallet's own is listed as a withdrawal, one with
    /// another wallet's output as sent. Non-own private recipient tags are
    /// included without extra registry or transaction reads. Block times come
    /// from the RPC for a bounded number of the newest uncached slots per
    /// read, with bounded concurrency; an unavailable timestamp stays `None`,
    /// is asked for again after a growing wait, and never fails the read.
    pub fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        let scan = self.scan()?;
        block_time::entries(self, &scan)
    }
}

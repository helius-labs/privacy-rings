//! Public UTXO descriptions and exact merge input selection. Private openings
//! stay in the wallet; the application refers to UTXOs by their commitments.

use std::collections::HashSet;

use spr_transaction::WalletUtxo;

use crate::{asset::mint_name, error::WalletError, wallet::Wallet};

/// An unreserved, nonzero default-ring UTXO from a confirmed indexer scan.
/// This description does not reserve the UTXO or guarantee future availability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendableUtxo {
    /// The published commitment as 64 lowercase hex characters. Stable across
    /// scans and restarts of the same wallet on the same deployment.
    pub id: String,
    /// `None` for SOL; otherwise the SPL mint's base58 address.
    pub mint: Option<String>,
    /// Integer base units, never a floating-point token amount.
    pub amount: u64,
    pub tree_id: u16,
    /// Merges require plain UTXOs, without attached data or ring bindings.
    pub mergeable: bool,
}

impl Wallet {
    /// Read spendable UTXOs now, excluding this wallet's reservations,
    /// including predicted cache outputs. As with balances, unresolved assets
    /// are omitted. Restore pending transactions before listing UTXOs after a
    /// restart.
    pub fn spendable_utxos(&self) -> Result<Vec<SpendableUtxo>, WalletError> {
        // Before the read: a UTXO a send spends while it runs was held then.
        let reserved = self.reserved()?;
        Ok(describe_utxos(self.spendable()?.utxos(), &reserved))
    }
}

/// Whether a spend can take `utxo` now: nonzero, of the default-ring
/// circuit, and not in `reserved`. The Zolana SDK's selection filter, which
/// is not public.
pub(crate) fn is_free(utxo: &WalletUtxo, reserved: &HashSet<[u8; 32]>) -> bool {
    utxo.utxo.amount > 0 && utxo.is_default_ring_spendable() && !reserved.contains(&utxo.nullifier)
}

pub(crate) fn describe_utxos<'a>(
    utxos: impl Iterator<Item = &'a WalletUtxo>,
    reserved: &HashSet<[u8; 32]>,
) -> Vec<SpendableUtxo> {
    utxos
        .filter(|utxo| is_free(utxo, reserved))
        .map(|utxo| SpendableUtxo {
            id: hex::encode(utxo.utxo_hash),
            mint: mint_name(&utxo.utxo.asset.asset),
            amount: utxo.utxo.amount,
            tree_id: utxo.tree_id(),
            mergeable: utxo.is_plain(),
        })
        .collect()
}

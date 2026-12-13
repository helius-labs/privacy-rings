//! Public note descriptions and exact merge input selection. Private openings
//! stay in the wallet; the application refers to notes by their commitments.

use std::collections::HashSet;

use spr_transaction::WalletUtxo;

use super::Wallet;
use crate::{asset::mint_name, error::WalletError};

/// An unreserved, nonzero default-ring note from a confirmed indexer scan.
/// This description does not reserve the note or guarantee future availability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendableNote {
    /// The published commitment as 64 lowercase hex characters. Stable across
    /// scans and restarts of the same wallet on the same deployment.
    pub id: String,
    /// `None` for SOL; otherwise the SPL mint's base58 address.
    pub mint: Option<String>,
    /// Integer base units, never a floating-point token amount.
    pub amount: u64,
    pub tree_id: u16,
    /// Merges require plain notes, without attached data or ring bindings.
    pub mergeable: bool,
}

impl Wallet {
    /// Read spendable notes now, excluding this wallet's reservations,
    /// including predicted cache outputs. As with balances, unresolved assets
    /// are omitted. Restore pending transactions before listing notes after a
    /// restart.
    pub fn spendable_notes(&self) -> Result<Vec<SpendableNote>, WalletError> {
        let spendable = self.spendable()?;
        Ok(describe_notes(spendable.utxos(), &self.reserved()?))
    }
}

/// Whether a spend can take `note` now: nonzero, of the default-ring
/// circuit, and not in `reserved`. The Zolana SDK's selection filter, which
/// is not public.
pub(super) fn is_free(note: &WalletUtxo, reserved: &HashSet<[u8; 32]>) -> bool {
    note.utxo.amount > 0 && note.is_default_ring_spendable() && !reserved.contains(&note.nullifier)
}

pub(super) fn describe_notes<'a>(
    notes: impl Iterator<Item = &'a WalletUtxo>,
    reserved: &HashSet<[u8; 32]>,
) -> Vec<SpendableNote> {
    notes
        .filter(|note| is_free(note, reserved))
        .map(|note| SpendableNote {
            id: hex::encode(note.utxo_hash),
            mint: mint_name(&note.utxo.asset.asset),
            amount: note.utxo.amount,
            tree_id: note.tree_id(),
            mergeable: note.is_plain(),
        })
        .collect()
}

#[cfg(test)]
mod tests;

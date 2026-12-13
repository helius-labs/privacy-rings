//! Public note descriptions and exact merge input selection. Private openings
//! stay in the wallet; the application refers to notes by their commitments.
use super::{util::invalid, Wallet};
use crate::{asset::mint_name, error::WalletError};
use spr_transaction::WalletUtxo;
use std::collections::{HashMap, HashSet};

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
    pub fn spendable_notes(&mut self) -> Result<Vec<SpendableNote>, WalletError> {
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

/// The most real inputs of a `CreateCache` and `MergeTransact` in a
/// 4096-byte v1 message. The compiled transaction is also checked before it
/// is returned.
pub(super) const MAX_CACHED_MERGE_INPUTS: usize = 51;

/// Parse ordered note IDs: 2 to [`MAX_CACHED_MERGE_INPUTS`] distinct
/// lowercase hex commitments.
pub(super) fn merge_input_ids(ids: &[String]) -> Result<Vec<[u8; 32]>, WalletError> {
    if !(2..=MAX_CACHED_MERGE_INPUTS).contains(&ids.len()) {
        return Err(invalid("a cached merge takes 2 to 51 input ids"));
    }
    let mut seen = HashSet::new();
    ids.iter()
        .map(|id| {
            let mut hash = [0; 32];
            if id.bytes().any(|byte| byte.is_ascii_uppercase())
                || hex::decode_to_slice(id, &mut hash).is_err()
            {
                return Err(invalid(
                    "note ID must be a 32-byte lowercase hex commitment",
                ));
            }
            if !seen.insert(hash) {
                return Err(invalid("duplicate merge input ID"));
            }
            Ok(hash)
        })
        .collect()
}

/// The notes `ids` name, in that order. A missing, reserved, off-tree or
/// non-plain note fails; nothing is substituted. Mixed mints fail when the
/// merge is built.
pub(super) fn select_merge_inputs<'a>(
    notes: impl Iterator<Item = &'a WalletUtxo>,
    ids: &[[u8; 32]],
    tree_id: u16,
    reserved: &HashSet<[u8; 32]>,
) -> Result<Vec<WalletUtxo>, WalletError> {
    let by_hash: HashMap<_, _> = notes.map(|note| (note.utxo_hash, note)).collect();
    ids.iter()
        .map(|id| {
            let note = by_hash
                .get(id)
                .ok_or_else(|| invalid("merge input is no longer available"))?;
            if reserved.contains(&note.nullifier) {
                return Err(WalletError::NotesReserved {
                    amount: note.utxo.amount,
                });
            }
            if note.tree_id() != tree_id {
                return Err(invalid("merge input is not on the cache target tree"));
            }
            if note.utxo.amount == 0 || !note.is_plain() {
                return Err(invalid("merge input must be a nonzero plain note"));
            }
            Ok((*note).clone())
        })
        .collect()
}

#[cfg(test)]
mod tests;

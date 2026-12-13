//! The wallet's history, as the Zolana SDK reads and classifies it.

use std::collections::{BTreeSet, HashMap, HashSet};

use solana_pubkey::Pubkey;
use spr_client::{rpc::OutputSlot, UtxoScanResult};
use spr_interface::event::OutputDataEncoding;
use spr_transaction::{
    AssetRegistry, EncryptedScheme, History, HistoryEntry, HistoryKind, ShieldedTransaction,
};

#[cfg(doc)]
use crate::lookup::TransactionLookup;
use crate::{asset::mint_name, error::WalletError, wallet::Wallet};

/// What a history entry did, from this wallet's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityKind {
    /// Public funds moved into the private balance.
    Deposit,
    /// A transfer from another wallet.
    Received,
    /// A transfer to another wallet.
    Sent,
    /// Private funds moved to a public account.
    Withdrawal,
    /// UTXOs moved within this wallet: a merge, or a transfer to itself.
    SelfTransfer,
}

/// What one transaction did to the wallet's balance of one asset.
///
/// Amounts are in base units: lamports for SOL, the mint's smallest unit
/// otherwise. `mint` is `None` for SOL. Sent and withdrawn amounts are what
/// left the private balance, change excluded; a self transfer's is what it
/// spent.
///
/// The optional block time is in Unix seconds. Outgoing recipients are the
/// sorted, unique private addresses the signature's non-own output tags name,
/// the same from every read. See [`TransactionLookup::payments`] for public
/// destinations and individual amounts.
///
/// The stable `index` is the pool's asset id (1 for SOL); together with
/// `signature` and `slot`, it identifies the same asset row across reads.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque, dart_metadata = ("freezed")))]
pub struct ActivityEntry {
    pub kind: ActivityKind,
    pub mint: Option<String>,
    pub amount: u64,
    pub signature: String,
    pub slot: u64,
    /// Estimated block production time, in Unix seconds. `None` when the RPC
    /// has no timestamp for this slot or the time lookup failed.
    pub block_time: Option<i64>,
    /// Private recipient addresses from this signature's non-own output
    /// tags, sorted and deduplicated. Empty for incoming and self transfers.
    /// Tags do not identify assets, so a multi-asset signature repeats the
    /// same addresses on each outgoing row, in activity, overview and
    /// transaction lookup alike. Public recipients and per-output amounts
    /// are in [`TransactionLookup::payments`].
    pub recipients: Vec<String>,
    /// Stable asset-row index: the pool's asset id (1 for SOL), not the row's
    /// position in a list or the TS SDK's output-leaf index. Together with
    /// `signature` and `slot`, this identifies the same row across reads.
    pub index: u64,
}

impl Wallet {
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
        self.activity_of(&self.scan()?)
    }

    /// `scan`'s history, with the block times the wallet has or can read now.
    pub(crate) fn activity_of(
        &self,
        scan: &UtxoScanResult,
    ) -> Result<Vec<ActivityEntry>, WalletError> {
        let mut entries = entries(&scan.history, &scan.asset_registry)?;
        self.set_block_times(&mut entries);
        Ok(entries)
    }
}

/// `history` newest first: one entry per asset a transaction moved.
pub(crate) fn entries(
    history: &History,
    assets: &AssetRegistry,
) -> Result<Vec<ActivityEntry>, WalletError> {
    let owned: HashSet<_> = history.utxos.iter().map(|utxo| utxo.utxo_hash).collect();
    let mut recipients = HashMap::<_, BTreeSet<_>>::new();
    for tx in &history.transactions {
        recipients
            .entry(tx.tx_signature)
            .or_default()
            .extend(self::recipients(tx, |slot| {
                history.view_tags.contains(&slot.view_tag)
                    || owned.contains(&slot.output_context.hash)
            }));
    }
    let none = BTreeSet::new();
    history
        .entries()
        .into_iter()
        .map(|entry| {
            let addresses = recipients.get(&entry.tx_signature).unwrap_or(&none);
            activity_entry(entry, assets, addresses)
        })
        .collect()
}

/// The private addresses `tx`'s output tags name, `own` outputs excluded:
/// the one rule activity, overview and transaction lookup share. Ring
/// discovery tags are not recipient Solana addresses.
pub(crate) fn recipients<'a>(
    tx: &'a ShieldedTransaction,
    own: impl Fn(&OutputSlot) -> bool + 'a,
) -> impl Iterator<Item = String> + 'a {
    let ring = tx.ring_config.is_some() || tx.ring_program_id.is_some();
    tx.output_slots
        .iter()
        .filter(move |slot| !ring && !own(slot) && confidential_body(slot).is_some())
        .map(|slot| Pubkey::new_from_array(slot.view_tag).to_string())
}

/// `slot`'s confidential ciphertext, without its scheme byte.
pub(crate) fn confidential_body(slot: &OutputSlot) -> Option<Vec<u8>> {
    let OutputDataEncoding::Encrypted(mut blob) = slot.output_data()? else {
        return None;
    };
    (blob.first() == Some(&EncryptedScheme::Confidential.as_byte())).then(|| blob.split_off(1))
}

/// `entry` as the application reads it, without its block time. An outgoing
/// row names `recipients`, the private addresses its signature paid.
pub(crate) fn activity_entry(
    entry: HistoryEntry,
    assets: &AssetRegistry,
    recipients: &BTreeSet<String>,
) -> Result<ActivityEntry, WalletError> {
    let index = assets.asset_id(&entry.mint)?;
    let (kind, outgoing) = match entry.kind {
        HistoryKind::Deposit => (ActivityKind::Deposit, false),
        HistoryKind::Received => (ActivityKind::Received, false),
        HistoryKind::Sent => (ActivityKind::Sent, true),
        HistoryKind::Withdrawal => (ActivityKind::Withdrawal, true),
        HistoryKind::SelfTransfer => (ActivityKind::SelfTransfer, false),
    };
    Ok(ActivityEntry {
        kind,
        mint: mint_name(&entry.mint),
        amount: entry.amount,
        signature: entry.tx_signature.to_string(),
        slot: entry.slot,
        block_time: None,
        recipients: if outgoing {
            recipients.iter().cloned().collect()
        } else {
            Vec::new()
        },
        index,
    })
}

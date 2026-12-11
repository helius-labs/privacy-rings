//! What a read of the wallet learned of the chain, for the next read to
//! start from.
//!
//! The SDK's own scan ([`spr_client::UtxoScan`]) reads a wallet's whole
//! history each time. A wallet that is read every few seconds, as a phone
//! reads it, pays for that with every read: the requests grow with the
//! history. A ledger holds the transactions a read returned, and a read that
//! starts from one asks the indexer only for what came after them.
//!
//! The library keeps no ledger: a read returns one as bytes, the application
//! stores them, and gives them to the next read.
//!
//! What makes that sound is the slot every read requires of the indexer
//! (`IndexerRpcConfig::require_slot`): an answer is accepted only from an
//! indexer that has persisted it, so the answer holds every match at or
//! below it. The ledger keeps [`REREAD_SLOTS`] fewer than that as read for
//! good, and asks for the rest again on the next read: a confirmed block that
//! is dropped after all is then dropped here too.
//!
//! The pool's registrations follow the same rule. A ledger keeps the ones a
//! note in a transaction kept for good names: a note is made after its asset
//! was registered, so a registration is as final as the note. One a read
//! listed for a newer note is listed again by the next read, and a mint or
//! an id that a dropped block had given away is read as the chain has it.
//!
//! A ledger is of one cluster, named by its genesis hash: the same account
//! has the same shielded address on every cluster, and its history on one is
//! not its history on another.
//!
//! A read changes nothing in the ledger it started from: it returns the next
//! one, and only a read that ended well returns any.

use std::{
    collections::{BTreeMap, HashSet},
    time::{Duration, Instant},
};

use borsh::{BorshDeserialize, BorshSerialize};
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_client::{
    fetch_spl_asset_registrations, ClientError, EncryptedUtxoMatch, HistoryFilters,
    IndexerRpcConfig, Rpc, SlotFilter, UtxoScanResult,
};
use spr_interface::event::MessageData;
use spr_keypair::{ShieldedAddress, X25519Pubkey};
use spr_transaction::{
    verify_owned, AssetRegistry, DecryptionResult, History, OutputContext, OutputSlot,
    ShieldedKeys, ShieldedTransaction, WalletUtxo, SOL_MINT,
};

const PAGE_LIMIT: u32 = 1_000;

/// The newest slots of a read that the next read asks for again, about half
/// a minute of them: twice what a block needs to be final.
const REREAD_SLOTS: u64 = 64;

/// The first byte of an exported ledger. A ledger of another version is not
/// read: the wallet starts from an empty one.
const VERSION: u8 = 2;

/// One transaction of the indexer's as the scan identifies it. A proofless
/// deposit arrives one output at a time, so its leaf is part of its identity.
type Seen = (Signature, Option<u16>, Option<u64>);

fn identity(transaction: &ShieldedTransaction) -> Seen {
    let leaf = transaction
        .proofless
        .then(|| transaction.output_slots.first())
        .flatten()
        .map(|slot| slot.output_context.leaf_index);
    (transaction.tx_signature, transaction.event_index, leaf)
}

/// What a read asked for over the network, after the RPC's slot.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Asked {
    /// The pages asked of the indexer. One that was asked again while the
    /// indexer caught up with the read's slot counts once.
    pub(crate) requests: u32,
    /// The time those took, the wait for the indexer included.
    pub(crate) time: Duration,
    /// The time the Solana RPC took to list the pool's registrations, for a
    /// read that met an asset the ledger does not name.
    pub(crate) registry: Duration,
}

impl Asked {
    fn of<T>(&mut self, request: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let answer = request();
        self.requests += 1;
        self.time += started.elapsed();
        answer
    }
}

/// What the wallet's reads have learned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ledger {
    /// Every transaction read, in the order read.
    transactions: Vec<ShieldedTransaction>,
    /// The slot `transactions` is complete and final through: nothing at or
    /// below it is asked for again. `None` before the first read.
    through: Option<u64>,
    /// The pool's registrations that `transactions` at or below `through`
    /// name, as `(asset id, mint)` in the order of their ids: final, as those
    /// transactions are.
    assets: Vec<(u64, Pubkey)>,
}

/// One read of a wallet: what the SDK's scan returns, the ledger the next
/// read starts from, and what the read asked over the network.
pub(crate) struct ReadOutcome {
    pub(crate) scan: UtxoScanResult,
    pub(crate) ledger: Ledger,
    pub(crate) asked: Asked,
    /// The newest tree the indexer said outputs go to: what the last page
    /// of this read named.
    pub(crate) output_tree_id: Option<u16>,
}

impl Ledger {
    /// The slot it is complete through.
    pub(crate) fn through(&self) -> Option<u64> {
        self.through
    }

    /// How many transactions it holds.
    pub(crate) fn len(&self) -> usize {
        self.transactions.len()
    }

    fn registry(&self) -> Result<AssetRegistry, ClientError> {
        Ok(AssetRegistry::new(self.assets.iter().copied())?)
    }

    /// One read of the wallet of `keys`: what the SDK's scan returns, read
    /// from this ledger and from what the indexer has above it, the ledger
    /// the next read starts from, and what was asked over the network for it.
    ///
    /// A note in an asset this ledger does not name has the pool's
    /// registrations listed, once a read, and the read goes by that listing:
    /// it is the pool's whole registry as the chain has it now, so it stands
    /// in for what the ledger named, never beside it.
    ///
    /// `slot` is required of the indexer before any answer is accepted: the
    /// Solana RPC's own slot, so a spend it holds is read as spent.
    pub(crate) fn read<K: ShieldedKeys + ?Sized, I: Rpc + ?Sized>(
        &self,
        keys: &K,
        indexer: &I,
        config: IndexerRpcConfig,
        slot: u64,
    ) -> Result<ReadOutcome, ClientError> {
        let mut asked = Asked::default();
        let config = IndexerRpcConfig {
            require_slot: Some(slot),
            ..config
        };
        let filters = HistoryFilters {
            slot: SlotFilter {
                gt: self.through,
                ..SlotFilter::default()
            },
        };
        let mut assets = self.registry()?;
        let mut registry_refreshed = false;

        let address = keys.address()?;
        let mut tags = vec![address.signing_pubkey.confidential_view_tag()?];
        tags.extend(keys.viewing_public_keys().iter().map(X25519Pubkey::u));

        // What is kept for good. The rest of the last read is asked for again.
        let mut transactions: Vec<ShieldedTransaction> = self
            .transactions
            .iter()
            .filter(|transaction| self.through.is_some_and(|slot| transaction.slot <= slot))
            .cloned()
            .collect();
        let mut seen: HashSet<Seen> = transactions.iter().map(identity).collect();
        let mut decrypted = DecryptionResult::default();
        decrypted.extend(keys, &transactions, &assets)?;

        // The output tree the last page read named; every page reports it.
        let mut output_tree_id = None;
        let mut batch = unseen(
            &mut seen,
            tagged_transactions(
                indexer,
                &tags,
                filters,
                config,
                &mut output_tree_id,
                &mut asked,
            )?,
        );
        let mut queried = HashSet::new();
        loop {
            decrypted.extend(keys, &batch, &assets)?;
            transactions.append(&mut batch);
            if !registry_refreshed && has_unknown_assets(&decrypted) {
                let min_context_slot = transactions
                    .iter()
                    .map(|transaction| transaction.slot)
                    .chain([slot])
                    .max();
                // One `getProgramAccounts` of the Solana RPC, not the indexer.
                let listing = Instant::now();
                let registrations = fetch_spl_asset_registrations(indexer, min_context_slot);
                asked.registry += listing.elapsed();
                assets = AssetRegistry::new(
                    registrations?
                        .into_iter()
                        .map(|mint| (mint.asset_id, mint.asset)),
                )?;
                registry_refreshed = true;
                decrypted = DecryptionResult::default();
                decrypted.extend(keys, &transactions, &assets)?;
            }
            let owned = verify_owned(keys, &decrypted)?;
            let spendable = owned.spendable();
            // A note unspent in what is kept can only have been spent above
            // it, and one found above it was made there: either way its
            // spend, if there is one, is above the ledger.
            let nullifiers: Vec<_> = spendable
                .utxos()
                .map(|utxo| utxo.nullifier)
                .filter(|nullifier| queried.insert(*nullifier))
                .collect();
            batch = unseen(
                &mut seen,
                spending_transactions(
                    indexer,
                    &nullifiers,
                    filters,
                    config,
                    &mut output_tree_id,
                    &mut asked,
                )?,
            );
            if batch.is_empty() {
                let through = slot.saturating_sub(REREAD_SLOTS);
                let through = self.through.map_or(through, |kept| kept.max(through));
                let ledger = Ledger {
                    transactions: transactions.clone(),
                    through: Some(through),
                    assets: final_registrations(&owned.utxos, through),
                };
                let scan = UtxoScanResult {
                    asset_registry: assets,
                    spendable: spendable
                        .with_latest_tree_id(output_tree_id)
                        .with_transaction_keys(keys)?,
                    history: History {
                        utxos: owned.utxos,
                        transactions,
                        unknown_asset_ids: owned.unknown_asset_ids,
                        unknown_mints: owned.unknown_mints,
                        view_tags: tags.into_iter().collect(),
                    },
                };
                return Ok(ReadOutcome {
                    scan,
                    ledger,
                    asked,
                    output_tree_id,
                });
            }
        }
    }

    /// The ledger as bytes, for the application to keep between runs, read
    /// for the wallet of `address` on the cluster of genesis hash `cluster`.
    /// It names the wallet's transactions, which is what a viewing key
    /// reveals: store it as the application stores the wallet's keys.
    pub(crate) fn export(&self, address: &ShieldedAddress, cluster: &[u8; 32]) -> Vec<u8> {
        let saved = Saved {
            address: address.to_bytes().to_vec(),
            cluster: *cluster,
            through: self.through,
            assets: self
                .assets
                .iter()
                .map(|(asset_id, mint)| (*asset_id, mint.to_bytes()))
                .collect(),
            transactions: self
                .transactions
                .iter()
                .map(SavedTransaction::from)
                .collect(),
        };
        let mut bytes = vec![VERSION];
        // Writing into a `Vec` does not fail.
        let _ = saved.serialize(&mut bytes);
        bytes
    }

    /// The ledger [`Self::export`] wrote for the wallet of `address` on the
    /// cluster of genesis hash `cluster`. `None` for any other bytes: another
    /// version, another wallet, another cluster, a damaged copy. The wallet
    /// then reads from the beginning, which is always right.
    pub(crate) fn import(
        bytes: &[u8],
        address: &ShieldedAddress,
        cluster: &[u8; 32],
    ) -> Option<Ledger> {
        let (&version, body) = bytes.split_first()?;
        if version != VERSION {
            return None;
        }
        let saved = Saved::try_from_slice(body).ok()?;
        if saved.address != address.to_bytes() || saved.cluster != *cluster {
            return None;
        }
        let transactions = saved
            .transactions
            .into_iter()
            .map(ShieldedTransaction::try_from)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        // A transaction above what the ledger is complete through is asked
        // for again anyway; one that claims to be kept without a slot to be
        // kept through is not a ledger this library wrote.
        saved.through?;
        let ledger = Ledger {
            transactions,
            through: saved.through,
            assets: saved
                .assets
                .into_iter()
                .map(|(asset_id, mint)| (asset_id, Pubkey::new_from_array(mint)))
                .collect(),
        };
        // The registrations must still make a registry.
        ledger.registry().ok()?;
        Some(ledger)
    }
}

/// The pool's registrations that the wallet's notes at or below `through`
/// name, in the order of their ids. A note says which mint it holds and the
/// registry which id that mint has; the note's commitment was checked against
/// the mint, and a mint has one id from its registration on.
fn final_registrations(owned: &[WalletUtxo], through: u64) -> Vec<(u64, Pubkey)> {
    owned
        .iter()
        .filter(|utxo| utxo.slot <= through && utxo.utxo.asset.asset != SOL_MINT)
        .map(|utxo| (utxo.utxo.asset.asset_id, utxo.utxo.asset.asset))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect()
}

fn has_unknown_assets(decrypted: &DecryptionResult) -> bool {
    !(decrypted.unknown_asset_ids.is_empty() && decrypted.unknown_mints.is_empty())
}

/// The transactions not read before.
fn unseen(
    seen: &mut HashSet<Seen>,
    transactions: Vec<ShieldedTransaction>,
) -> Vec<ShieldedTransaction> {
    transactions
        .into_iter()
        .filter(|transaction| seen.insert(identity(transaction)))
        .collect()
}

/// The transactions tagged with any of `tags` that `filters` let through.
/// Deposits come from the encrypted-output stream, one transaction per
/// output. Each page read sets `output_tree_id` to the output tree it names.
fn tagged_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    tags: &[[u8; 32]],
    filters: HistoryFilters,
    config: IndexerRpcConfig,
    output_tree_id: &mut Option<u16>,
    asked: &mut Asked,
) -> Result<Vec<ShieldedTransaction>, ClientError> {
    let mut transactions = Vec::new();
    let mut token = None;
    loop {
        let page = asked.of(|| {
            indexer.get_shielded_transactions_by_tags(
                tags.to_vec(),
                token,
                Some(PAGE_LIMIT),
                filters,
                Some(config),
            )
        })?;
        let next = page
            .continuation(token)
            .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
        *output_tree_id = page.output_tree_id;
        transactions.extend(
            page.data
                .into_iter()
                .flat_map(|item| item.events)
                .filter(|transaction| !transaction.proofless),
        );
        match next {
            Some(next) => token = Some(next),
            None => break,
        }
    }
    let mut token = None;
    loop {
        let page = asked.of(|| {
            indexer.get_encrypted_utxos_by_tags(
                tags.to_vec(),
                token,
                Some(PAGE_LIMIT),
                filters,
                Some(config),
            )
        })?;
        let next = page
            .continuation(token)
            .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
        *output_tree_id = page.output_tree_id;
        transactions.extend(
            page.data
                .into_iter()
                .flat_map(|item| item.outputs)
                .filter_map(EncryptedUtxoMatch::into_proofless_transaction),
        );
        match next {
            Some(next) => token = Some(next),
            None => break,
        }
    }
    Ok(transactions)
}

/// The transactions that spent any of `nullifiers` and that `filters` let
/// through.
fn spending_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    nullifiers: &[[u8; 32]],
    filters: HistoryFilters,
    config: IndexerRpcConfig,
    output_tree_id: &mut Option<u16>,
    asked: &mut Asked,
) -> Result<Vec<ShieldedTransaction>, ClientError> {
    let mut transactions = Vec::new();
    for chunk in nullifiers.chunks(PAGE_LIMIT as usize) {
        let mut token = None;
        loop {
            let page = asked.of(|| {
                indexer.get_shielded_transactions_by_nullifiers(
                    chunk.to_vec(),
                    token,
                    Some(PAGE_LIMIT),
                    filters,
                    Some(config),
                )
            })?;
            let next = page
                .continuation(token)
                .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
            *output_tree_id = page.output_tree_id;
            transactions.extend(page.data.into_iter().flat_map(|item| item.events));
            match next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
    }
    Ok(transactions)
}

/// An exported ledger, after its version byte.
#[derive(BorshSerialize, BorshDeserialize)]
struct Saved {
    /// The shielded address of the wallet it was read for.
    address: Vec<u8>,
    /// The genesis hash of the cluster it was read on.
    cluster: [u8; 32],
    through: Option<u64>,
    assets: Vec<(u64, [u8; 32])>,
    transactions: Vec<SavedTransaction>,
}

#[derive(BorshSerialize, BorshDeserialize)]
struct SavedTransaction {
    slot: u64,
    signature: [u8; 64],
    event_index: Option<u16>,
    tx_viewing_pk: Option<[u8; 33]>,
    salt: Option<[u8; 16]>,
    output_slots: Vec<SavedOutputSlot>,
    messages: Vec<([u8; 32], Vec<u8>)>,
    nullifiers: Vec<[u8; 32]>,
    proofless: bool,
    ring_config: Option<[u8; 32]>,
    ring_program_id: Option<[u8; 32]>,
}

#[derive(BorshSerialize, BorshDeserialize)]
struct SavedOutputSlot {
    view_tag: [u8; 32],
    hash: [u8; 32],
    tree_id: u16,
    leaf_index: u64,
    payload: Vec<u8>,
}

impl From<&ShieldedTransaction> for SavedTransaction {
    fn from(transaction: &ShieldedTransaction) -> Self {
        Self {
            slot: transaction.slot,
            signature: transaction.tx_signature.into(),
            event_index: transaction.event_index,
            tx_viewing_pk: transaction.tx_viewing_pk.map(|key| *key.as_bytes()),
            salt: transaction.salt,
            output_slots: transaction
                .output_slots
                .iter()
                .map(|slot| SavedOutputSlot {
                    view_tag: slot.view_tag,
                    hash: slot.output_context.hash,
                    tree_id: slot.output_context.tree_id,
                    leaf_index: slot.output_context.leaf_index,
                    payload: slot.payload.clone(),
                })
                .collect(),
            messages: transaction
                .messages
                .iter()
                .map(|message| (message.view_tag, message.data.clone()))
                .collect(),
            nullifiers: transaction.nullifiers.clone(),
            proofless: transaction.proofless,
            ring_config: transaction.ring_config.map(|address| address.to_bytes()),
            ring_program_id: transaction
                .ring_program_id
                .map(|address| address.to_bytes()),
        }
    }
}

impl TryFrom<SavedTransaction> for ShieldedTransaction {
    type Error = spr_keypair::KeypairError;

    fn try_from(saved: SavedTransaction) -> Result<Self, Self::Error> {
        Ok(Self {
            slot: saved.slot,
            tx_signature: Signature::from(saved.signature),
            event_index: saved.event_index,
            tx_viewing_pk: saved
                .tx_viewing_pk
                .map(X25519Pubkey::from_bytes)
                .transpose()?,
            salt: saved.salt,
            output_slots: saved
                .output_slots
                .into_iter()
                .map(|slot| OutputSlot {
                    view_tag: slot.view_tag,
                    output_context: OutputContext {
                        hash: slot.hash,
                        tree_id: slot.tree_id,
                        leaf_index: slot.leaf_index,
                    },
                    payload: slot.payload,
                })
                .collect(),
            messages: saved
                .messages
                .into_iter()
                .map(|(view_tag, data)| MessageData { view_tag, data })
                .collect(),
            nullifiers: saved.nullifiers,
            proofless: saved.proofless,
            ring_config: saved.ring_config.map(Pubkey::new_from_array),
            ring_program_id: saved.ring_program_id.map(Pubkey::new_from_array),
        })
    }
}

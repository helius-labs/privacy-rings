//! A wallet's spendable UTXOs and its history, read from the indexer.
//!
//! [`UtxoScan::fetch`] reads the transactions tagged for the
//! wallet and decrypts them, then reads the transactions that spent the UTXOs
//! it found, until a round finds nothing new. A merge, or a spend another
//! client made, can carry none of the wallet's tags; only the nullifier rounds
//! find those. Each round decrypts only the transactions it fetched and queries
//! only the nullifiers it has not queried, so with a remote key holder a round
//! costs round trips for what is new, not for everything found so far. The
//! [`UtxoScanResult`] it returns holds the spendable UTXOs and the history, the
//! transactions read and the spent UTXOs as well.
//!
//! A scan reads the wallet's whole history unless it resumes: pass the last
//! result to [`UtxoScan::resume`] and the tagged reads ask only for what the
//! indexer persisted after that result's [`ScanCheckpoint`]. The resumed result
//! equals a full scan's. Notes the checkpoint's registry could not resolve are
//! the exception: once this scan can read them, their spends are read in full,
//! including outputs reached through those spends.
//!
//! It reads UTXOs only in the assets of the [`AssetRegistry`] it is given and
//! reports the others as unknown; [`fetch_asset_id`] reads the id the pool
//! registered for a mint, to add it. Opt into [`UtxoScan::with_asset_discovery`]
//! to learn registered SPL assets and decrypt the fetched transactions again,
//! without repeating the indexer reads. An indexer that lags misses the latest
//! spends; [`UtxoScan::with_indexer_config`] makes every read wait for a
//! slot first. Every spendable UTXO carries the output tree the indexer
//! named on the last page read, as its
//! [`latest_tree_id`](spr_transaction::WalletUtxo::latest_tree_id).

use std::collections::HashSet;

use solana_address::Address;
use solana_signature::Signature;
use spr_interface::{
    pda,
    state::{discriminator::SPL_ASSET_REGISTRY, SplAssetRegistry},
    PROGRAM_ID_PUBKEY,
};
use spr_keypair::X25519Pubkey;
use spr_transaction::{
    verify_owned, AssetRegistry, DecryptionResult, History, Mint, OwnedUtxos, ShieldedKeys,
    SpendableDecryptionResult, WalletUtxo, SOL_ASSET_ID, SOL_MINT,
};

use crate::{
    error::ClientError,
    rpc::{
        EncryptedUtxoMatch, HistoryFilters, IndexerRpcConfig, ProgramAccountsFilter, Rpc,
        ShieldedTransaction,
    },
};

const PAGE_LIMIT: u32 = 1_000;

/// What [`UtxoScan::fetch`] read. Outputs in unresolved assets are omitted
/// from the UTXOs and reported in `spendable` and `history` through their
/// `unknown_asset_ids` and `unknown_mints` fields, even with discovery enabled.
#[derive(Clone, Debug)]
pub struct UtxoScanResult {
    /// The registry used to decrypt this scan, including mappings learned by
    /// asset discovery. Reuse it on the next scan to avoid another lookup.
    /// The checkpoint keeps its own copy of that registry: editing this field
    /// does not change which decryption a resumed scan reuses.
    pub asset_registry: AssetRegistry,
    /// The UTXOs not spent, and the balances they add up to.
    pub spendable: SpendableDecryptionResult,
    /// Every transaction read, every UTXO the wallet owns among them, spent or
    /// not, and the tags they were read by. [`History::entries`] classifies
    /// them.
    pub history: History,
    /// Where this scan read through. Pass the result to [`UtxoScan::resume`]
    /// to read only what is newer; `None` makes the next scan a full read.
    pub checkpoint: Option<ScanCheckpoint>,
}

/// The slot a scan read the indexer through, with what it had decrypted by
/// then, so a resumed scan neither reads nor decrypts the same transactions
/// again. Opaque; it belongs to the result that produced it.
#[derive(Clone, Debug)]
pub struct ScanCheckpoint {
    /// The tags the scan read. A different set (a viewing key added or
    /// dropped) resumes nothing: those tags have not been read at all.
    tags: Vec<[u8; 32]>,
    /// The lowest indexer slot any page of the scan reported. Everything at
    /// or before it was persisted when the scan read it.
    slot: u64,
    /// The registry `decrypted` was produced with, discoveries included.
    /// Private, so editing [`UtxoScanResult::asset_registry`] cannot make a
    /// later scan reuse a decryption that omitted assets this registry lacks.
    registry: AssetRegistry,
    decrypted: DecryptionResult,
    seen: HashSet<TransactionKey>,
}

/// A transaction's identity across pages: its signature and event, and the
/// leaf of a proofless deposit, which arrives one output at a time.
type TransactionKey = (Signature, Option<u16>, Option<u64>);

/// One read of a wallet's UTXOs and history: configure it, then
/// [`fetch`](Self::fetch). It holds no connection and no state between reads.
pub struct UtxoScan<'a, K: ?Sized> {
    keys: &'a K,
    assets: &'a AssetRegistry,
    indexer_config: Option<IndexerRpcConfig>,
    discover_assets: bool,
    previous: Option<&'a UtxoScanResult>,
}

impl<'a, K: ShieldedKeys + ?Sized> UtxoScan<'a, K> {
    pub fn new(keys: &'a K, assets: &'a AssetRegistry) -> Self {
        Self {
            keys,
            assets,
            indexer_config: None,
            discover_assets: false,
            previous: None,
        }
    }

    /// Every indexer read waits, as `config` says, until the indexer has
    /// persisted `config.require_slot`, and fails with
    /// [`ClientError::IndexerNotCaughtUp`] when it does not. Pass a recent
    /// Solana slot, so a spend another client just made is read, not missed:
    /// selecting a UTXO the chain already spent costs a proof and a failed
    /// transaction.
    #[must_use]
    pub fn with_indexer_config(mut self, config: IndexerRpcConfig) -> Self {
        self.indexer_config = Some(config);
        self
    }

    /// Resolve unknown asset ids and mints through the pool's on-chain SPL
    /// registrations. Requires [`Rpc::get_program_accounts_filtered`].
    ///
    /// The registry is read when an unknown asset is first encountered, and
    /// again when a later round brings one above the slot the last read
    /// covered. Already fetched transactions are decrypted again when a read
    /// adds a registration, and newly discovered nullifiers are followed
    /// normally.
    /// The registry read requires the greater of `indexer_config.require_slot`
    /// and every transaction slot fetched so far; a lagging Solana RPC fails
    /// rather than returning a stale registry listing.
    /// Outputs in assets still unknown after discovery are skipped and reported
    /// in the result's `unknown_asset_ids` and `unknown_mints` fields. Unknown
    /// ids are sender-provided and unverified; they do not fail the scan.
    /// RPC failures and invalid or conflicting registrations still fail it.
    /// The supplied registry is unchanged; the result carries the updated
    /// registry. Leave this disabled to scan an explicit asset allowlist.
    #[must_use]
    pub fn with_asset_discovery(mut self) -> Self {
        self.discover_assets = true;
        self
    }

    /// Continue from `previous`, a result of the same keys: read what the
    /// indexer persisted after `previous.checkpoint`, and decrypt only that.
    ///
    /// The tagged streams resume at the checkpoint. Every UTXO the previous
    /// scan already resolved has its nullifier read again from the checkpoint
    /// on, so a spend another client made since is found. A UTXO that scan
    /// could not resolve is decrypted again when this scan's registry, or
    /// asset discovery, can read it, and its spends are read with no slot
    /// bound — including outputs those spends created, which may themselves
    /// have been spent before the checkpoint. The checkpoint records the
    /// registry it decrypted with. A different registry rebuilds decryption
    /// from the transactions already read; editing `previous.asset_registry`
    /// does not. Without a checkpoint, or when the tags differ from the ones
    /// `previous` read, this is a full scan. The result is the one a full scan
    /// would return; pass the asset registry `previous` carries so discovered
    /// assets stay known.
    #[must_use]
    pub fn resume(mut self, previous: &'a UtxoScanResult) -> Self {
        self.previous = Some(previous);
        self
    }

    /// Reads the transactions tagged with the owner tag, which confidential
    /// outputs carry, and with each held viewing key's tag, which deposits
    /// carry, then the transactions that spent what they hold. Anonymous
    /// transfer and ring deposit payloads are unsupported.
    pub fn fetch<I: Rpc + ?Sized>(&self, indexer: &I) -> Result<UtxoScanResult, ClientError> {
        let fetched = self.fetch_rounds(indexer)?;
        let registry = fetched.asset_registry.clone();
        Ok(UtxoScanResult {
            asset_registry: fetched.asset_registry,
            spendable: fetched.spendable,
            history: History {
                utxos: fetched.owned.utxos,
                transactions: fetched.transactions,
                unknown_asset_ids: fetched.owned.unknown_asset_ids,
                unknown_mints: fetched.owned.unknown_mints,
                view_tags: fetched.tags.iter().copied().collect(),
            },
            checkpoint: Some(ScanCheckpoint {
                tags: fetched.tags,
                slot: fetched.scanned_through,
                registry,
                decrypted: fetched.decrypted,
                seen: fetched.seen,
            }),
        })
    }

    fn fetch_rounds<I: Rpc + ?Sized>(&self, indexer: &I) -> Result<Fetched, ClientError> {
        let mut assets = self.assets.clone();
        let mut registry_slot: Option<u64> = None;
        let address = self.keys.address()?;
        let mut tags = vec![address.signing_pubkey.confidential_view_tag()?];
        tags.extend(self.keys.viewing_public_keys().iter().map(X25519Pubkey::u));

        // Resume only a result that read these same tags. The registry the
        // decryption used lives in the checkpoint; `asset_registry` on the
        // result is public and a caller can edit it.
        let resumed = self.previous.and_then(|previous| {
            previous
                .checkpoint
                .as_ref()
                .filter(|checkpoint| checkpoint.tags == tags)
                .map(|checkpoint| (previous, checkpoint))
        });
        let filters = resumed.map_or_else(HistoryFilters::default, |(_, checkpoint)| {
            HistoryFilters::after_slot(checkpoint.slot)
        });
        let registry_matches = resumed.is_some_and(|(_, checkpoint)| checkpoint.registry == assets);
        // Nullifiers the previous scan already followed through its checkpoint.
        // A note that scan could not resolve is not among them.
        let previously_checked: HashSet<[u8; 32]> = match resumed {
            Some((_, checkpoint)) => verify_owned(self.keys, &checkpoint.decrypted)?
                .utxos
                .into_iter()
                .map(|utxo| utxo.nullifier)
                .collect(),
            None => HashSet::new(),
        };
        let checkpoint_slot = resumed.map(|(_, checkpoint)| checkpoint.slot);
        let (mut seen, mut transactions, mut decrypted) = match resumed {
            Some((previous, checkpoint)) => (
                checkpoint.seen.clone(),
                previous.history.transactions.clone(),
                if registry_matches {
                    checkpoint.decrypted.clone()
                } else {
                    DecryptionResult::default()
                },
            ),
            None => (HashSet::new(), Vec::new(), DecryptionResult::default()),
        };
        // The cached transactions were decrypted with another registry, so
        // the outputs it omitted have to be decoded before the new batch.
        if resumed.is_some() && !registry_matches {
            decrypted.extend(self.keys, &transactions, &assets)?;
        }

        // The output tree the last page read named; every page reports it.
        let mut output_tree_id = None;
        // The lowest indexer slot any page reported: what this scan covers.
        let mut scanned_through = u64::MAX;
        let mut reads = Reads {
            config: self.indexer_config,
            filters,
            output_tree_id: &mut output_tree_id,
            scanned_through: &mut scanned_through,
        };
        let mut batch = self.unseen(&mut seen, tagged_transactions(indexer, &tags, &mut reads)?);
        // Each nullifier is queried once; the slot filter is chosen then.
        let mut queried = HashSet::new();
        loop {
            // Read the registry when a transaction above the slot the last
            // listing covered has an unknown asset. The unknowns found so far
            // are set aside so only those transactions' are counted.
            let (newer, older): (Vec<_>, Vec<_>) = batch
                .drain(..)
                .partition(|tx| registry_slot.is_none_or(|covered| tx.slot > covered));
            if !older.is_empty() {
                decrypted.extend(self.keys, &older, &assets)?;
            }
            let earlier_ids = std::mem::take(&mut decrypted.unknown_asset_ids);
            let earlier_mints = std::mem::take(&mut decrypted.unknown_mints);
            decrypted.extend(self.keys, &newer, &assets)?;
            let needs_refresh = self.discover_assets && has_unknown_assets(&decrypted);
            decrypted.unknown_asset_ids.extend(earlier_ids);
            decrypted.unknown_mints.extend(earlier_mints);
            transactions.extend(older);
            transactions.extend(newer);
            if needs_refresh {
                let min_context_slot = transactions
                    .iter()
                    .map(|tx| tx.slot)
                    .chain(self.indexer_config.and_then(|config| config.require_slot))
                    .max();
                let mut inserted = false;
                for mint in fetch_spl_asset_registrations(indexer, min_context_slot)? {
                    match assets.asset_id(&mint.asset) {
                        Ok(asset_id) if asset_id == mint.asset_id => continue,
                        Ok(_) => {
                            return Err(ClientError::InvalidSplAssetRegistry { mint: mint.asset })
                        }
                        Err(_) => {
                            assets.insert(mint.asset_id, mint.asset)?;
                            inserted = true;
                        }
                    }
                }
                registry_slot = min_context_slot.or(Some(0));
                if inserted {
                    decrypted = DecryptionResult::default();
                    decrypted.extend(self.keys, &transactions, &assets)?;
                }
            }
            let owned = verify_owned(self.keys, &decrypted)?;
            let spendable = owned.spendable();
            // Notes already resolved are read from the checkpoint on. A note
            // the previous scan left unresolved may have been spent earlier,
            // and so may an output reached through that spend: those
            // nullifiers are read with no slot bound.
            let (historical, incremental) = unqueried_nullifiers(
                spendable.utxos(),
                &mut queried,
                &previously_checked,
                checkpoint_slot,
            );
            let mut spent = Vec::new();
            if !historical.is_empty() {
                spent.extend(spending_transactions(
                    indexer,
                    &historical,
                    &mut reads,
                    HistoryFilters::default(),
                )?);
            }
            if !incremental.is_empty() {
                let filters = reads.filters;
                spent.extend(spending_transactions(
                    indexer,
                    &incremental,
                    &mut reads,
                    filters,
                )?);
            }
            batch = self.unseen(&mut seen, spent);
            if batch.is_empty() {
                let scanned_through = *reads.scanned_through;
                let latest_tree_id = *reads.output_tree_id;
                return Ok(Fetched {
                    asset_registry: assets,
                    tags,
                    transactions,
                    owned,
                    spendable: spendable
                        .with_latest_tree_id(latest_tree_id)
                        .with_transaction_keys(self.keys)?,
                    decrypted,
                    seen,
                    scanned_through,
                });
            }
        }
    }

    /// The transactions not fetched before, their ring deposits unwrapped. A
    /// proofless deposit arrives one output at a time, so its leaf is part of
    /// its identity.
    fn unseen(
        &self,
        seen: &mut HashSet<TransactionKey>,
        transactions: Vec<ShieldedTransaction>,
    ) -> Vec<ShieldedTransaction> {
        transactions
            .into_iter()
            .filter(|tx| {
                let leaf = tx
                    .proofless
                    .then(|| tx.output_slots.first())
                    .flatten()
                    .map(|slot| slot.output_context.leaf_index);
                seen.insert((tx.tx_signature, tx.event_index, leaf))
            })
            .collect()
    }
}

/// Nullifiers `utxos` still has to follow. `historical` existed at the
/// checkpoint and the previous scan never followed them, so a spend of one
/// can sit at or before that slot. `incremental` is covered by the scan's
/// slot filter: the previous scan already followed it, or the note itself
/// was created after the checkpoint.
fn unqueried_nullifiers<'a>(
    utxos: impl Iterator<Item = &'a WalletUtxo>,
    queried: &mut HashSet<[u8; 32]>,
    previously_checked: &HashSet<[u8; 32]>,
    checkpoint_slot: Option<u64>,
) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut historical = Vec::new();
    let mut incremental = Vec::new();
    for utxo in utxos {
        if !queried.insert(utxo.nullifier) {
            continue;
        }
        let unresolved_at_checkpoint = checkpoint_slot.is_some_and(|slot| utxo.slot <= slot)
            && !previously_checked.contains(&utxo.nullifier);
        if unresolved_at_checkpoint {
            historical.push(utxo.nullifier);
        } else {
            incremental.push(utxo.nullifier);
        }
    }
    (historical, incremental)
}

fn has_unknown_assets(decrypted: &DecryptionResult) -> bool {
    !(decrypted.unknown_asset_ids.is_empty() && decrypted.unknown_mints.is_empty())
}

/// Every SPL asset registration held by the shielded pool. The request is
/// filtered by account size and discriminator; every returned account is
/// checked again, including its owner and canonical mint PDA. A malformed,
/// conflicting listing or an unsupported RPC method fails instead of reading
/// as empty. An asset absent from the listing is simply not returned.
/// `min_context_slot` requires a node caught up to that slot; a lagging node
/// fails the lookup instead of returning an incomplete registry listing.
pub fn fetch_spl_asset_registrations<R: Rpc + ?Sized>(
    rpc: &R,
    min_context_slot: Option<u64>,
) -> Result<Vec<Mint>, ClientError> {
    let mut filter =
        ProgramAccountsFilter::new(SplAssetRegistry::SIZE).with_memcmp(0, [SPL_ASSET_REGISTRY]);
    if let Some(slot) = min_context_slot {
        filter = filter.with_min_context_slot(slot);
    }
    let accounts = rpc.get_program_accounts_filtered(PROGRAM_ID_PUBKEY, &filter)?;
    let mut assets = AssetRegistry::default();
    let mut registrations = Vec::with_capacity(accounts.len());
    for (address, account) in accounts {
        let invalid = || ClientError::InvalidSplAssetRegistration { address };
        if account.owner != PROGRAM_ID_PUBKEY || !filter.matches(&account.data) {
            return Err(invalid());
        }
        let registration =
            SplAssetRegistry::from_account_bytes(&account.data).map_err(|_| invalid())?;
        if address != pda::spl_asset_registry(&registration.mint) || registration.mint == SOL_MINT {
            return Err(invalid());
        }
        assets
            .insert(registration.asset_id, registration.mint)
            .map_err(|_| invalid())?;
        registrations.push(Mint::new(registration.mint, registration.asset_id));
    }
    Ok(registrations)
}

/// The asset id the shielded pool uses for `asset`: [`SOL_ASSET_ID`] for SOL,
/// without a request, and for an SPL mint the id in the registry account the
/// pool wrote when it registered the mint.
pub fn fetch_asset_id<R: Rpc + ?Sized>(rpc: &R, asset: Address) -> Result<u64, ClientError> {
    if asset == SOL_MINT {
        return Ok(SOL_ASSET_ID);
    }
    let not_registered = || ClientError::SplAssetNotRegistered { mint: asset };
    let account = rpc
        .get_account(pda::spl_asset_registry(&asset))?
        .ok_or_else(not_registered)?;
    // Only the pool can create an account at the registry address. Any other
    // owner means lamports were sent there, not that the mint was registered.
    if account.owner != PROGRAM_ID_PUBKEY {
        return Err(not_registered());
    }
    let invalid = || ClientError::InvalidSplAssetRegistry { mint: asset };
    let registry = SplAssetRegistry::from_account_bytes(&account.data).map_err(|_| invalid())?;
    if registry.mint != asset {
        return Err(invalid());
    }
    Ok(registry.asset_id)
}

/// What the rounds of one fetch read and decrypted.
struct Fetched {
    asset_registry: AssetRegistry,
    tags: Vec<[u8; 32]>,
    transactions: Vec<ShieldedTransaction>,
    /// The final round's [`verify_owned`], spent UTXOs included.
    owned: OwnedUtxos,
    spendable: SpendableDecryptionResult,
    /// Everything decrypted, for the next scan to extend.
    decrypted: DecryptionResult,
    seen: HashSet<TransactionKey>,
    scanned_through: u64,
}

/// The transactions tagged with any of `tags`. Deposits come from the
/// encrypted-output stream, one transaction per output: a deposit transaction
/// can shield several outputs. Each page read sets `output_tree_id` to the
/// output tree it names and lowers `scanned_through` to the slot it was read at.
fn tagged_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    tags: &[[u8; 32]],
    reads: &mut Reads<'_>,
) -> Result<Vec<ShieldedTransaction>, ClientError> {
    let mut transactions = Vec::new();
    let mut token = None;
    loop {
        let page = indexer.get_shielded_transactions_by_tags(
            tags.to_vec(),
            token,
            Some(PAGE_LIMIT),
            reads.filters,
            reads.config,
        )?;
        let next = page
            .continuation(token)
            .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
        reads.page(page.output_tree_id, page.context.slot);
        transactions.extend(
            page.data
                .into_iter()
                .flat_map(|item| item.events)
                .filter(|tx| !tx.proofless),
        );
        match next {
            Some(next) => token = Some(next),
            None => break,
        }
    }
    let mut token = None;
    loop {
        let page = indexer.get_encrypted_utxos_by_tags(
            tags.to_vec(),
            token,
            Some(PAGE_LIMIT),
            reads.filters,
            reads.config,
        )?;
        let next = page
            .continuation(token)
            .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
        reads.page(page.output_tree_id, page.context.slot);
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

/// The transactions that spent any of `nullifiers`. Each page read sets
/// `output_tree_id` to the output tree it names.
fn spending_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    nullifiers: &[[u8; 32]],
    reads: &mut Reads<'_>,
    filters: HistoryFilters,
) -> Result<Vec<ShieldedTransaction>, ClientError> {
    let mut transactions = Vec::new();
    for chunk in nullifiers.chunks(PAGE_LIMIT as usize) {
        let mut token = None;
        loop {
            let page = indexer.get_shielded_transactions_by_nullifiers(
                chunk.to_vec(),
                token,
                Some(PAGE_LIMIT),
                filters,
                reads.config,
            )?;
            let next = page
                .continuation(token)
                .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
            reads.page(page.output_tree_id, page.context.slot);
            transactions.extend(page.data.into_iter().flat_map(|item| item.events));
            match next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
    }
    Ok(transactions)
}

/// How one scan reads the indexer, and what its pages reported.
struct Reads<'a> {
    config: Option<IndexerRpcConfig>,
    /// The checkpoint a resumed scan reads from; empty for a full scan.
    filters: HistoryFilters,
    output_tree_id: &'a mut Option<u16>,
    scanned_through: &'a mut u64,
}

impl Reads<'_> {
    /// Records a page: the output tree it names and the slot it was read at.
    fn page(&mut self, output_tree_id: Option<u16>, slot: u64) {
        *self.output_tree_id = output_tree_id;
        *self.scanned_through = (*self.scanned_through).min(slot);
    }
}

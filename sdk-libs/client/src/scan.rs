//! A wallet's spendable UTXOs and its history, read from the indexer.
//!
//! Stateless: [`UtxoScan::fetch`] reads the transactions tagged for the
//! wallet and decrypts them, then reads the transactions that spent the UTXOs
//! it found, until a round finds nothing new. A merge, or a spend another
//! client made, can carry none of the wallet's tags; only the nullifier rounds
//! find those. Each round decrypts only the transactions it fetched and queries
//! only the nullifiers it has not queried, so with a remote key holder a round
//! costs round trips for what is new, not for everything found so far.
//!
//! - [`UtxoScan::fetch`] returns both the spendable UTXOs and full [`History`]
//!   (verifying every historical output commitment).
//! - [`UtxoScan::fetch_spendable`] skips commitment verification on spent
//!   outputs and does not retain historical transactions, which is much faster
//!   and uses far less memory when only spendable UTXOs are needed.
//! - [`UtxoScan::resume`] starts from a prior [`UtxoScanCheckpoint`], reading
//!   only slots strictly after `checkpoint.synced_slot` and spends of retained
//!   unspent UTXOs.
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

use std::collections::{BTreeSet, HashSet};

use solana_address::Address;
use solana_signature::Signature;
use spr_interface::{
    pda,
    state::{discriminator::SPL_ASSET_REGISTRY, SplAssetRegistry},
    PROGRAM_ID_PUBKEY,
};
use spr_keypair::{PublicKey, X25519Pubkey};
use spr_transaction::{
    AssetRegistry, History, Mint, OwnedUtxos, ShieldedKeys, SpendableDecryptionResult,
    VerifiedScan, WalletUtxo, SOL_ASSET_ID, SOL_MINT,
};

use crate::{
    error::ClientError,
    rpc::{
        HistoryFilters, IndexerRpcConfig, ProgramAccountsFilter, Rpc, ShieldedTransaction,
    },
};

const PAGE_LIMIT: u32 = 1_000;

/// Reusable state from a completed scan, allowing [`UtxoScan::resume`] to
/// fetch only transactions after [`synced_slot`](Self::synced_slot) and
/// spends of retained unspent UTXOs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoScanCheckpoint {
    /// Highest indexer snapshot slot across which all tagged transactions and
    /// unspent nullifiers were observed complete.
    pub synced_slot: u64,
    /// Owner signing public key this checkpoint belongs to.
    pub owner: PublicKey,
    /// View tags covered through `synced_slot`.
    pub view_tags: BTreeSet<[u8; 32]>,
    /// Output tree id reported by the indexer on the last page read.
    pub output_tree_id: Option<u16>,
    /// Spendable UTXOs at `synced_slot`.
    pub spendable: Vec<WalletUtxo>,
    /// Asset registry used through `synced_slot`.
    pub asset_registry: AssetRegistry,
    /// Unknown asset ids observed through `synced_slot`.
    pub unknown_asset_ids: BTreeSet<u64>,
    /// Unknown mints observed through `synced_slot`.
    pub unknown_mints: BTreeSet<Address>,
}

/// What [`UtxoScan::fetch`] read. Outputs in unresolved assets are omitted
/// from the UTXOs and reported in `spendable` and `history` through their
/// `unknown_asset_ids` and `unknown_mints` fields, even with discovery enabled.
#[derive(Clone, Debug)]
pub struct UtxoScanResult {
    /// The registry used to decrypt this scan, including mappings learned by
    /// asset discovery. Reuse it on the next scan to avoid another lookup.
    pub asset_registry: AssetRegistry,
    /// The UTXOs not spent, and the balances they add up to.
    pub spendable: SpendableDecryptionResult,
    /// Every transaction read, every UTXO the wallet owns among them, spent or
    /// not, and the tags they were read by. [`History::entries`] classifies
    /// them.
    pub history: History,
    /// Checkpoint to pass to [`UtxoScan::resume`] on subsequent scans.
    pub checkpoint: UtxoScanCheckpoint,
}

/// What [`UtxoScan::fetch_spendable`] or [`UtxoScan::resume`] read.
#[derive(Clone, Debug)]
pub struct SpendableScanResult {
    /// The registry used to decrypt this scan, including mappings learned by
    /// asset discovery. Reuse it on the next scan to avoid another lookup.
    pub asset_registry: AssetRegistry,
    /// The UTXOs not spent, and the balances they add up to.
    pub spendable: SpendableDecryptionResult,
    /// Checkpoint to pass to [`UtxoScan::resume`] on subsequent scans.
    pub checkpoint: UtxoScanCheckpoint,
}

/// One read of a wallet's UTXOs and history: configure it, then
/// [`fetch`](Self::fetch), [`fetch_spendable`](Self::fetch_spendable), or
/// [`resume`](Self::resume). It holds no connection and no state between reads.
pub struct UtxoScan<'a, K: ?Sized> {
    keys: &'a K,
    assets: &'a AssetRegistry,
    indexer_config: Option<IndexerRpcConfig>,
    discover_assets: bool,
}

impl<'a, K: ShieldedKeys + ?Sized> UtxoScan<'a, K> {
    pub fn new(keys: &'a K, assets: &'a AssetRegistry) -> Self {
        Self {
            keys,
            assets,
            indexer_config: None,
            discover_assets: false,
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
    /// At most one filtered registry read is made, only when an unknown
    /// asset is encountered. Already fetched transactions are decrypted
    /// again and newly discovered nullifiers are followed normally.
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

    /// Reads the transactions tagged with the owner tag, which confidential
    /// outputs carry, and with each held viewing key's tag, which deposits
    /// carry, then the transactions that spent what they hold. Anonymous
    /// transfer and ring deposit payloads are unsupported.
    pub fn fetch<I: Rpc + ?Sized>(&self, indexer: &I) -> Result<UtxoScanResult, ClientError> {
        let fetched = self.fetch_full_rounds(indexer)?;
        let checkpoint = build_checkpoint(
            fetched.synced_slot,
            fetched.owner,
            &fetched.tags,
            fetched.output_tree_id,
            &fetched.spendable,
            &fetched.asset_registry,
        );
        Ok(UtxoScanResult {
            asset_registry: fetched.asset_registry,
            spendable: fetched.spendable,
            history: History {
                utxos: fetched.owned.utxos,
                transactions: fetched.transactions,
                unknown_asset_ids: fetched.owned.unknown_asset_ids,
                unknown_mints: fetched.owned.unknown_mints,
                view_tags: fetched.tags.into_iter().collect(),
            },
            checkpoint,
        })
    }

    /// Reads only spendable UTXOs (omitting full [`History`]). Skips commitment
    /// hashing on spent outputs and drops historical transactions once
    /// decrypted when asset discovery is not pending.
    pub fn fetch_spendable<I: Rpc + ?Sized>(
        &self,
        indexer: &I,
    ) -> Result<SpendableScanResult, ClientError> {
        self.run_spendable(None, indexer)
    }

    /// Incrementally advances from `checkpoint`, querying only slots strictly
    /// after `checkpoint.synced_slot` and spends of previously unspent UTXOs.
    ///
    /// Automatically falls back to a full [`fetch_spendable`](Self::fetch_spendable)
    /// scan if the checkpoint belongs to another owner, misses newly added
    /// viewing keys, or had unresolved assets that may now be resolvable.
    pub fn resume<I: Rpc + ?Sized>(
        &self,
        checkpoint: &UtxoScanCheckpoint,
        indexer: &I,
    ) -> Result<SpendableScanResult, ClientError> {
        let address = self.keys.address()?;
        let tags = self.view_tags(address.signing_pubkey)?;
        if checkpoint_usable(
            checkpoint,
            address.signing_pubkey,
            &tags,
            self.assets,
            self.discover_assets,
        ) {
            self.run_spendable(Some(checkpoint), indexer)
        } else {
            self.run_spendable(None, indexer)
        }
    }

    fn view_tags(&self, signing_pubkey: PublicKey) -> Result<Vec<[u8; 32]>, ClientError> {
        let mut tags = vec![signing_pubkey.confidential_view_tag()?];
        tags.extend(self.keys.viewing_public_keys().iter().map(X25519Pubkey::u));
        Ok(tags)
    }

    fn fetch_full_rounds<I: Rpc + ?Sized>(&self, indexer: &I) -> Result<FetchedFull, ClientError> {
        let mut assets = self.assets.clone();
        let mut registry_refreshed = false;
        let address = self.keys.address()?;
        let tags = self.view_tags(address.signing_pubkey)?;

        let mut paging = PagingState::default();
        let mut seen = HashSet::new();
        let mut batch = self.unseen(
            &mut seen,
            tagged_transactions(
                indexer,
                &tags,
                HistoryFilters::default(),
                self.indexer_config,
                &mut paging,
            )?,
        );
        let mut transactions = Vec::new();
        let mut scan = VerifiedScan::default();
        let mut queried = HashSet::new();
        loop {
            scan.extend(self.keys, &batch, &assets)?;
            transactions.append(&mut batch);
            if self.discover_assets && !registry_refreshed && scan.has_unknown_assets() {
                let min_context_slot = transactions
                    .iter()
                    .map(|tx| tx.slot)
                    .chain(self.indexer_config.and_then(|config| config.require_slot))
                    .max();
                refresh_assets(&mut assets, indexer, min_context_slot)?;
                registry_refreshed = true;
                scan = VerifiedScan::default();
                scan.extend(self.keys, &transactions, &assets)?;
            }
            scan.verify_new_owned(self.keys)?;
            // The spends of a UTXO queried in an earlier round are fetched.
            let nullifiers: Vec<_> = scan
                .unspent_owned_nullifiers()
                .filter(|nullifier| queried.insert(*nullifier))
                .collect();
            batch = self.unseen(
                &mut seen,
                spending_transactions(
                    indexer,
                    &nullifiers,
                    HistoryFilters::default(),
                    self.indexer_config,
                    &mut paging,
                )?,
            );
            if batch.is_empty() {
                let owned = scan.into_owned(self.keys)?;
                let spendable = owned
                    .spendable()
                    .with_latest_tree_id(paging.output_tree_id)
                    .with_transaction_keys(self.keys)?;
                return Ok(FetchedFull {
                    owner: address.signing_pubkey,
                    synced_slot: paging.synced_slot.unwrap_or(0),
                    output_tree_id: paging.output_tree_id,
                    asset_registry: assets,
                    tags,
                    transactions,
                    owned,
                    spendable,
                });
            }
        }
    }

    fn run_spendable<I: Rpc + ?Sized>(
        &self,
        checkpoint: Option<&UtxoScanCheckpoint>,
        indexer: &I,
    ) -> Result<SpendableScanResult, ClientError> {
        let mut assets = self.assets.clone();
        let mut registry_refreshed = false;
        let address = self.keys.address()?;
        let tags = self.view_tags(address.signing_pubkey)?;

        let filters = checkpoint
            .map(|cp| HistoryFilters::after_slot(cp.synced_slot))
            .unwrap_or_default();
        let mut paging = PagingState {
            output_tree_id: checkpoint.and_then(|cp| cp.output_tree_id),
            synced_slot: None,
        };
        let mut seen = HashSet::new();
        let mut queried = HashSet::new();

        let mut initial = tagged_transactions(
            indexer,
            &tags,
            filters,
            self.indexer_config,
            &mut paging,
        )?;
        let mut scan = if let Some(cp) = checkpoint {
            if self.discover_assets {
                for utxo in &cp.spendable {
                    let mint = utxo.utxo.asset;
                    if assets.asset_id(&mint.asset).is_err() {
                        let _ = assets.insert(mint.asset_id, mint.asset);
                    }
                }
            }
            let prior_nullifiers: Vec<[u8; 32]> = cp
                .spendable
                .iter()
                .map(|utxo| utxo.nullifier)
                .filter(|nullifier| queried.insert(*nullifier))
                .collect();
            if !prior_nullifiers.is_empty() {
                initial.extend(spending_transactions(
                    indexer,
                    &prior_nullifiers,
                    filters,
                    self.indexer_config,
                    &mut paging,
                )?);
            }
            let mut seeded = VerifiedScan::from_spendable(cp.spendable.clone());
            seeded.seed_unknown_assets(
                cp.unknown_asset_ids.iter().copied(),
                cp.unknown_mints.iter().copied(),
            );
            seeded
        } else {
            VerifiedScan::default()
        };

        let mut batch = self.unseen(&mut seen, initial);
        let mut discovery_buffer = Vec::new();
        loop {
            if !batch.is_empty() {
                scan.extend(self.keys, &batch, &assets)?;
                if self.discover_assets && !registry_refreshed {
                    discovery_buffer.append(&mut batch);
                } else {
                    batch.clear();
                }
            }
            if self.discover_assets && !registry_refreshed && scan.has_unknown_assets() {
                let min_context_slot = discovery_buffer
                    .iter()
                    .map(|tx| tx.slot)
                    .chain(self.indexer_config.and_then(|config| config.require_slot))
                    .max();
                refresh_assets(&mut assets, indexer, min_context_slot)?;
                registry_refreshed = true;
                scan = if let Some(cp) = checkpoint {
                    let mut seeded = VerifiedScan::from_spendable(cp.spendable.clone());
                    seeded.seed_unknown_assets(
                        cp.unknown_asset_ids.iter().copied(),
                        cp.unknown_mints.iter().copied(),
                    );
                    seeded
                } else {
                    VerifiedScan::default()
                };
                scan.extend(self.keys, &discovery_buffer, &assets)?;
                discovery_buffer.clear();
            }
            let spendable = scan.verify_spendable(self.keys)?;
            let nullifiers: Vec<_> = spendable
                .utxos()
                .map(|utxo| utxo.nullifier)
                .filter(|nullifier| queried.insert(*nullifier))
                .collect();
            batch = self.unseen(
                &mut seen,
                spending_transactions(
                    indexer,
                    &nullifiers,
                    filters,
                    self.indexer_config,
                    &mut paging,
                )?,
            );
            if batch.is_empty() {
                let spendable = spendable
                    .with_latest_tree_id(paging.output_tree_id)
                    .with_transaction_keys(self.keys)?;
                let synced_slot = paging
                    .synced_slot
                    .unwrap_or_else(|| checkpoint.map_or(0, |cp| cp.synced_slot));
                let next_checkpoint = build_checkpoint(
                    synced_slot,
                    address.signing_pubkey,
                    &tags,
                    paging.output_tree_id,
                    &spendable,
                    &assets,
                );
                return Ok(SpendableScanResult {
                    asset_registry: assets,
                    spendable,
                    checkpoint: next_checkpoint,
                });
            }
        }
    }

    /// The transactions not fetched before. A proofless deposit can appear as
    /// one event per output, so its first output leaf is part of its identity.
    fn unseen(
        &self,
        seen: &mut HashSet<(Signature, Option<u16>, Option<u64>)>,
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

fn checkpoint_usable(
    checkpoint: &UtxoScanCheckpoint,
    owner: PublicKey,
    tags: &[[u8; 32]],
    assets: &AssetRegistry,
    discover_assets: bool,
) -> bool {
    if checkpoint.owner != owner {
        return false;
    }
    if !tags.iter().all(|tag| checkpoint.view_tags.contains(tag)) {
        return false;
    }
    if discover_assets
        && (!checkpoint.unknown_asset_ids.is_empty() || !checkpoint.unknown_mints.is_empty())
    {
        return false;
    }
    if checkpoint
        .unknown_asset_ids
        .iter()
        .any(|id| assets.resolve(*id).is_ok())
        || checkpoint
            .unknown_mints
            .iter()
            .any(|mint| assets.asset_id(mint).is_ok())
    {
        return false;
    }
    if !discover_assets
        && checkpoint.spendable.iter().any(|utxo| {
            assets.asset_id(&utxo.utxo.asset.asset).ok() != Some(utxo.utxo.asset.asset_id)
        })
    {
        return false;
    }
    true
}

fn build_checkpoint(
    synced_slot: u64,
    owner: PublicKey,
    tags: &[[u8; 32]],
    output_tree_id: Option<u16>,
    spendable: &SpendableDecryptionResult,
    asset_registry: &AssetRegistry,
) -> UtxoScanCheckpoint {
    UtxoScanCheckpoint {
        synced_slot,
        owner,
        view_tags: tags.iter().copied().collect(),
        output_tree_id,
        spendable: spendable.utxos().cloned().collect(),
        asset_registry: asset_registry.clone(),
        unknown_asset_ids: spendable.unknown_asset_ids.clone(),
        unknown_mints: spendable.unknown_mints.clone(),
    }
}

fn refresh_assets<I: Rpc + ?Sized>(
    assets: &mut AssetRegistry,
    indexer: &I,
    min_context_slot: Option<u64>,
) -> Result<(), ClientError> {
    for mint in fetch_spl_asset_registrations(indexer, min_context_slot)? {
        match assets.asset_id(&mint.asset) {
            Ok(asset_id) if asset_id == mint.asset_id => continue,
            Ok(_) => return Err(ClientError::InvalidSplAssetRegistry { mint: mint.asset }),
            Err(_) => assets.insert(mint.asset_id, mint.asset)?,
        }
    }
    Ok(())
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

/// What the rounds of one full fetch read and decrypted.
struct FetchedFull {
    owner: PublicKey,
    synced_slot: u64,
    output_tree_id: Option<u16>,
    asset_registry: AssetRegistry,
    tags: Vec<[u8; 32]>,
    transactions: Vec<ShieldedTransaction>,
    /// The final round's owned UTXOs, spent UTXOs included.
    owned: OwnedUtxos,
    spendable: SpendableDecryptionResult,
}

#[derive(Default)]
struct PagingState {
    output_tree_id: Option<u16>,
    synced_slot: Option<u64>,
}

impl PagingState {
    fn record_stream_slot(&mut self, slot: u64) {
        self.synced_slot = Some(self.synced_slot.map_or(slot, |prev| prev.min(slot)));
    }
}

/// The transactions tagged with any of `tags`, including proofless deposits.
/// Each page read updates `state.output_tree_id`, and the final page records
/// the snapshot slot through which the stream is complete.
fn tagged_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    tags: &[[u8; 32]],
    filters: HistoryFilters,
    config: Option<IndexerRpcConfig>,
    state: &mut PagingState,
) -> Result<Vec<ShieldedTransaction>, ClientError> {
    let mut transactions = Vec::new();
    let mut token = None;
    loop {
        let page = indexer.get_shielded_transactions_by_tags(
            tags.to_vec(),
            token,
            Some(PAGE_LIMIT),
            filters,
            config,
        )?;
        let next = page
            .continuation(token)
            .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
        state.output_tree_id = page.output_tree_id;
        transactions.extend(page.data.into_iter().flat_map(|item| item.events));
        match next {
            Some(next) => token = Some(next),
            None => {
                state.record_stream_slot(page.context.slot);
                break;
            }
        }
    }
    Ok(transactions)
}

/// The transactions that spent any of `nullifiers`. Each page read updates
/// `state.output_tree_id`, and each chunk's final page records its snapshot
/// slot.
fn spending_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    nullifiers: &[[u8; 32]],
    filters: HistoryFilters,
    config: Option<IndexerRpcConfig>,
    state: &mut PagingState,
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
                config,
            )?;
            let next = page
                .continuation(token)
                .map_err(|_| ClientError::IndexerCursorNotAdvanced)?;
            state.output_tree_id = page.output_tree_id;
            transactions.extend(page.data.into_iter().flat_map(|item| item.events));
            match next {
                Some(next) => token = Some(next),
                None => {
                    state.record_stream_slot(page.context.slot);
                    break;
                }
            }
        }
    }
    Ok(transactions)
}

//! A wallet's spendable UTXOs and its history, read from the indexer.
//!
//! Stateless: [`UtxoScan::fetch`] reads the transactions tagged for the
//! wallet and decrypts them, then reads the transactions that spent the UTXOs
//! it found, until a round finds nothing new. A merge, or a spend another
//! client made, can carry none of the wallet's tags; only the nullifier rounds
//! find those. Each round decrypts only the transactions it fetched and queries
//! only the nullifiers it has not queried, so with a remote key holder a round
//! costs round trips for what is new, not for everything found so far. The
//! [`UtxoScanResult`] it returns holds the spendable UTXOs and the history, the
//! transactions read and the spent UTXOs as well.
//!
//! A scan reads the wallet's whole history unless it is given what an earlier
//! one kept ([`UtxoScan::resuming`]): it then asks the indexer only for what
//! is above that [`ScanCheckpoint`]. The scan still holds nothing between
//! reads: the caller keeps the checkpoint and hands it back.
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
use spr_keypair::X25519Pubkey;
use spr_transaction::{
    verify_owned, AssetRegistry, DecryptionResult, History, Mint, OwnedUtxos, ShieldedKeys,
    SpendableDecryptionResult, WalletUtxo, SOL_ASSET_ID, SOL_MINT,
};

use crate::{
    error::ClientError,
    rpc::{
        EncryptedUtxoMatch, HistoryFilters, IndexerRpcConfig, ProgramAccountsFilter, Rpc,
        ShieldedTransaction, SlotFilter,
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
    pub asset_registry: AssetRegistry,
    /// The UTXOs not spent, and the balances they add up to.
    pub spendable: SpendableDecryptionResult,
    /// Every transaction read, every UTXO the wallet owns among them, spent or
    /// not, and the tags they were read by. [`History::entries`] classifies
    /// them.
    pub history: History,
    /// What the next scan of these keys can resume from, for a scan told the
    /// finalized slot and the slot its indexer reads are required at
    /// ([`UtxoScan::with_finalized_slot`]). `None` otherwise: nothing this
    /// scan read is then known to be both complete and final.
    pub checkpoint: Option<ScanCheckpoint>,
}

/// What a scan read for good, for the next scan of the same keys to start
/// from: the caller keeps it between scans, and the SDK keeps nothing.
///
/// A scan that resumes from one asks the indexer only for what is above
/// `through`, and holds the rest from here. Two things make that sound:
///
/// - *Complete.* An indexer read required at slot `s`
///   ([`IndexerRpcConfig::require_slot`]) is answered only by an indexer that
///   has persisted `s`, so it holds every match at or below `s`.
/// - *Final.* `through` is never above the finalized slot the scan was told,
///   so no block at or below it is dropped later.
///
/// A UTXO a checkpoint names in `utxos` and still unspent can only be spent
/// above `through`: its spend at or below would have been read by the scan
/// that kept it. So its nullifier, like every tag, is asked for above
/// `through` alone.
///
/// That holds only for the UTXOs the earlier scans read. A resumed scan can
/// read one they did not from a transaction they kept: in an asset the
/// registry has since learned, or in a payload a later SDK decodes. Nothing
/// was ever asked of its nullifier, so its spend can be at or below
/// `through`, and the scan asks for it from its creation slot onward, of an
/// indexer required to hold at least `through` whatever the scan's own
/// requirement.
///
/// A checkpoint is bound to the wallet's public key identity (`owner_tag`,
/// `nullifier_pubkey`, and the set of held `viewing_keys`, order-independent).
/// A resumed scan whose keys differ — for example after restoring a retired
/// viewing key or rotating to a new one — ignores the checkpoint and scans in
/// full, returning a fresh checkpoint bound to the new key set. A checkpoint
/// from another cluster is still the caller's to keep apart.
///
/// What it does not cover: an indexer that later backfills or re-indexes
/// slots at or below `through` changes nothing in a resumed scan. A caller
/// that learns of one scans without a checkpoint.
///
/// It holds the wallet's finalized transactions and their verified UTXO
/// openings (without viewing or transaction keys): a caller that persists one
/// should protect it as it protects the wallet's viewing keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanCheckpoint {
    /// The slot `transactions` is complete and final through.
    pub through: u64,
    /// The owner confidential view tag (`signing_pubkey.confidential_view_tag()`).
    pub owner_tag: [u8; 32],
    /// The wallet's nullifier public key.
    pub nullifier_pubkey: [u8; 32],
    /// Every viewing public key held when this checkpoint was built.
    pub viewing_keys: BTreeSet<[u8; 32]>,
    /// Every transaction of the wallet's at or below `through`, in the order
    /// the scans read them.
    pub transactions: Vec<ShieldedTransaction>,
    /// The hashes of the UTXOs the scans read from `transactions`, spent or
    /// not: the ones whose spends at or below `through` are accounted for.
    pub utxos: BTreeSet<[u8; 32]>,
    /// The asset ids `transactions` name that a listing of the pool's
    /// registrations did not resolve.
    ///
    /// A sender writes an output's asset id and nothing on chain checks it,
    /// so one output with an id the pool never registered would have every
    /// scan list the registrations again. An asset is registered before any
    /// UTXO in it exists, so the listing a scan makes when it first reads a
    /// transaction settles that transaction for good: what it left unknown
    /// was never an asset. A scan that resumes from here therefore lists the
    /// registrations only when a transaction it has not kept names an
    /// unknown asset, and that listing decides every unknown again.
    ///
    /// Only a scan with discovery on writes these. One without lists
    /// nothing, so the checkpoint it returns holds none: the transactions it
    /// added were never listed for.
    ///
    /// The rule is by transaction and not by id on purpose. An id can be
    /// written before the pool reaches it: remembered as "never resolves", it
    /// would hide the UTXOs of the asset later registered under it.
    pub unresolved_asset_ids: BTreeSet<u64>,
    /// As `unresolved_asset_ids`, for the mints deposits and merges name.
    pub unresolved_mints: BTreeSet<Address>,
    /// Verified UTXOs, spent nullifiers, and unknown assets decoded from
    /// `transactions`, reused on resume when the scan's asset registry matches.
    cached: Option<CachedFinalized>,
}

/// Verified outputs, spent nullifiers, and unknown assets of finalized
/// checkpoint transactions, so a resumed scan neither re-decrypts nor
/// re-derives nullifiers for them while the asset registry is unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CachedFinalized {
    assets: AssetRegistry,
    utxos: Vec<WalletUtxo>,
    spent_nullifiers: HashSet<[u8; 32]>,
    unknown_asset_ids: BTreeSet<u64>,
    unknown_mints: BTreeSet<Address>,
}

/// Public key identity that determines which transactions and spends a scan
/// observes.
struct KeyScope {
    owner_tag: [u8; 32],
    nullifier_pubkey: [u8; 32],
    viewing_keys: BTreeSet<[u8; 32]>,
}

impl KeyScope {
    fn from_keys<K: ShieldedKeys + ?Sized>(keys: &K) -> Result<Self, ClientError> {
        let address = keys.address()?;
        let owner_tag = address.signing_pubkey.confidential_view_tag()?;
        let viewing_keys = keys
            .viewing_public_keys()
            .iter()
            .map(X25519Pubkey::u)
            .collect();
        Ok(Self {
            owner_tag,
            nullifier_pubkey: address.nullifier_pubkey,
            viewing_keys,
        })
    }

    fn matches(&self, checkpoint: &ScanCheckpoint) -> bool {
        checkpoint.owner_tag == self.owner_tag
            && checkpoint.nullifier_pubkey == self.nullifier_pubkey
            && checkpoint.viewing_keys == self.viewing_keys
    }
}

/// One read of a wallet's UTXOs and history: configure it, then
/// [`fetch`](Self::fetch). It holds no connection and no state between reads.
pub struct UtxoScan<'a, K: ?Sized> {
    keys: &'a K,
    assets: &'a AssetRegistry,
    indexer_config: Option<IndexerRpcConfig>,
    discover_assets: bool,
    resume: Option<&'a ScanCheckpoint>,
    finalized_slot: Option<u64>,
}

impl<'a, K: ShieldedKeys + ?Sized> UtxoScan<'a, K> {
    pub fn new(keys: &'a K, assets: &'a AssetRegistry) -> Self {
        Self {
            keys,
            assets,
            indexer_config: None,
            discover_assets: false,
            resume: None,
            finalized_slot: None,
        }
    }

    /// Start from what an earlier scan of these keys kept: the indexer is
    /// asked for what is above `checkpoint.through`, and for the spends of
    /// any UTXO the checkpoint's transactions hold that it does not name.
    /// If `checkpoint` was built for a different key set (e.g. after restoring
    /// a retired viewing key or rotating to a new one), it is ignored and the
    /// scan runs in full. A checkpoint of another cluster is still the caller's
    /// to keep apart.
    #[must_use]
    pub fn resuming(mut self, checkpoint: &'a ScanCheckpoint) -> Self {
        self.resume = Some(checkpoint);
        self
    }

    /// The slot the chain has finalized, from the Solana RPC. With it and
    /// [`IndexerRpcConfig::require_slot`] the result carries a
    /// [`ScanCheckpoint`] through the lower of the two: what the indexer
    /// must hold, and what no fork can drop.
    #[must_use]
    pub fn with_finalized_slot(mut self, slot: u64) -> Self {
        self.finalized_slot = Some(slot);
        self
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

    /// Reads the transactions tagged with the owner tag, which confidential
    /// outputs carry, and with each held viewing key's tag, which deposits
    /// carry, then the transactions that spent what they hold. Anonymous
    /// transfer and ring deposit payloads are unsupported.
    pub fn fetch<I: Rpc + ?Sized>(&self, indexer: &I) -> Result<UtxoScanResult, ClientError> {
        let key_scope = KeyScope::from_keys(self.keys)?;
        let resume = self.resume.filter(|kept| key_scope.matches(kept));
        let checkpoint_through = self.checkpoint_through(resume);
        let fetched = self.fetch_rounds(indexer, &key_scope, resume, checkpoint_through)?;
        Ok(UtxoScanResult {
            checkpoint: checkpoint_through
                .map(|through| self.checkpoint(&fetched, &key_scope, through)),
            asset_registry: fetched.asset_registry,
            spendable: fetched.spendable,
            history: History {
                utxos: fetched.owned.utxos,
                transactions: fetched.transactions,
                unknown_asset_ids: fetched.owned.unknown_asset_ids,
                unknown_mints: fetched.owned.unknown_mints,
                view_tags: fetched.tags.into_iter().collect(),
            },
        })
    }

    fn checkpoint_through(&self, resume: Option<&ScanCheckpoint>) -> Option<u64> {
        let required = self.indexer_config.and_then(|config| config.require_slot)?;
        let through = self.finalized_slot?.min(required);
        Some(resume.map_or(through, |kept| kept.through.max(through)))
    }

    /// What the result's checkpoint holds, when the scan was told enough to
    /// keep one: the transactions at or below the lower of the finalized slot
    /// and the slot the indexer was required at, never below what the scan
    /// resumed from.
    fn checkpoint(&self, fetched: &Fetched, key_scope: &KeyScope, through: u64) -> ScanCheckpoint {
        // With discovery on, what is still unknown has been through a listing:
        // this scan's, or the one a checkpoint it resumed from remembers. A
        // scan without discovery lists nothing, and the transactions it adds
        // to the checkpoint were never listed for: it says nothing is
        // settled, so the next discovering scan lists once and decides all.
        let (unresolved_asset_ids, unresolved_mints) = if self.discover_assets {
            (
                fetched.finalized_unknowns.ids.clone(),
                fetched.finalized_unknowns.mints.clone(),
            )
        } else {
            Default::default()
        };
        let transactions: Vec<ShieldedTransaction> = fetched
            .transactions
            .iter()
            .filter(|tx| tx.slot <= through)
            .cloned()
            .collect();
        let finalized_utxos: Vec<WalletUtxo> = fetched
            .owned
            .utxos
            .iter()
            .filter(|utxo| utxo.slot <= through)
            .cloned()
            .collect();
        let utxos = finalized_utxos.iter().map(|utxo| utxo.utxo_hash).collect();
        let spent_nullifiers = transactions
            .iter()
            .flat_map(|tx| tx.nullifiers.iter().copied())
            .collect();
        let cached = Some(CachedFinalized {
            assets: fetched.asset_registry.clone(),
            utxos: finalized_utxos,
            spent_nullifiers,
            unknown_asset_ids: fetched.finalized_unknowns.ids.clone(),
            unknown_mints: fetched.finalized_unknowns.mints.clone(),
        });
        ScanCheckpoint {
            through,
            owner_tag: key_scope.owner_tag,
            nullifier_pubkey: key_scope.nullifier_pubkey,
            viewing_keys: key_scope.viewing_keys.clone(),
            transactions,
            utxos,
            unresolved_asset_ids,
            unresolved_mints,
            cached,
        }
    }

    fn fetch_rounds<I: Rpc + ?Sized>(
        &self,
        indexer: &I,
        key_scope: &KeyScope,
        resume: Option<&ScanCheckpoint>,
        checkpoint_through: Option<u64>,
    ) -> Result<Fetched, ClientError> {
        let mut assets = self.assets.clone();
        let mut registry_slot: Option<u64> = None;
        let mut tags = vec![key_scope.owner_tag];
        tags.extend(self.keys.viewing_public_keys().iter().map(X25519Pubkey::u));
        // A resumed scan asks only for what is above what it starts from.
        let filters = HistoryFilters {
            slot: SlotFilter {
                gt: resume.map(|kept| kept.through),
                ..SlotFilter::default()
            },
        };

        // The output tree the last page read named; every page reports it.
        let mut output_tree_id = None;
        let mut seen = HashSet::new();
        // What a resumed scan starts from is never fetched again, and reuses
        // its cached verified UTXOs while the asset registry is unchanged.
        let mut transactions = self.unseen(
            &mut seen,
            resume
                .map(|kept| kept.transactions.clone())
                .unwrap_or_default(),
        );
        let mut decrypted = DecryptionResult::default();
        let mut base = resume
            .and_then(|kept| kept.cached.as_ref())
            .filter(|cached| cached.assets == assets)
            .cloned();
        let mut finalized_unknowns =
            base.as_ref()
                .map_or_else(UnknownAssets::default, |cached| UnknownAssets {
                    ids: cached.unknown_asset_ids.clone(),
                    mints: cached.unknown_mints.clone(),
                });
        if base.is_none() && !transactions.is_empty() {
            decrypt_batch(
                self.keys,
                &assets,
                &transactions,
                checkpoint_through,
                &mut decrypted,
                &mut finalized_unknowns,
            )?;
        }
        // Whether a listing has already decided every asset the kept
        // transactions leave unknown under this registry: only then is it
        // the fetched transactions alone that can call for one.
        let mut settled = resume.is_some_and(|kept| {
            let (unknown_ids, unknown_mints) = match &base {
                Some(cached) => (&cached.unknown_asset_ids, &cached.unknown_mints),
                None => (&decrypted.unknown_asset_ids, &decrypted.unknown_mints),
            };
            unknown_ids.is_subset(&kept.unresolved_asset_ids)
                && unknown_mints.is_subset(&kept.unresolved_mints)
        });
        let mut batch = self.unseen(
            &mut seen,
            tagged_transactions(
                indexer,
                &tags,
                filters,
                self.indexer_config,
                &mut output_tree_id,
            )?,
        );
        let mut queried = HashSet::new();
        loop {
            // Read the registry when a transaction above the slot the last
            // listing covered (or newly fetched above a settled checkpoint)
            // has an unknown asset. Already-settled unknowns are set aside so
            // only those transactions' unknowns trigger a refresh.
            let (newer, older): (Vec<_>, Vec<_>) = batch
                .drain(..)
                .partition(|tx| registry_slot.is_none_or(|covered| tx.slot > covered));
            decrypt_batch(
                self.keys,
                &assets,
                &older,
                checkpoint_through,
                &mut decrypted,
                &mut finalized_unknowns,
            )?;
            let (earlier_ids, earlier_mints) = if registry_slot.is_some() || settled {
                (
                    std::mem::take(&mut decrypted.unknown_asset_ids),
                    std::mem::take(&mut decrypted.unknown_mints),
                )
            } else {
                Default::default()
            };
            decrypt_batch(
                self.keys,
                &assets,
                &newer,
                checkpoint_through,
                &mut decrypted,
                &mut finalized_unknowns,
            )?;
            let unsettled_base_unknowns = registry_slot.is_none()
                && !settled
                && base.as_ref().is_some_and(|cached| {
                    !(cached.unknown_asset_ids.is_empty() && cached.unknown_mints.is_empty())
                });
            let needs_refresh =
                self.discover_assets && (has_unknown_assets(&decrypted) || unsettled_base_unknowns);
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
                settled = false;
                if inserted {
                    base = None;
                    decrypted = DecryptionResult::default();
                    finalized_unknowns = UnknownAssets::default();
                    decrypt_batch(
                        self.keys,
                        &assets,
                        &transactions,
                        checkpoint_through,
                        &mut decrypted,
                        &mut finalized_unknowns,
                    )?;
                }
            }
            let delta = verify_owned(self.keys, &decrypted)?;
            let owned = combine_owned(base.as_ref(), delta, &decrypted.spent_nullifiers);
            let spendable = owned.spendable();
            // The spends of a UTXO queried in an earlier round are fetched.
            // A UTXO a resumed scan reads from a kept transaction, and that
            // the checkpoint does not name, was never asked about: its spend
            // is looked for from its creation slot onward, not above the
            // checkpoint.
            let (accounted, unaccounted): (Vec<_>, Vec<_>) = spendable
                .utxos()
                .filter(|utxo| queried.insert(utxo.nullifier))
                .partition(|utxo| {
                    resume.is_none_or(|kept| {
                        utxo.slot > kept.through || kept.utxos.contains(&utxo.utxo_hash)
                    })
                });
            let nullifiers = |utxos: Vec<&WalletUtxo>| -> Vec<_> {
                utxos.into_iter().map(|utxo| utxo.nullifier).collect()
            };
            let mut spends = spending_transactions(
                indexer,
                &nullifiers(accounted),
                filters,
                self.indexer_config,
                &mut output_tree_id,
            )?;
            if let (false, Some(kept)) = (unaccounted.is_empty(), resume) {
                // Bound the lookup with `slot.gte` so Photon validates history
                // coverage back to the earliest creation slot, and require at
                // least `kept.through` so a lagging indexer cannot miss a spend.
                let historical_filters = HistoryFilters {
                    slot: SlotFilter {
                        gte: unaccounted.iter().map(|utxo| utxo.slot).min(),
                        ..SlotFilter::default()
                    },
                };
                spends.extend(spending_transactions(
                    indexer,
                    &nullifiers(unaccounted),
                    historical_filters,
                    Some(required_through(self.indexer_config, kept.through)),
                    &mut output_tree_id,
                )?);
            }
            batch = self.unseen(&mut seen, spends);
            if batch.is_empty() {
                return Ok(Fetched {
                    asset_registry: assets,
                    tags,
                    transactions,
                    owned,
                    finalized_unknowns,
                    spendable: spendable
                        .with_latest_tree_id(output_tree_id)
                        .with_transaction_keys(self.keys)?,
                });
            }
        }
    }

    /// The transactions not fetched before, their ring deposits unwrapped. A
    /// proofless deposit arrives one output at a time, so its leaf is part of
    /// its identity.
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

/// `config`, requiring the indexer to hold at least `slot`.
fn required_through(config: Option<IndexerRpcConfig>, slot: u64) -> IndexerRpcConfig {
    let config = config.unwrap_or_default();
    IndexerRpcConfig {
        require_slot: Some(
            config
                .require_slot
                .map_or(slot, |required| required.max(slot)),
        ),
        ..config
    }
}

fn has_unknown_assets(decrypted: &DecryptionResult) -> bool {
    !(decrypted.unknown_asset_ids.is_empty() && decrypted.unknown_mints.is_empty())
}

#[derive(Default)]
struct UnknownAssets {
    ids: BTreeSet<u64>,
    mints: BTreeSet<Address>,
}

/// Decrypts `batch` into `decrypted`, recording unknown assets from finalized
/// transactions (`tx.slot <= through`) separately so unfinalized activity
/// neither invalidates the cache nor leaks phantom unknowns into checkpoints.
fn decrypt_batch<K: ShieldedKeys + ?Sized>(
    keys: &K,
    assets: &AssetRegistry,
    batch: &[ShieldedTransaction],
    through: Option<u64>,
    decrypted: &mut DecryptionResult,
    finalized_unknowns: &mut UnknownAssets,
) -> Result<(), ClientError> {
    if batch.is_empty() {
        return Ok(());
    }
    let Some(through) = through else {
        decrypted.extend(keys, batch, assets)?;
        return Ok(());
    };
    if batch.iter().all(|tx| tx.slot > through) {
        decrypted.extend(keys, batch, assets)?;
        return Ok(());
    }
    let (finalized, unfinalized) = if batch.iter().all(|tx| tx.slot <= through) {
        (std::borrow::Cow::Borrowed(batch), Vec::new())
    } else {
        let (fin, unfin): (Vec<_>, Vec<_>) =
            batch.iter().cloned().partition(|tx| tx.slot <= through);
        (std::borrow::Cow::Owned(fin), unfin)
    };
    let prev_ids = std::mem::take(&mut decrypted.unknown_asset_ids);
    let prev_mints = std::mem::take(&mut decrypted.unknown_mints);
    let result = decrypted.extend(keys, &finalized, assets);
    if result.is_ok() {
        finalized_unknowns.ids.extend(&decrypted.unknown_asset_ids);
        finalized_unknowns.mints.extend(&decrypted.unknown_mints);
    }
    decrypted.unknown_asset_ids.extend(prev_ids);
    decrypted.unknown_mints.extend(prev_mints);
    result?;
    if !unfinalized.is_empty() {
        decrypted.extend(keys, &unfinalized, assets)?;
    }
    Ok(())
}

fn combine_owned(
    base: Option<&CachedFinalized>,
    delta: OwnedUtxos,
    delta_spent: &HashSet<[u8; 32]>,
) -> OwnedUtxos {
    let Some(base) = base else {
        return delta;
    };
    let mut utxos = base.utxos.clone();
    if !delta.utxos.is_empty() {
        utxos.extend(delta.utxos);
        utxos.sort_by_key(|utxo| {
            (
                utxo.slot,
                utxo.tx_signature.as_ref().to_vec(),
                utxo.slot_index,
            )
        });
        let mut claimed = HashSet::with_capacity(utxos.len());
        utxos.retain(|utxo| claimed.insert(utxo.utxo_hash));
    }
    let spent = utxos
        .iter()
        .map(|utxo| utxo.nullifier)
        .filter(|nullifier| {
            base.spent_nullifiers.contains(nullifier) || delta_spent.contains(nullifier)
        })
        .collect();
    let mut unknown_asset_ids = base.unknown_asset_ids.clone();
    unknown_asset_ids.extend(delta.unknown_asset_ids);
    let mut unknown_mints = base.unknown_mints.clone();
    unknown_mints.extend(delta.unknown_mints);
    OwnedUtxos {
        utxos,
        spent,
        unknown_asset_ids,
        unknown_mints,
    }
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
    /// Unknown assets from finalized transactions (`tx.slot <= through`),
    /// tracked separately from unfinalized transactions.
    finalized_unknowns: UnknownAssets,
    spendable: SpendableDecryptionResult,
}

/// The transactions tagged with any of `tags`. Deposits come from the
/// encrypted-output stream, one transaction per output: a deposit transaction
/// can shield several outputs. Each page read sets `output_tree_id` to the
/// output tree it names.
fn tagged_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    tags: &[[u8; 32]],
    filters: HistoryFilters,
    config: Option<IndexerRpcConfig>,
    output_tree_id: &mut Option<u16>,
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
        *output_tree_id = page.output_tree_id;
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
            filters,
            config,
        )?;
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

/// The transactions that spent any of `nullifiers`. Each page read sets
/// `output_tree_id` to the output tree it names.
fn spending_transactions<I: Rpc + ?Sized>(
    indexer: &I,
    nullifiers: &[[u8; 32]],
    filters: HistoryFilters,
    config: Option<IndexerRpcConfig>,
    output_tree_id: &mut Option<u16>,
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

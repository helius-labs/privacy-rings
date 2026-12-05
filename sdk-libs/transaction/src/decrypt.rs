use std::collections::{hash_map::Entry, BTreeSet, HashMap, HashSet};

use solana_address::Address;
use spr_event::{split_merge_output_body, OutputDataEncoding};
use spr_hasher::{primitives::hash_bytes, Hasher, Poseidon};
use spr_keypair::{shielded::ShieldedAddress, x25519::X25519_PUBKEY_LEN, KeypairError, X25519Pubkey};

use crate::{
    asset::{AssetBalance, AssetRegistry, Balances, Mint, SOL_MINT},
    error::TransactionError,
    indexer_types::{OutputSlot, ShieldedTransaction},
    instructions::merge::MergeOutputPlaintext,
    keys::{DecryptLabel, DecryptRequest, DeriveRequest, ShieldedKeys, TransactionKeyRequest},
    serialization::{
        confidential::Confidential, plaintext::PlaintextTransfer, proofless::Proofless,
        scheme::EncryptedScheme, OwnerCx, UtxoSerialization,
    },
    utxo::{
        note::{sol_asset_hash, zero_ring_hash},
        program_id_proof_input_hash, Utxo, WalletUtxo,
    },
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecryptionResult {
    pub utxos: Vec<WalletUtxo>,
    pub spent_nullifiers: HashSet<[u8; 32]>,
    /// Asset ids read from decoded outputs that the asset registry does not
    /// know. Those outputs are left out. The sender wrote the id and nothing on
    /// chain checks it, so it is unverified: register the assets that exist
    /// and decrypt again, and the commitment decides.
    pub unknown_asset_ids: BTreeSet<u64>,
    /// Mints named by authenticated deposits or merge outputs this wallet owns
    /// that the asset registry has no id for. Those outputs are left out;
    /// register the mints and decrypt again.
    pub unknown_mints: BTreeSet<Address>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpendableDecryptionResult {
    pub balances: Balances,
    pub utxos_with_data: Vec<WalletUtxo>,
    /// As on [`DecryptionResult`].
    pub unknown_asset_ids: BTreeSet<u64>,
    /// As on [`DecryptionResult`].
    pub unknown_mints: BTreeSet<Address>,
}

impl SpendableDecryptionResult {
    /// Every spendable UTXO: the balances' UTXOs, then the data-bearing ones.
    pub fn utxos(&self) -> impl Iterator<Item = &WalletUtxo> {
        self.balances
            .assets
            .iter()
            .flat_map(|balance| &balance.utxos)
            .chain(&self.utxos_with_data)
    }

    /// Attach to every spendable UTXO the transaction viewing key of a
    /// transaction that spends it first, derived for the holder's viewing key
    /// in one [`ShieldedKeys::transaction_keys`] request, so encrypting that
    /// transaction needs no further key request.
    pub fn with_transaction_keys<K: ShieldedKeys + ?Sized>(
        mut self,
        shielded_keys: &K,
    ) -> Result<Self, TransactionError> {
        let viewing_pubkey = shielded_keys.address()?.viewing_pubkey;
        let mut utxos: Vec<&mut WalletUtxo> = self
            .balances
            .assets
            .iter_mut()
            .flat_map(|balance| balance.utxos.iter_mut())
            .chain(self.utxos_with_data.iter_mut())
            .collect();
        let requests: Vec<TransactionKeyRequest> = utxos
            .iter()
            .map(|utxo| TransactionKeyRequest {
                viewing_pubkey,
                first_nullifier: utxo.nullifier,
            })
            .collect();
        if requests.is_empty() {
            return Ok(self);
        }
        let keys = shielded_keys.transaction_keys(&requests)?;
        if keys.len() != requests.len() {
            return Err(TransactionError::IncompleteDerivation {
                got: keys.len(),
                want: requests.len(),
            });
        }
        for (utxo, key) in utxos.iter_mut().zip(keys) {
            utxo.tx_viewing_key = Some(*key.secret_bytes());
        }
        Ok(self)
    }

    /// Stamp every spendable UTXO with the newest output tree the indexer
    /// reported on the pages it came from (`output_tree_id`), so a
    /// transaction spending one appends its outputs there by default. `None`
    /// means the indexer named no unpaused tree.
    #[must_use]
    pub fn with_latest_tree_id(mut self, latest_tree_id: Option<u16>) -> Self {
        for utxo in self
            .balances
            .assets
            .iter_mut()
            .flat_map(|balance| &mut balance.utxos)
            .chain(&mut self.utxos_with_data)
        {
            utxo.latest_tree_id = latest_tree_id;
        }
        self
    }
}

/// Decrypts and verifies notes against the supplied transactions.
pub fn decrypt_spendable<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    transactions: &[ShieldedTransaction],
    assets: &AssetRegistry,
) -> Result<SpendableDecryptionResult, TransactionError> {
    let mut scan = VerifiedScan::default();
    scan.extend(shielded_keys, transactions, assets)?;
    scan.verify_spendable(shielded_keys)
}

/// Returns decoded candidates without commitment or spend verification.
pub fn decrypt<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    transactions: &[ShieldedTransaction],
    assets: &AssetRegistry,
) -> Result<DecryptionResult, TransactionError> {
    let mut decrypted = DecryptionResult::default();
    decrypted.extend(shielded_keys, transactions, assets)?;
    Ok(decrypted)
}

impl DecryptionResult {
    /// Adds the candidates of `transactions`, decrypting only those, so a
    /// client that reads its transactions in rounds decrypts each one once. A
    /// merge output decrypts from its own transaction like any other output.
    /// Left unchanged on error.
    pub fn extend<K: ShieldedKeys + ?Sized>(
        &mut self,
        shielded_keys: &K,
        transactions: &[ShieldedTransaction],
        assets: &AssetRegistry,
    ) -> Result<(), TransactionError> {
        let mut decoded = decode_batch(shielded_keys, transactions, assets)?;
        assign_nullifiers(shielded_keys, &mut decoded.utxos)?;
        // Mutation happens only after every fallible step succeeded so `self`
        // stays unchanged on error without cloning existing UTXOs.
        self.utxos.extend(decoded.utxos);
        sort_wallet_utxos(&mut self.utxos);
        self.spent_nullifiers.extend(
            transactions
                .iter()
                .flat_map(|tx| tx.nullifiers.iter().copied()),
        );
        self.unknown_asset_ids.extend(decoded.unknown_asset_ids);
        self.unknown_mints.extend(decoded.unknown_mints);
        Ok(())
    }
}

/// Stateful accumulator for multi-round scans (e.g. [`UtxoScan`]).
///
/// Nullifiers are derived by `shielded_keys` inside [`extend`](Self::extend)
/// and kept private so subsequent verification never derives them a second
/// time or re-verifies commitments from earlier rounds.
#[derive(Clone, Debug, Default)]
pub struct VerifiedScan {
    candidates: Vec<WalletUtxo>,
    verified_owned: Vec<WalletUtxo>,
    verified_prefix: usize,
    claimed_owned: HashSet<[u8; 32]>,
    spent_nullifiers: HashSet<[u8; 32]>,
    unknown_asset_ids: BTreeSet<u64>,
    unknown_mints: BTreeSet<Address>,
}

impl VerifiedScan {
    /// Seeds the accumulator with already-verified spendable UTXOs from a
    /// previous checkpoint so a resumed scan only decrypts new transactions.
    pub fn from_spendable(utxos: Vec<WalletUtxo>) -> Self {
        let mut claimed_owned = HashSet::with_capacity(utxos.len());
        for utxo in &utxos {
            claimed_owned.insert(utxo.utxo_hash);
        }
        let verified_prefix = utxos.len();
        Self {
            candidates: utxos.clone(),
            verified_owned: utxos,
            verified_prefix,
            claimed_owned,
            spent_nullifiers: HashSet::new(),
            unknown_asset_ids: BTreeSet::new(),
            unknown_mints: BTreeSet::new(),
        }
    }

    /// Seeds previously observed unresolved assets from a checkpoint.
    pub fn seed_unknown_assets(
        &mut self,
        unknown_asset_ids: impl IntoIterator<Item = u64>,
        unknown_mints: impl IntoIterator<Item = Address>,
    ) {
        self.unknown_asset_ids.extend(unknown_asset_ids);
        self.unknown_mints.extend(unknown_mints);
    }

    pub fn extend<K: ShieldedKeys + ?Sized>(
        &mut self,
        shielded_keys: &K,
        transactions: &[ShieldedTransaction],
        assets: &AssetRegistry,
    ) -> Result<(), TransactionError> {
        let mut decoded = decode_batch(shielded_keys, transactions, assets)?;
        assign_nullifiers(shielded_keys, &mut decoded.utxos)?;
        self.candidates.extend(decoded.utxos);
        self.spent_nullifiers.extend(
            transactions
                .iter()
                .flat_map(|tx| tx.nullifiers.iter().copied()),
        );
        self.unknown_asset_ids.extend(decoded.unknown_asset_ids);
        self.unknown_mints.extend(decoded.unknown_mints);
        Ok(())
    }

    pub fn has_unknown_assets(&self) -> bool {
        !(self.unknown_asset_ids.is_empty() && self.unknown_mints.is_empty())
    }

    /// Verifies only unspent candidates, skipping commitment hashing on every
    /// output whose derived nullifier is already in `spent_nullifiers`.
    pub fn verify_spendable<K: ShieldedKeys + ?Sized>(
        &self,
        shielded_keys: &K,
    ) -> Result<SpendableDecryptionResult, TransactionError> {
        let address = shielded_keys.address()?;
        let unspent: Vec<&WalletUtxo> = self
            .candidates
            .iter()
            .filter(|input| {
                eligible_candidate(input, &address)
                    && !self.spent_nullifiers.contains(&input.nullifier)
            })
            .collect();
        let verified = verify_commitments(&address, &unspent)?;
        Ok(build_spendable(
            verified.into_iter(),
            &self.unknown_asset_ids,
            &self.unknown_mints,
        ))
    }

    /// Verifies only candidates appended since the last call and appends newly
    /// verified notes to the internal owned list.
    pub fn verify_new_owned<K: ShieldedKeys + ?Sized>(
        &mut self,
        shielded_keys: &K,
    ) -> Result<(), TransactionError> {
        let address = shielded_keys.address()?;
        if self.verified_prefix < self.candidates.len() {
            let new_candidates: Vec<&WalletUtxo> = self.candidates[self.verified_prefix..]
                .iter()
                .filter(|input| eligible_candidate(input, &address))
                .collect();
            let valid_flags = check_commitments(&address, &new_candidates)?;
            for (input, valid) in new_candidates.into_iter().zip(valid_flags) {
                if valid && self.claimed_owned.insert(input.utxo_hash) {
                    self.verified_owned.push(input.clone());
                }
            }
            self.verified_prefix = self.candidates.len();
        }
        Ok(())
    }

    /// Nullifiers of verified owned UTXOs not yet observed as spent.
    pub fn unspent_owned_nullifiers(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.verified_owned
            .iter()
            .map(|utxo| utxo.nullifier)
            .filter(|nullifier| !self.spent_nullifiers.contains(nullifier))
    }

    /// Verifies any newly added candidates since the last call and returns all
    /// owned UTXOs (spent and unspent) in canonical slot order.
    pub fn verify_owned<K: ShieldedKeys + ?Sized>(
        &mut self,
        shielded_keys: &K,
    ) -> Result<OwnedUtxos, TransactionError> {
        self.verify_new_owned(shielded_keys)?;
        let mut utxos = self.verified_owned.clone();
        sort_wallet_utxos(&mut utxos);
        let spent = utxos
            .iter()
            .map(|utxo| utxo.nullifier)
            .filter(|nullifier| self.spent_nullifiers.contains(nullifier))
            .collect();
        Ok(OwnedUtxos {
            utxos,
            spent,
            unknown_asset_ids: self.unknown_asset_ids.clone(),
            unknown_mints: self.unknown_mints.clone(),
        })
    }

    /// Consumes the accumulator without cloning the verified owned UTXOs.
    pub fn into_owned<K: ShieldedKeys + ?Sized>(
        mut self,
        shielded_keys: &K,
    ) -> Result<OwnedUtxos, TransactionError> {
        self.verify_new_owned(shielded_keys)?;
        sort_wallet_utxos(&mut self.verified_owned);
        let spent = self
            .verified_owned
            .iter()
            .map(|utxo| utxo.nullifier)
            .filter(|nullifier| self.spent_nullifiers.contains(nullifier))
            .collect();
        Ok(OwnedUtxos {
            utxos: self.verified_owned,
            spent,
            unknown_asset_ids: self.unknown_asset_ids,
            unknown_mints: self.unknown_mints,
        })
    }
}

/// Skips unresolved, mismatched and spent notes; spend status covers the supplied batch.
pub fn verify_spendable<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    decrypted: &DecryptionResult,
) -> Result<SpendableDecryptionResult, TransactionError> {
    let address = shielded_keys.address()?;
    let eligible: Vec<&WalletUtxo> = decrypted
        .utxos
        .iter()
        .filter(|input| eligible_candidate(input, &address))
        .collect();
    if eligible.is_empty() {
        return Ok(SpendableDecryptionResult {
            balances: Balances::default(),
            utxos_with_data: Vec::new(),
            unknown_asset_ids: decrypted.unknown_asset_ids.clone(),
            unknown_mints: decrypted.unknown_mints.clone(),
        });
    }

    // Deduplicate nullifier derivations by `(utxo_hash, blinding)` in candidate
    // order so duplicate candidates do not issue redundant key-holder requests.
    let mut request_index: HashMap<([u8; 32], [u8; 32]), usize> =
        HashMap::with_capacity(eligible.len());
    let mut requests = Vec::with_capacity(eligible.len());
    let mut candidate_req_idx = Vec::with_capacity(eligible.len());
    for input in &eligible {
        let key = (input.utxo_hash, input.utxo.blinding);
        let idx = match request_index.entry(key) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let idx = requests.len();
                requests.push(DeriveRequest::Nullifier {
                    utxo_hash: input.utxo_hash,
                    blinding: input.utxo.blinding,
                });
                entry.insert(idx);
                idx
            }
        };
        candidate_req_idx.push(idx);
    }

    let nullifiers = shielded_keys.derive(&requests)?;
    if nullifiers.len() != requests.len() {
        return Err(TransactionError::IncompleteDerivation {
            got: nullifiers.len(),
            want: requests.len(),
        });
    }

    // Only unspent candidates need commitment recomputation: a spent note (or a
    // forged note colliding with a spent nullifier) is excluded either way.
    let mut unspent_inputs = Vec::new();
    let mut unspent_nullifiers = Vec::new();
    for (input, req_idx) in eligible.into_iter().zip(candidate_req_idx) {
        let nullifier = nullifiers[req_idx];
        if !decrypted.spent_nullifiers.contains(&nullifier) {
            unspent_inputs.push(input);
            unspent_nullifiers.push(nullifier);
        }
    }

    let valid_flags = check_commitments(&address, &unspent_inputs)?;
    let mut claimed = HashSet::with_capacity(unspent_inputs.len());
    let mut verified = Vec::with_capacity(unspent_inputs.len());
    for ((input, nullifier), valid) in unspent_inputs
        .into_iter()
        .zip(unspent_nullifiers)
        .zip(valid_flags)
    {
        if valid && claimed.insert(input.utxo_hash) {
            let mut utxo = input.clone();
            utxo.nullifier = nullifier;
            verified.push(utxo);
        }
    }

    Ok(build_spendable(
        verified.into_iter(),
        &decrypted.unknown_asset_ids,
        &decrypted.unknown_mints,
    ))
}

/// The UTXOs a wallet owns among a [`DecryptionResult`], spent or not, as
/// [`verify_owned`] returns them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedUtxos {
    /// In the order the [`DecryptionResult`] holds them.
    pub utxos: Vec<WalletUtxo>,
    /// The nullifiers of the spent ones.
    pub spent: HashSet<[u8; 32]>,
    /// As on [`DecryptionResult`].
    pub unknown_asset_ids: BTreeSet<u64>,
    /// As on [`DecryptionResult`].
    pub unknown_mints: BTreeSet<Address>,
}

impl OwnedUtxos {
    /// The unspent ones, as [`verify_spendable`] returns them, for a caller
    /// that keeps the spent ones too: it asks the key holder nothing more.
    pub fn spendable(&self) -> SpendableDecryptionResult {
        build_spendable(
            self.utxos
                .iter()
                .filter(|utxo| !self.spent.contains(&utxo.nullifier))
                .cloned(),
            &self.unknown_asset_ids,
            &self.unknown_mints,
        )
    }
}

/// The UTXOs of `decrypted` this wallet owns, spent or not. Each commitment is
/// recomputed from the decoded fields and must match the published one; a
/// commitment counts once, and every nullifier is derived again rather than
/// taken from `decrypted`. [`verify_spendable`] is this without the spent ones.
pub fn verify_owned<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    decrypted: &DecryptionResult,
) -> Result<OwnedUtxos, TransactionError> {
    let address = shielded_keys.address()?;
    let eligible: Vec<&WalletUtxo> = decrypted
        .utxos
        .iter()
        .filter(|input| eligible_candidate(input, &address))
        .collect();
    let mut verified = verify_commitments(&address, &eligible)?;
    assign_nullifiers(shielded_keys, &mut verified)?;
    let spent = verified
        .iter()
        .map(|utxo| utxo.nullifier)
        .filter(|nullifier| decrypted.spent_nullifiers.contains(nullifier))
        .collect();
    Ok(OwnedUtxos {
        utxos: verified,
        spent,
        unknown_asset_ids: decrypted.unknown_asset_ids.clone(),
        unknown_mints: decrypted.unknown_mints.clone(),
    })
}

#[inline]
fn eligible_candidate(input: &WalletUtxo, address: &ShieldedAddress) -> bool {
    input.utxo.owner == address.signing_pubkey
        && input.nullifier_pubkey == address.nullifier_pubkey
        && (input.utxo.data.utxo_data().is_none() || input.data_hash.is_some())
        && (input.utxo.data.ring_data().is_none() || input.ring_data_hash.is_some())
}

fn sort_wallet_utxos(utxos: &mut [WalletUtxo]) {
    utxos.sort_by_key(|utxo| (utxo.slot, *utxo.tx_signature.as_array(), utxo.slot_index));
}

fn build_spendable(
    utxos: impl Iterator<Item = WalletUtxo>,
    unknown_asset_ids: &BTreeSet<u64>,
    unknown_mints: &BTreeSet<Address>,
) -> SpendableDecryptionResult {
    let mut by_mint: HashMap<Address, AssetBalance> = HashMap::new();
    let mut utxos_with_data = Vec::new();
    for wallet_utxo in utxos {
        if wallet_utxo.utxo.data.utxo_data().is_some()
            || wallet_utxo.utxo.data.ring_data().is_some()
            || wallet_utxo.data_hash.is_some()
            || wallet_utxo.ring_data_hash.is_some()
            || wallet_utxo.utxo.ring_program_id.is_some()
        {
            utxos_with_data.push(wallet_utxo);
            continue;
        }
        let asset = wallet_utxo.utxo.asset;
        let balance = match by_mint.entry(asset.asset) {
            Entry::Occupied(occupied) => occupied.into_mut(),
            Entry::Vacant(vacant) => vacant.insert(AssetBalance {
                asset_id: asset.asset_id,
                mint: asset.asset,
                amount: 0,
                utxos: Vec::new(),
            }),
        };
        balance.amount = balance.amount.saturating_add(wallet_utxo.utxo.amount);
        balance.utxos.push(wallet_utxo);
    }
    let mut balances: Vec<AssetBalance> = by_mint.into_values().collect();
    balances.sort_by_key(|balance| balance.asset_id);
    for utxos in balances
        .iter_mut()
        .map(|balance| &mut balance.utxos)
        .chain(std::iter::once(&mut utxos_with_data))
    {
        sort_wallet_utxos(utxos);
    }
    SpendableDecryptionResult {
        balances: Balances { assets: balances },
        utxos_with_data,
        unknown_asset_ids: unknown_asset_ids.clone(),
        unknown_mints: unknown_mints.clone(),
    }
}

struct CommitmentHashes {
    owner_hash: [u8; 32],
    zero_ring_hash: [u8; 32],
    asset_hashes: HashMap<Address, [u8; 32]>,
    ring_program_hashes: HashMap<Address, [u8; 32]>,
}

impl CommitmentHashes {
    fn for_candidates(
        address: &ShieldedAddress,
        candidates: &[&WalletUtxo],
    ) -> Result<Self, TransactionError> {
        let owner_hash = address.owner_hash()?;
        let zero_ring_hash = zero_ring_hash()?;
        let mut asset_hashes = HashMap::new();
        let mut ring_program_hashes = HashMap::new();
        for input in candidates {
            let mint = input.utxo.asset.asset;
            if let Entry::Vacant(entry) = asset_hashes.entry(mint) {
                let hash = if mint == SOL_MINT {
                    sol_asset_hash()?
                } else {
                    hash_bytes(mint.as_array())?
                };
                entry.insert(hash);
            }
            if let Some(ring_id) = input.utxo.ring_program_id {
                if let Entry::Vacant(entry) = ring_program_hashes.entry(ring_id) {
                    entry.insert(program_id_proof_input_hash(&Some(ring_id))?);
                }
            }
        }
        Ok(Self {
            owner_hash,
            zero_ring_hash,
            asset_hashes,
            ring_program_hashes,
        })
    }

    fn matches(&self, input: &WalletUtxo) -> Result<bool, TransactionError> {
        let asset_hash = &self.asset_hashes[&input.utxo.asset.asset];
        let data_hash = input.data_hash.unwrap_or_default();
        let ring_data_hash = input.ring_data_hash.unwrap_or_default();
        let ring_hash = if input.utxo.ring_program_id.is_none() && ring_data_hash == [0u8; 32] {
            self.zero_ring_hash
        } else {
            let ring_program_id = input
                .utxo
                .ring_program_id
                .map(|id| self.ring_program_hashes[&id])
                .unwrap_or([0u8; 32]);
            Poseidon::hashv(&[&ring_data_hash, &ring_program_id])?
        };
        let hash = input.utxo.hash_with_precomputed(
            &self.owner_hash,
            asset_hash,
            &data_hash,
            &ring_hash,
            input.tree_id,
        )?;
        Ok(hash == input.utxo_hash)
    }
}

fn check_commitments(
    address: &ShieldedAddress,
    candidates: &[&WalletUtxo],
) -> Result<Vec<bool>, TransactionError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let precomputed = CommitmentHashes::for_candidates(address, candidates)?;

    #[cfg(not(target_arch = "wasm32"))]
    {
        const PARALLEL_THRESHOLD: usize = 128;
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        if threads > 1 && candidates.len() >= PARALLEL_THRESHOLD {
            let chunk_size = candidates.len().div_ceil(threads);
            let precomputed_ref = &precomputed;
            let chunks: Vec<Result<Vec<bool>, TransactionError>> = std::thread::scope(|s| {
                let handles: Vec<_> = candidates
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            chunk
                                .iter()
                                .map(|input| precomputed_ref.matches(input))
                                .collect::<Result<Vec<bool>, TransactionError>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("commitment verify worker panicked"))
                    .collect()
            });
            let mut out = Vec::with_capacity(candidates.len());
            for chunk in chunks {
                out.extend(chunk?);
            }
            return Ok(out);
        }
    }

    candidates
        .iter()
        .map(|input| precomputed.matches(input))
        .collect()
}

fn verify_commitments(
    address: &ShieldedAddress,
    candidates: &[&WalletUtxo],
) -> Result<Vec<WalletUtxo>, TransactionError> {
    let valid_flags = check_commitments(address, candidates)?;
    let mut claimed = HashSet::with_capacity(candidates.len());
    let mut verified = Vec::with_capacity(candidates.len());
    for (input, valid) in candidates.iter().zip(valid_flags) {
        if valid && claimed.insert(input.utxo_hash) {
            verified.push((*input).clone());
        }
    }
    Ok(verified)
}

/// One slot's decoded contents. `data_hash` and `ring_data_hash` are the ones
/// the commitment was built with; only the proofless rail publishes them.
struct DecodedSlot {
    utxos: Vec<Utxo>,
    data_hash: Option<[u8; 32]>,
    ring_data_hash: Option<[u8; 32]>,
}

struct DecodedBatch {
    utxos: Vec<WalletUtxo>,
    unknown_asset_ids: BTreeSet<u64>,
    unknown_mints: BTreeSet<Address>,
}

struct PendingEncrypted {
    tx_index: usize,
    slot_index: u32,
    blob: Vec<u8>,
    viewing_pubkey: X25519Pubkey,
    tx_viewing_pubkey: X25519Pubkey,
    salt: [u8; 16],
}

enum SlotWork {
    Immediate {
        tx_index: usize,
        slot_index: u32,
        decoded: DecodedSlot,
    },
    Encrypted(usize),
}

fn decode_batch<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    transactions: &[ShieldedTransaction],
    assets: &AssetRegistry,
) -> Result<DecodedBatch, TransactionError> {
    let address = shielded_keys.address()?;
    if transactions.is_empty() {
        return Ok(DecodedBatch {
            utxos: Vec::new(),
            unknown_asset_ids: BTreeSet::new(),
            unknown_mints: BTreeSet::new(),
        });
    }

    let viewing_pubkeys = shielded_keys.viewing_public_keys();
    let mut owner_hash: Option<[u8; 32]> = None;
    let mut unknown_asset_ids = BTreeSet::new();
    let mut unknown_mints = BTreeSet::new();
    let mut pending_encrypted = Vec::new();
    let mut work = Vec::new();

    for (tx_index, tx) in transactions.iter().enumerate() {
        let owner_cx = OwnerCx {
            owner: address.signing_pubkey,
            assets,
            ring_program_id: None,
            first_nullifier: tx.nullifiers.first().copied(),
        };
        for (position, slot) in tx.output_slots.iter().enumerate() {
            let slot_index =
                u32::try_from(position).map_err(|_| TransactionError::TooManyOutputs)?;
            let Some(output_data) = slot.output_data() else {
                continue;
            };
            match output_data {
                OutputDataEncoding::Plaintext(blob) => {
                    match decode_plaintext_slot(
                        &address,
                        &mut owner_hash,
                        &blob,
                        &owner_cx,
                    ) {
                        Ok(Some(decoded)) => work.push(SlotWork::Immediate {
                            tx_index,
                            slot_index,
                            decoded,
                        }),
                        Ok(None) => {}
                        Err(TransactionError::UnknownAsset(asset_id)) => {
                            unknown_asset_ids.insert(asset_id);
                        }
                        Err(TransactionError::UnknownMint(mint)) => {
                            unknown_mints.insert(mint);
                        }
                        Err(error) => return Err(error),
                    }
                }
                OutputDataEncoding::Encrypted(blob) => {
                    let Some((&scheme_byte, body)) = blob.split_first() else {
                        continue;
                    };
                    let Ok(scheme) = EncryptedScheme::from_byte(scheme_byte) else {
                        continue;
                    };
                    if scheme == EncryptedScheme::Merge {
                        match decode_merge(
                            shielded_keys,
                            &MergeSlot {
                                address: &address,
                                tx,
                                slot,
                                blob: &blob,
                                owner_cx: &owner_cx,
                                ring: true,
                            },
                        ) {
                            Ok(Some(decoded)) => work.push(SlotWork::Immediate {
                                tx_index,
                                slot_index,
                                decoded,
                            }),
                            Ok(None) => {}
                            Err(TransactionError::UnknownAsset(asset_id)) => {
                                unknown_asset_ids.insert(asset_id);
                            }
                            Err(TransactionError::UnknownMint(mint)) => {
                                unknown_mints.insert(mint);
                            }
                            Err(error) => return Err(error),
                        }
                        continue;
                    }
                    if !matches!(
                        scheme,
                        EncryptedScheme::Confidential | EncryptedScheme::RingConfidential
                    ) {
                        continue;
                    }
                    let Ok(viewing_pubkey) = Confidential::embedded_viewing_pk(body) else {
                        continue;
                    };
                    if !viewing_pubkeys.contains(&viewing_pubkey) {
                        continue;
                    }
                    if body.len() < X25519_PUBKEY_LEN {
                        continue;
                    }
                    let (Some(tx_viewing_pubkey), Some(salt)) = (tx.tx_viewing_pk, tx.salt) else {
                        continue;
                    };
                    let idx = pending_encrypted.len();
                    pending_encrypted.push(PendingEncrypted {
                        tx_index,
                        slot_index,
                        blob,
                        viewing_pubkey,
                        tx_viewing_pubkey,
                        salt,
                    });
                    work.push(SlotWork::Encrypted(idx));
                }
                OutputDataEncoding::VerifiablyEncrypted(blob) => {
                    match decode_merge(
                        shielded_keys,
                        &MergeSlot {
                            address: &address,
                            tx,
                            slot,
                            blob: &blob,
                            owner_cx: &owner_cx,
                            ring: false,
                        },
                    ) {
                        Ok(Some(decoded)) => work.push(SlotWork::Immediate {
                            tx_index,
                            slot_index,
                            decoded,
                        }),
                        Ok(None) => {}
                        Err(TransactionError::UnknownAsset(asset_id)) => {
                            unknown_asset_ids.insert(asset_id);
                        }
                        Err(TransactionError::UnknownMint(mint)) => {
                            unknown_mints.insert(mint);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }

    let decrypted_plaintexts: Vec<Option<Vec<u8>>> = if pending_encrypted.is_empty() {
        Vec::new()
    } else {
        let requests: Vec<DecryptRequest<'_>> = pending_encrypted
            .iter()
            .map(|entry| DecryptRequest {
                ciphertext: &entry.blob[1 + X25519_PUBKEY_LEN..],
                viewing_pubkey: entry.viewing_pubkey,
                tx_viewing_pubkey: entry.tx_viewing_pubkey,
                salt: entry.salt,
                slot_index: entry.slot_index,
                label: DecryptLabel::Utxo,
            })
            .collect();
        trial_decrypt_batch(shielded_keys, &requests)?
    };

    let mut found = Vec::with_capacity(work.len());
    for item in work {
        let (tx_index, slot_index, decoded) = match item {
            SlotWork::Immediate {
                tx_index,
                slot_index,
                decoded,
            } => (tx_index, slot_index, decoded),
            SlotWork::Encrypted(idx) => {
                let Some(bytes) = &decrypted_plaintexts[idx] else {
                    continue;
                };
                let entry = &pending_encrypted[idx];
                let tx = &transactions[entry.tx_index];
                let owner_cx = OwnerCx {
                    owner: address.signing_pubkey,
                    assets,
                    ring_program_id: None,
                    first_nullifier: tx.nullifiers.first().copied(),
                };
                let Ok(plaintext) = Confidential::deserialize(bytes) else {
                    continue;
                };
                let utxos = match rebuilt(Confidential::into_utxos(plaintext, &owner_cx)) {
                    Ok(Some(utxos)) => utxos,
                    Ok(None) => continue,
                    Err(TransactionError::UnknownAsset(asset_id)) => {
                        unknown_asset_ids.insert(asset_id);
                        continue;
                    }
                    Err(TransactionError::UnknownMint(mint)) => {
                        unknown_mints.insert(mint);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                (
                    entry.tx_index,
                    entry.slot_index,
                    DecodedSlot {
                        utxos,
                        data_hash: None,
                        ring_data_hash: None,
                    },
                )
            }
        };
        let tx = &transactions[tx_index];
        let slot = &tx.output_slots[slot_index as usize];
        let hash = slot.output_context.hash;
        for utxo in decoded.utxos {
            found.push(WalletUtxo {
                utxo,
                nullifier_pubkey: address.nullifier_pubkey,
                utxo_hash: hash,
                nullifier: [0; 32],
                tx_viewing_key: None,
                data_hash: decoded.data_hash,
                ring_data_hash: decoded.ring_data_hash,
                tree_id: slot.output_context.tree_id,
                leaf_index: slot.output_context.leaf_index,
                latest_tree_id: None,
                slot: tx.slot,
                tx_signature: tx.tx_signature,
                slot_index,
            });
        }
    }

    Ok(DecodedBatch {
        utxos: found,
        unknown_asset_ids,
        unknown_mints,
    })
}

fn decode_plaintext_slot(
    address: &ShieldedAddress,
    owner_hash_cache: &mut Option<[u8; 32]>,
    blob: &[u8],
    owner_cx: &OwnerCx<'_>,
) -> Result<Option<DecodedSlot>, TransactionError> {
    let Some((&scheme_byte, body)) = blob.split_first() else {
        return Ok(None);
    };
    let Ok(scheme) = EncryptedScheme::from_byte(scheme_byte) else {
        return Ok(None);
    };
    match scheme {
        EncryptedScheme::Proofless => {
            let Ok(plaintext) = Proofless::deserialize(body) else {
                return Ok(None);
            };
            let expected_owner_hash = match *owner_hash_cache {
                Some(h) => h,
                None => {
                    let h = address.owner_hash()?;
                    *owner_hash_cache = Some(h);
                    h
                }
            };
            if plaintext.owner != expected_owner_hash {
                return Ok(None);
            }
            let data_hash = plaintext.data_hash;
            let ring_data_hash = plaintext.ring_data_hash;
            Ok(
                rebuilt(Proofless::into_utxos(plaintext, owner_cx))?.map(|utxos| DecodedSlot {
                    utxos,
                    data_hash,
                    ring_data_hash,
                }),
            )
        }
        EncryptedScheme::PlaintextTransfer => {
            let Ok(plaintext) = PlaintextTransfer::deserialize(body) else {
                return Ok(None);
            };
            Ok(
                rebuilt(PlaintextTransfer::into_utxos(plaintext, owner_cx))?.map(|utxos| {
                    DecodedSlot {
                        utxos,
                        data_hash: None,
                        ring_data_hash: None,
                    }
                }),
            )
        }
        _ => Ok(None),
    }
}

/// A merge output publishes its amount and mint encrypted under a key the
/// owner derives from the nullifier secret and the first nullifier, so the
/// owner rebuilds the output from the merge transaction alone. A default merge
/// proof binds that ciphertext, whichever inputs the merger chose; a ring merge
/// (`ring`) publishes it unverified. The cipher is unauthenticated: a merge of
/// another wallet, or a wrong ring merge ciphertext, decrypts to noise, which
/// the plaintext range check or the commitment rejects.
struct MergeSlot<'a> {
    address: &'a ShieldedAddress,
    tx: &'a ShieldedTransaction,
    slot: &'a OutputSlot,
    blob: &'a [u8],
    owner_cx: &'a OwnerCx<'a>,
    ring: bool,
}

fn decode_merge<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    input: &MergeSlot<'_>,
) -> Result<Option<DecodedSlot>, TransactionError> {
    let MergeSlot {
        address,
        tx,
        slot,
        blob,
        owner_cx,
        ring,
    } = *input;
    let Some((&scheme_byte, body)) = blob.split_first() else {
        return Ok(None);
    };
    if EncryptedScheme::from_byte(scheme_byte).ok() != Some(EncryptedScheme::Merge) {
        return Ok(None);
    }
    let Some((ring_data_hash, encrypted)) = split_merge_output_body(body) else {
        return Ok(None);
    };
    // A ring merge leads with its output ring data hash, names its ring program
    // and is published unverified; a slot missing any of these is not a merge
    // output.
    if ring_data_hash.is_some() != ring || tx.ring_program_id.is_some() != ring {
        return Ok(None);
    }
    let Some(&first_nullifier) = tx.nullifiers.first() else {
        return Ok(None);
    };
    let requests = [
        DeriveRequest::MergeOutputKey { first_nullifier },
        DeriveRequest::MergeOutputBlinding { first_nullifier },
    ];
    let derived = shielded_keys.derive(&requests)?;
    let [key, blinding] = <[[u8; 32]; 2]>::try_from(derived).map_err(|derived| {
        TransactionError::IncompleteDerivation {
            got: derived.len(),
            want: requests.len(),
        }
    })?;
    let Ok(plaintext) = MergeOutputPlaintext::decrypt(encrypted, &key) else {
        return Ok(None);
    };
    // Only the mint address enters the commitment. Resolve its registry ID
    // after authentication so unverified ciphertext cannot request backfills.
    let mut utxo = plaintext.into_utxo(
        owner_cx.owner,
        Mint::new(plaintext.mint, 0),
        blinding,
        tx.ring_program_id,
    );
    let context = &slot.output_context;
    let hash = utxo.hash(
        &address.nullifier_pubkey,
        &[0; 32],
        &ring_data_hash.copied().unwrap_or_default(),
        context.tree_id,
    )?;
    if hash != context.hash {
        return Ok(None);
    }
    utxo.asset = owner_cx.assets.mint(&plaintext.mint)?;
    Ok(Some(DecodedSlot {
        utxos: vec![utxo],
        data_hash: None,
        ring_data_hash: ring_data_hash.copied(),
    }))
}

/// A sender-chosen plaintext that rebuilds no note skips its slot, except a registry miss.
fn rebuilt(
    utxos: Result<Vec<Utxo>, TransactionError>,
) -> Result<Option<Vec<Utxo>>, TransactionError> {
    match utxos {
        Ok(utxos) => Ok(Some(utxos)),
        Err(error @ (TransactionError::UnknownAsset(_) | TransactionError::UnknownMint(_))) => {
            Err(error)
        }
        Err(_) => Ok(None),
    }
}

/// Decrypts a batch of slots in one key-holder request. If any sender-chosen
/// `tx_viewing_pk` is low-order (`NonContributoryKey`), falls back per slot so
/// only the invalid slot is skipped while valid slots still open.
fn trial_decrypt_batch<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    requests: &[DecryptRequest<'_>],
) -> Result<Vec<Option<Vec<u8>>>, TransactionError> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    match shielded_keys.decrypt(requests) {
        Ok(plaintexts) => {
            if plaintexts.len() != requests.len() {
                return Err(TransactionError::IncompleteDecryption {
                    got: plaintexts.len(),
                    want: requests.len(),
                });
            }
            Ok(plaintexts.into_iter().map(Some).collect())
        }
        Err(TransactionError::Keypair(KeypairError::NonContributoryKey)) => {
            let mut out = Vec::with_capacity(requests.len());
            for req in requests {
                match shielded_keys.decrypt(std::slice::from_ref(req)) {
                    Ok(mut pts) => {
                        if pts.len() != 1 {
                            return Err(TransactionError::IncompleteDecryption {
                                got: pts.len(),
                                want: 1,
                            });
                        }
                        out.push(pts.pop());
                    }
                    Err(TransactionError::Keypair(KeypairError::NonContributoryKey)) => {
                        out.push(None);
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(out)
        }
        Err(error) => Err(error),
    }
}

fn assign_nullifiers<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    utxos: &mut [WalletUtxo],
) -> Result<(), TransactionError> {
    if utxos.is_empty() {
        return Ok(());
    }
    let requests: Vec<_> = utxos
        .iter()
        .map(|input| DeriveRequest::Nullifier {
            utxo_hash: input.utxo_hash,
            blinding: input.utxo.blinding,
        })
        .collect();
    let nullifiers = shielded_keys.derive(&requests)?;
    if nullifiers.len() != utxos.len() {
        return Err(TransactionError::IncompleteDerivation {
            got: nullifiers.len(),
            want: utxos.len(),
        });
    }
    for (input, nullifier) in utxos.iter_mut().zip(nullifiers) {
        input.nullifier = nullifier;
    }
    Ok(())
}

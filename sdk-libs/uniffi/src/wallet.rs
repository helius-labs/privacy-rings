//! The wallet: its keys, and its reads of the chain and the indexer.

use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
};

use solana_pubkey::Pubkey;
use spr_client::{
    user_registry::{fetch_user_record_optional_checked, resolved_address_from_record},
    ClientError, IndexerPollConfig, IndexerRpcConfig, Proof, ProveRequest, Prover, Rpc, SolanaRpc,
    SprClient, UtxoScan, UtxoScanResult,
};
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::{AssetRegistry, LocalShieldedKeys, SpendableDecryptionResult};
use spr_user_registry_interface::MergeEncryptionScheme;
use zeroize::Zeroizing;

use crate::{
    activity::{self, mint_name, BlockTime},
    error::WalletError,
    transport::{Sender, SprTransport},
    types::{
        ActivityEntry, RegistrationStatus, TokenBalance, UnresolvedAssets, WalletConfig,
        WalletKeys, WalletOverview,
    },
    worker,
};

/// About ten seconds for the indexer to reach the RPC's slot, asked again
/// after a tenth of a second at first: the indexer is a slot or two behind
/// at most times, and a read waits for that, not for a stall.
const INDEXER_CATCH_UP: IndexerPollConfig = IndexerPollConfig {
    num_retries: 7,
    delay_ms: 100,
    max_delay_ms: 4_000,
};

/// The SDK's client takes a prover; this library proves nothing.
struct NoProver;

impl Prover for NoProver {
    fn prove(&self, _: &dyn ProveRequest) -> Result<Proof, ClientError> {
        Err(ClientError::Prover(
            "the bindings read a wallet; they have no prover".into(),
        ))
    }
}

/// What an open wallet holds: its keys, the asset ids and block times its
/// reads learned, and the SDK's client over the application's transport.
struct Wallet {
    owner: Pubkey,
    address: ShieldedAddress,
    keys: LocalShieldedKeys,
    nullifier_key: NullifierKey,
    viewing_key: ViewingKey,
    /// SOL and the mints the pool registered, as far as the reads met them.
    assets: Mutex<AssetRegistry>,
    block_times: Mutex<HashMap<u64, BlockTime>>,
    client: SprClient<SolanaRpc>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn parse_address(address: &str) -> Result<Pubkey, WalletError> {
    address.parse().map_err(|_| WalletError::InvalidAddress {
        address: address.to_string(),
    })
}

/// [`WalletKeys`] with the private keys wiped when dropped, whichever way
/// opening ends.
struct SavedKeys {
    viewing_private: Zeroizing<Vec<u8>>,
    viewing_public: Vec<u8>,
    nullifier_private: Zeroizing<Vec<u8>>,
    nullifier_public: Vec<u8>,
}

impl From<WalletKeys> for SavedKeys {
    fn from(keys: WalletKeys) -> Self {
        Self {
            viewing_private: Zeroizing::new(keys.viewing_private_key),
            viewing_public: keys.viewing_public_key,
            nullifier_private: Zeroizing::new(keys.nullifier_private_key),
            nullifier_public: keys.nullifier_public_key,
        }
    }
}

/// Saved keys that are malformed or do not match their public keys.
fn invalid_keys<E>(_: E) -> WalletError {
    WalletError::InvalidWalletKeys
}

impl Wallet {
    fn open(
        config: WalletConfig,
        solana_pubkey: &str,
        derivation_signature: &[u8],
        transport: Arc<dyn SprTransport>,
    ) -> Result<Self, WalletError> {
        let owner = parse_address(solana_pubkey)?;
        let seed: &[u8; derivation::ED25519_SEED_LEN] = derivation_signature
            .try_into()
            .map_err(|_| WalletError::InvalidDerivationSignature)?;
        let message = derivation::ed25519_derivation_message(&owner.to_bytes());
        if !PublicKey::from_ed25519(&owner.to_bytes()).verify_message(&message, seed) {
            return Err(WalletError::InvalidDerivationSignature);
        }
        let (nullifier_key, viewing_key) = derivation::expand_roles(seed, Curve::Ed25519)
            .map_err(|_| WalletError::InvalidDerivationSignature)?;
        Self::from_keys(config, owner, nullifier_key, viewing_key, transport)
    }

    fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: &str,
        keys: &SavedKeys,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Self, WalletError> {
        let owner = parse_address(solana_pubkey)?;
        let viewing_key = ViewingKey::from_canonical_bytes(
            keys.viewing_private
                .as_slice()
                .try_into()
                .map_err(invalid_keys)?,
        )
        .map_err(invalid_keys)?;
        let nullifier_key = NullifierKey::from_secret(
            keys.nullifier_private
                .as_slice()
                .try_into()
                .map_err(invalid_keys)?,
        );
        if viewing_key.pubkey().as_bytes().as_slice() != keys.viewing_public
            || nullifier_key.pubkey().map_err(invalid_keys)?.as_slice() != keys.nullifier_public
        {
            return Err(WalletError::InvalidWalletKeys);
        }
        Self::from_keys(config, owner, nullifier_key, viewing_key, transport)
    }

    fn from_keys(
        config: WalletConfig,
        owner: Pubkey,
        nullifier_key: NullifierKey,
        viewing_key: ViewingKey,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Self, WalletError> {
        let address = ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(&owner.to_bytes()),
            nullifier_pubkey: nullifier_key.pubkey().map_err(invalid_keys)?,
            viewing_pubkey: viewing_key.pubkey(),
        };
        let keys =
            LocalShieldedKeys::new(address, vec![viewing_key.clone()], nullifier_key.clone())?;
        let sender = Sender(transport);
        let client = SprClient::with_prover(
            sender.solana_rpc(config.rpc_url)?,
            sender.indexer(&config.indexer_url),
            NoProver,
        );
        Ok(Self {
            owner,
            address,
            keys,
            nullifier_key,
            viewing_key,
            assets: Mutex::default(),
            block_times: Mutex::default(),
            client,
        })
    }

    fn export_keys(&self) -> Result<WalletKeys, WalletError> {
        Ok(WalletKeys {
            viewing_private_key: self.viewing_key.secret_bytes().to_vec(),
            viewing_public_key: self.address.viewing_pubkey.as_bytes().to_vec(),
            nullifier_private_key: self.nullifier_key.secret().to_vec(),
            nullifier_public_key: self.address.nullifier_pubkey.to_vec(),
        })
    }

    fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        let Some(record) = fetch_user_record_optional_checked(&self.client, self.owner)? else {
            return Ok(RegistrationStatus::NotRegistered);
        };
        // A record that does not parse is someone else's keys as much as a
        // record that differs: both are a conflict.
        Ok(match resolved_address_from_record(self.owner, &record) {
            Ok(resolved) if resolved.address == self.address => RegistrationStatus::Registered,
            _ => RegistrationStatus::Conflict,
        })
    }

    fn merging_enabled(&self) -> Result<bool, WalletError> {
        Ok(
            fetch_user_record_optional_checked(&self.client, self.owner)?
                .is_some_and(|record| record.merge_encryption != MergeEncryptionScheme::Disabled),
        )
    }

    /// The wallet's notes and history, in SOL and every mint the pool
    /// registered, once the indexer has caught up with the RPC's confirmed
    /// slot: a spend that slot holds, from any client, is read as spent. An
    /// indexer still behind after [`INDEXER_CATCH_UP`] fails with
    /// [`WalletError::IndexerBehind`].
    fn scan(&self) -> Result<UtxoScanResult, WalletError> {
        let indexed = IndexerRpcConfig {
            poll: INDEXER_CATCH_UP,
            require_slot: Some(self.client.get_slot()?),
        };
        let assets = lock(&self.assets).clone();
        let scan = UtxoScan::new(&self.keys, &assets)
            .with_indexer_config(indexed)
            .with_asset_discovery()
            .fetch(&self.client)?;
        *lock(&self.assets) = scan.asset_registry.clone();
        Ok(scan)
    }

    fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        Ok(token_balances(&self.scan()?.spendable))
    }

    fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.entries(&self.scan()?)
    }

    fn overview(&self) -> Result<WalletOverview, WalletError> {
        let scan = self.scan()?;
        Ok(WalletOverview {
            balances: token_balances(&scan.spendable),
            activity: self.entries(&scan)?,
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

    fn entries(&self, scan: &UtxoScanResult) -> Result<Vec<ActivityEntry>, WalletError> {
        let mut entries = activity::entries(&scan.history, &scan.asset_registry)?;
        activity::add_block_times(&mut entries, &self.block_times, self.client.rpc().client());
        Ok(entries)
    }
}

fn token_balances(spendable: &SpendableDecryptionResult) -> Vec<TokenBalance> {
    spendable
        .balances
        .assets
        .iter()
        .map(|balance| TokenBalance {
            mint: mint_name(&balance.mint),
            amount: balance.amount,
            notes: u32::try_from(balance.utxos.len()).unwrap_or(u32::MAX),
        })
        .collect()
}

/// A private wallet for SOL and SPL tokens, read through the application's
/// transport. The Solana key never enters this library: the application's
/// signer signs, once, the message from `derivationMessage`, and the
/// signature seeds the wallet's nullifier and viewing keys, which stay in
/// this process until `discard`.
///
/// It reads: balances, history and what the user registry says of the
/// account. It builds no transaction and proves nothing.
///
/// The wallet keeps no chain state between calls: every read asks the
/// indexer for the wallet's transactions and decrypts them again.
///
/// A call that reads or exports keys is `async` and runs on a thread of the
/// library's own; calls run side by side. A call cannot be cancelled:
/// cancelling the Swift task or the Kotlin coroutine that awaits it stops
/// the wait, never the read.
#[derive(uniffi::Object)]
pub struct SprWallet {
    open: Arc<Open>,
    /// Public, and the same for as long as the wallet is open.
    shielded_address: String,
}

/// The wallet while it is open, and the calls using it.
struct Open {
    /// `None` once `discard` was called.
    wallet: Mutex<Option<Arc<Wallet>>>,
    running: Mutex<usize>,
    /// Signalled when the last running call ends.
    idle: Condvar,
}

/// A running call's hold on the wallet.
struct Call {
    wallet: Option<Arc<Wallet>>,
    open: Arc<Open>,
}

impl Open {
    /// The wallet for one call, counted as running until the [`Call`] drops;
    /// [`WalletError::WalletClosed`] after `discard`, without waiting for it.
    fn call(self: &Arc<Self>) -> Result<Call, WalletError> {
        let wallet = lock(&self.wallet);
        let wallet = wallet.as_ref().ok_or(WalletError::WalletClosed)?;
        // Counted under the wallet's lock: `discard` then sees every call
        // that got the wallet.
        *lock(&self.running) += 1;
        Ok(Call {
            wallet: Some(Arc::clone(wallet)),
            open: Arc::clone(self),
        })
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        // The keys go before `discard` is told the call has ended.
        self.wallet.take();
        let mut running = lock(&self.open.running);
        *running -= 1;
        if *running == 0 {
            self.open.idle.notify_all();
        }
    }
}

impl SprWallet {
    fn opened(wallet: Wallet) -> Arc<Self> {
        Arc::new(Self {
            shielded_address: wallet.address.to_string(),
            open: Arc::new(Open {
                wallet: Mutex::new(Some(Arc::new(wallet))),
                running: Mutex::new(0),
                idle: Condvar::new(),
            }),
        })
    }

    async fn read<T, F>(&self, call: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&Wallet) -> Result<T, WalletError> + Send + 'static,
    {
        let running = self.open.call()?;
        worker::run(move || {
            let wallet = running.wallet.as_deref().ok_or(WalletError::WalletClosed)?;
            call(wallet)
        })
        .await
    }
}

#[uniffi::export]
impl SprWallet {
    /// Open the wallet of `solana_pubkey` from its Ed25519 signature over
    /// `derivationMessage(solana_pubkey)`. Every request of the wallet goes
    /// through `transport`. Opening sends none.
    #[uniffi::constructor]
    pub async fn open(
        config: WalletConfig,
        solana_pubkey: String,
        derivation_signature: Vec<u8>,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        let signature = Zeroizing::new(derivation_signature);
        worker::run(move || Wallet::open(config, &solana_pubkey, &signature, transport))
            .await
            .map(Self::opened)
    }

    /// Open the wallet of `solana_pubkey` from keys `exportKeys` returned,
    /// without a derivation signature. Keys saved for another account open a
    /// wallet that reads nothing: they are not tied to `solana_pubkey` here.
    #[uniffi::constructor]
    pub async fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: String,
        keys: WalletKeys,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        let keys = SavedKeys::from(keys);
        worker::run(move || Wallet::open_with_keys(config, &solana_pubkey, &keys, transport))
            .await
            .map(Self::opened)
    }

    /// Close the wallet. From this call on every other call fails with
    /// `WalletError.WalletClosed`; the calls already running finish and
    /// answer, and `discard` returns once they have, with the wallet and its
    /// keys dropped.
    ///
    /// Not named `close`: a generated Kotlin object already has one, which
    /// frees its handle.
    pub async fn discard(&self) {
        // Taken here, not on the thread below: the keys go with the last
        // running call even if that thread cannot be started.
        let wallet = lock(&self.open.wallet).take();
        let open = Arc::clone(&self.open);
        let _ = worker::run(move || {
            let mut running = lock(&open.running);
            while *running > 0 {
                running = open
                    .idle
                    .wait(running)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            drop(wallet);
            Ok(())
        })
        .await;
    }

    /// This wallet's shielded address, base58: what a sender needs to pay it
    /// privately once the user registry publishes it.
    pub fn shielded_address(&self) -> String {
        self.shielded_address.clone()
    }

    /// The keys `openWithKeys` opens this wallet from. Store them as a
    /// secret and never log them.
    pub async fn export_keys(&self) -> Result<WalletKeys, WalletError> {
        self.read(Wallet::export_keys).await
    }

    /// Whether the user registry publishes this wallet's shielded address.
    /// Others can only send to a registered wallet.
    pub async fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        self.read(Wallet::registration_status).await
    }

    /// Whether this account's user record lets merges of its notes run,
    /// whoever's keys the record holds. `false` before registration.
    pub async fn merging_enabled(&self) -> Result<bool, WalletError> {
        self.read(Wallet::merging_enabled).await
    }

    /// Spendable private balances, read from the indexer now: one per asset
    /// held, in SOL and every mint the shielded pool registered. Notes in
    /// assets that could not be resolved are left out; `overview` names them.
    pub async fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        self.read(Wallet::balances).await
    }

    /// Transaction history, read from the indexer now, newest first: one
    /// entry per asset each transaction moved. Block times come from the RPC
    /// for the newest 32 slots without one per read; an unavailable time
    /// stays `None` and never fails the read.
    pub async fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.read(Wallet::activity).await
    }

    /// `balances` and `activity` from one read of the indexer, and the
    /// assets of notes that could be included in neither.
    pub async fn overview(&self) -> Result<WalletOverview, WalletError> {
        self.read(Wallet::overview).await
    }
}

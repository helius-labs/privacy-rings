//! The wallet: its keys, and its reads of the chain and the indexer.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use solana_address::Address;
use spr_api::{ApiError, BlockingHttpClient, HttpRequest, HttpResponse};
use spr_client::{
    prover::tee::{SignedTeePolicy, TeeNetwork},
    user_registry::{fetch_user_record_optional_checked, resolved_address_from_record},
    ClientError, IndexerPollConfig, IndexerRpcConfig, ProverClient, Rpc, SolanaRpc, SprClient,
    UtxoScan, UtxoScanResult,
};
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::{
    AssetRegistry, LocalShieldedKeys, SpendableDecryptionResult, TransactionError,
};
use spr_user_registry_interface::MergeEncryptionScheme;
use zeroize::Zeroizing;

use crate::{
    activity::{self, mint_name},
    error::WalletError,
    transport::{Sender, SprTransport},
    types::{
        parse_address, ActivityEntry, ProverAttestation, ProverConfig, ProverNetwork,
        RegistrationStatus, RegistrationTransaction, TokenBalance, TransferRecipient,
        UnresolvedAssets, UnsignedTransaction, WalletConfig, WalletKeys, WalletOverview,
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

/// The SDK's client takes a prover client; a wallet opened without one proves
/// nothing and fails before sending any request.
#[derive(Debug)]
struct NoProverHttp;

impl BlockingHttpClient for NoProverHttp {
    fn send(&self, _: HttpRequest) -> Result<HttpResponse, ApiError> {
        Err(ApiError::HttpClient(
            "the wallet was opened without a prover".into(),
        ))
    }
}

/// What an open wallet holds: its keys, the SDK's client over the
/// application's transport, and the asset registry its reads learned.
pub(crate) struct Wallet {
    pub(crate) owner: Address,
    pub(crate) address: ShieldedAddress,
    pub(crate) keys: LocalShieldedKeys,
    pub(crate) nullifier_key: NullifierKey,
    viewing_key: ViewingKey,
    pub(crate) client: SprClient<SolanaRpc>,
    /// Where spends are proved, and the transport to reach it by: `None` for
    /// a wallet opened without a prover.
    prover: Option<(ProverConfig, Sender)>,
    /// The registry the last read decrypted with, the mints it discovered
    /// included: the next read starts from it, as the SDK's scan asks, and
    /// lists the pool's registrations only for an asset it does not name.
    assets: Mutex<AssetRegistry>,
}

/// The prover of `config`, reached through the application's transport. Its
/// every call, health and key checks included, goes only to a prover that
/// attests to the network's signed policy, encrypted to the key its quote
/// binds.
fn prover_client(config: &ProverConfig, sender: &Sender) -> ProverClient {
    let network = match config.network {
        ProverNetwork::Mainnet => TeeNetwork::Mainnet,
        ProverNetwork::Devnet => TeeNetwork::Devnet,
    };
    ProverClient::with_client(config.url.clone(), sender.clone())
        .with_tee(SignedTeePolicy::for_network(network))
}

/// `client` with the priority fee the application set for its spends.
fn with_priority_fee(client: SprClient<SolanaRpc>, lamports: Option<u64>) -> SprClient<SolanaRpc> {
    match lamports {
        Some(lamports) => client.with_priority_fee(lamports),
        None => client,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
    pub(crate) fn open(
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
        owner: Address,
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
        let rpc = sender.solana_rpc(config.rpc_url)?;
        let indexer = sender.indexer(&config.indexer_url);
        let client = match &config.prover {
            Some(config) => SprClient::new(rpc, indexer, prover_client(config, &sender)),
            None => SprClient::new(
                rpc,
                indexer,
                ProverClient::with_client("https://prover.invalid".into(), NoProverHttp),
            ),
        };
        Ok(Self {
            owner,
            address,
            keys,
            nullifier_key,
            viewing_key,
            client: with_priority_fee(client, config.priority_fee_lamports),
            prover: config.prover.map(|config| (config, sender)),
            assets: Mutex::default(),
        })
    }

    /// The same wallet, proving through `prover`: for a test that builds a
    /// spend against a mock loopback prover transport without a live attested
    /// server.
    #[cfg(test)]
    pub(crate) fn proving_with(
        mut self,
        config: WalletConfig,
        transport: Arc<dyn SprTransport>,
        prover: ProverClient,
    ) -> Result<Self, WalletError> {
        let sender = Sender(transport);
        let rpc = sender.solana_rpc(config.rpc_url)?;
        let indexer = sender.indexer(&config.indexer_url);
        self.client = with_priority_fee(
            SprClient::new(rpc, indexer, prover),
            config.priority_fee_lamports,
        );
        let server = ProverConfig {
            url: String::new(),
            network: ProverNetwork::Mainnet,
        };
        self.prover = Some((server, sender));
        Ok(self)
    }

    /// Whether the wallet was opened with a prover to prove its spends by.
    pub(crate) fn can_prove(&self) -> bool {
        self.prover.is_some()
    }

    /// A client of the wallet's prover, for an attestation on request. The
    /// spends' own lives in the SDK's client.
    pub(crate) fn prover(&self) -> Option<ProverClient> {
        self.prover
            .as_ref()
            .map(|(config, sender)| prover_client(config, sender))
    }

    pub(crate) fn export_keys(&self) -> Result<WalletKeys, WalletError> {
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

    /// The wallet's UTXOs and history, in SOL and every mint the pool
    /// registered: the SDK's scan, once the indexer has caught up with the
    /// RPC's confirmed slot, so a spend that slot holds, from any client, is
    /// read as spent. An indexer still behind after [`INDEXER_CATCH_UP`]
    /// fails with [`WalletError::IndexerBehind`].
    pub(crate) fn scan(&self) -> Result<UtxoScanResult, WalletError> {
        let indexed = IndexerRpcConfig {
            poll: INDEXER_CATCH_UP,
            require_slot: Some(self.client.get_slot()?),
        };
        let assets = lock(&self.assets).clone();
        let scan = UtxoScan::new(&self.keys, &assets)
            .with_indexer_config(indexed)
            .with_asset_discovery()
            .fetch(&self.client);
        // A registry the pool's registrations no longer agree with, as after
        // a registration read from a block that was then dropped, is not
        // kept: the read fails, and the next one lists them afresh.
        if matches!(
            scan,
            Err(ClientError::InvalidSplAssetRegistry { .. }
                | ClientError::Transaction(
                    TransactionError::DuplicateAssetId(_) | TransactionError::DuplicateMint(_)
                ))
        ) {
            *lock(&self.assets) = AssetRegistry::default();
        }
        let scan = scan?;
        *lock(&self.assets) = scan.asset_registry.clone();
        Ok(scan)
    }

    fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        Ok(token_balances(&self.scan()?.spendable))
    }

    fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        let scan = self.scan()?;
        activity::entries(&scan.history, &scan.asset_registry)
    }

    fn overview(&self) -> Result<WalletOverview, WalletError> {
        let scan = self.scan()?;
        Ok(WalletOverview {
            balances: token_balances(&scan.spendable),
            activity: activity::entries(&scan.history, &scan.asset_registry)?,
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
}

fn token_balances(spendable: &SpendableDecryptionResult) -> Vec<TokenBalance> {
    spendable
        .balances
        .assets
        .iter()
        .map(|balance| TokenBalance {
            mint: mint_name(&balance.mint),
            amount: balance.amount,
            utxos: u32::try_from(balance.utxos.len()).unwrap_or(u32::MAX),
        })
        .collect()
}

/// A private wallet for SOL and SPL tokens, read through the application's
/// transport. The Solana key never enters this library: the application's
/// signer signs, once, the message from `derivationMessage`, and the
/// signature seeds the wallet's nullifier and viewing keys, which stay in
/// this process until `discard`.
///
/// It reads balances, history and what the user registry says of the
/// account, and it builds the account's registration, private transfers and
/// withdrawals, unsigned. It holds no Solana key, and a spend is proved by
/// the prover it was opened with.
///
/// Every read is the SDK's scan of the wallet's whole history. Between
/// reads the wallet keeps the asset registry the last one decrypted with,
/// and nothing else of the chain.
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

    /// Whether this account's user record lets merges of its UTXOs run,
    /// whoever's keys the record holds. `false` before registration.
    pub async fn merging_enabled(&self) -> Result<bool, WalletError> {
        self.read(Wallet::merging_enabled).await
    }

    /// Spendable private balances, read from the indexer now: one per asset
    /// held, in SOL and every mint the shielded pool registered. UTXOs in
    /// assets that could not be resolved are left out; `overview` names them.
    pub async fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        self.read(Wallet::balances).await
    }

    /// Transaction history, read from the indexer now, newest first: one
    /// entry per asset each transaction moved. An entry has its slot and no
    /// time: the application asks the RPC for the times it shows.
    pub async fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.read(Wallet::activity).await
    }

    /// `balances` and `activity` from one read of the indexer, and the assets
    /// of UTXOs that could be included in neither.
    pub async fn overview(&self) -> Result<WalletOverview, WalletError> {
        self.read(Wallet::overview).await
    }

    /// The registration step still missing, as a transaction `fee_payer`
    /// pays for: the registry record, with its rent, then the record's
    /// opt-in to merges. `None` when both are on chain. The wallet's account
    /// signs each beside the fee payer. A record that holds other keys fails
    /// with `WalletError.RegistrationConflict`.
    pub async fn registration_step(
        &self,
        fee_payer: String,
    ) -> Result<Option<RegistrationTransaction>, WalletError> {
        self.read(move |wallet| wallet.registration_step(&fee_payer))
            .await
    }

    /// A private transfer of `amount` of `mint`, SOL when `None`, in base
    /// units. Reads the wallet, picks the UTXOs, and has the prover prove
    /// it: seconds. `fee_payer` pays the fee and the pool's charge; the
    /// wallet's account signs beside it.
    pub async fn transfer(
        &self,
        fee_payer: String,
        recipient: TransferRecipient,
        mint: Option<String>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        self.read(move |wallet| wallet.transfer(&fee_payer, &recipient, mint.as_deref(), amount))
            .await
    }

    /// A withdrawal of `amount` of `mint`, SOL when `None`, to the public
    /// account `recipient`, read and proved as a transfer is. A token names
    /// its `token_program` and goes to the recipient's associated token
    /// account. That account must exist, and the wallet neither creates it
    /// nor checks for it: the pool refuses the transaction if it is missing.
    /// Destination, asset and amount are public.
    pub async fn withdraw(
        &self,
        fee_payer: String,
        recipient: String,
        mint: Option<String>,
        token_program: Option<String>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        self.read(move |wallet| {
            wallet.withdraw(
                &fee_payer,
                &recipient,
                mint.as_deref(),
                token_program.as_deref(),
                amount,
            )
        })
        .await
    }

    /// The view tags, base58, of the outputs the pool's transactions in
    /// `signature` made: with the transaction itself, they say who a
    /// transfer was with.
    pub async fn output_view_tags(&self, signature: String) -> Result<Vec<String>, WalletError> {
        self.read(move |wallet| wallet.output_view_tags(&signature))
            .await
    }

    /// Have the prover attest now, as a spend does before it sends the
    /// prover anything. Fails when the wallet has no prover, or when the
    /// prover does not attest to the network's signed policy.
    pub async fn attest_prover(&self) -> Result<ProverAttestation, WalletError> {
        self.read(Wallet::attest_prover).await
    }
}

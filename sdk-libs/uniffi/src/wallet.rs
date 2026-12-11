//! The wallet: its keys, and its reads of the chain and the indexer.

use std::{
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError},
    thread,
    time::{Duration, Instant},
};

use solana_pubkey::Pubkey;
use spr_client::{
    prover::tee::{SignedTeePolicy, TeeNetwork},
    user_registry::{fetch_user_record_optional_checked, resolved_address_from_record},
    ClientError, IndexerPollConfig, IndexerRpcConfig, Proof, ProveRequest, Prover, ProverClient,
    Rpc, SolanaRpc, SprClient, UtxoScanResult,
};
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::{LocalShieldedKeys, SpendableDecryptionResult};
use spr_user_registry_interface::MergeEncryptionScheme;
use zeroize::Zeroizing;

use crate::{
    activity::{self, mint_name},
    error::WalletError,
    ledger::{Asked, Ledger, ReadOutcome},
    transport::{Sender, SprTransport},
    types::{
        ActivityEntry, DepositRequest, PoolInstruction, ProverAttestation, ProverConfig,
        ProverNetwork, ReadFrom, ReadTiming, RegistrationStatus, RegistrationTransaction,
        TokenBalance, TransferRecipient, UnresolvedAssets, UnsignedTransaction, WalletConfig,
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

/// A landed slot the application reports is believed only this far past the
/// RPC's own: about a minute of slots. A slot further out is not one the
/// indexer will reach in a read's wait, and would fail every read.
const LANDED_SLOT_REACH: u64 = 150;

/// The SDK's client takes a prover; a wallet opened without one proves
/// nothing.
struct NoProver;

impl Prover for NoProver {
    fn prove(&self, _: &dyn ProveRequest) -> Result<Proof, ClientError> {
        Err(ClientError::Prover(
            "the wallet was opened without a prover".into(),
        ))
    }
}

/// What an open wallet holds: its keys, and the SDK's client over the
/// application's transport. Nothing of the chain but which one it is: what a
/// read learned goes back to the application, which gives it to the next
/// read.
pub(crate) struct Wallet {
    pub(crate) owner: Pubkey,
    pub(crate) address: ShieldedAddress,
    pub(crate) keys: LocalShieldedKeys,
    pub(crate) nullifier_key: NullifierKey,
    viewing_key: ViewingKey,
    pub(crate) client: SprClient<SolanaRpc>,
    /// Where spends are proved, and the transport to reach it by: `None` for
    /// a wallet opened without a prover.
    prover: Option<(ProverConfig, Sender)>,
    /// The genesis hash of the cluster the RPC is of, once a read asked for
    /// it: the endpoints do not change while the wallet is open.
    cluster: OnceLock<[u8; 32]>,
}

/// One read of the wallet: what the SDK's scan returns, the ledger the next
/// read starts from, and where the time went.
pub(crate) struct Read {
    pub(crate) scan: UtxoScanResult,
    ledger: Ledger,
    /// The cluster it was read on, when the read had a state to check or
    /// has one to write.
    cluster: Option<[u8; 32]>,
    /// The newest tree the indexer said outputs go to, as the read's last
    /// page named it.
    output_tree_id: Option<u16>,
    /// Whether it started from the application's state.
    resumed: bool,
    started: Instant,
    /// The RPC's answer to what slot it is at, and to which cluster it is of
    /// when the wallet had not asked yet.
    slot: Duration,
    asked: Asked,
}

fn millis(time: Duration) -> u32 {
    u32::try_from(time.as_millis()).unwrap_or(u32::MAX)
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
        .with_signed_tee(SignedTeePolicy::for_network(network))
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
        let rpc = sender.solana_rpc(config.rpc_url)?;
        let indexer = sender.indexer(&config.indexer_url);
        let client = match &config.prover {
            Some(config) => SprClient::new(rpc, indexer, prover_client(config, &sender)),
            None => SprClient::with_prover(rpc, indexer, NoProver),
        };
        Ok(Self {
            owner,
            address,
            keys,
            nullifier_key,
            viewing_key,
            client,
            prover: config.prover.map(|config| (config, sender)),
            cluster: OnceLock::new(),
        })
    }

    /// The RPC's slot and, when `named`, the genesis hash of its cluster.
    /// The hash is asked for once while the wallet is open, beside the slot
    /// and not after it.
    fn slot_and_cluster(&self, named: bool) -> Result<(u64, Option<[u8; 32]>), WalletError> {
        let known = self.cluster.get().copied();
        if !named || known.is_some() {
            return Ok((self.client.get_slot()?, known.filter(|_| named)));
        }
        let (slot, cluster) = thread::scope(|scope| {
            let cluster = scope.spawn(|| self.client.rpc().genesis_hash());
            let slot = self.client.get_slot();
            (slot, cluster.join())
        });
        // An RPC that answers neither says why in the slot's failure: the
        // SDK's genesis hash request keeps no reason.
        let slot = slot?;
        let cluster = cluster.map_err(|_| WalletError::Client {
            reason: "the genesis hash request did not end".to_string(),
        })??;
        Ok((slot, Some(*self.cluster.get_or_init(|| cluster))))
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
    /// registered, read from `from` and from what the indexer has above it,
    /// once the indexer has caught up with the RPC's confirmed slot: a spend
    /// that slot holds, from any client, is read as spent. An indexer still
    /// behind after [`INDEXER_CATCH_UP`] fails with
    /// [`WalletError::IndexerBehind`].
    ///
    /// `kept` says the caller returns the read's state to the application.
    /// Such a read, and one given a state, asks which cluster the RPC is of:
    /// a state is of one cluster.
    pub(crate) fn scan(&self, from: &ReadFrom, kept: bool) -> Result<Read, WalletError> {
        let started = Instant::now();
        let (rpc_slot, cluster) = self.slot_and_cluster(kept || from.state.is_some())?;
        let slot_time = started.elapsed();
        // A transaction of the application's that landed above the RPC's
        // slot is waited for too: read without it, its notes look unspent.
        let landed = from.landed_slot.unwrap_or(0);
        let slot = if landed > rpc_slot && landed - rpc_slot <= LANDED_SLOT_REACH {
            landed
        } else {
            rpc_slot
        };
        let indexed = IndexerRpcConfig {
            poll: INDEXER_CATCH_UP,
            require_slot: None,
        };
        // State that is not this wallet's on this cluster is no state: the
        // whole history is read, which is always right.
        let known = from
            .state
            .as_deref()
            .zip(cluster.as_ref())
            .and_then(|(state, cluster)| Ledger::import(state, &self.address, cluster));
        let resumed = known.is_some();
        let ReadOutcome {
            scan,
            ledger,
            asked,
            output_tree_id,
        } = known
            .unwrap_or_default()
            .read(&self.keys, &self.client, indexed, slot)?;
        Ok(Read {
            scan,
            ledger,
            cluster,
            output_tree_id,
            resumed,
            started,
            slot: slot_time,
            asked,
        })
    }

    fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        let read = self.scan(&ReadFrom::default(), false)?;
        Ok(token_balances(&read.scan.spendable))
    }

    fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        let read = self.scan(&ReadFrom::default(), false)?;
        activity::entries(&read.scan.history, &read.scan.asset_registry)
    }

    fn overview(&self, from: &ReadFrom) -> Result<WalletOverview, WalletError> {
        let read = self.scan(from, true)?;
        let scan = &read.scan;
        let balances = token_balances(&scan.spendable);
        let activity = activity::entries(&scan.history, &scan.asset_registry)?;
        let unresolved_assets = UnresolvedAssets {
            asset_ids: scan.history.unknown_asset_ids.iter().copied().collect(),
            mints: scan
                .history
                .unknown_mints
                .iter()
                .map(ToString::to_string)
                .collect(),
        };
        // A read that is kept asked which cluster it is of.
        let cluster = read.cluster.ok_or_else(|| WalletError::Client {
            reason: "a read without its cluster".to_string(),
        })?;
        let state = read.ledger.export(&self.address, &cluster);
        let total = read.started.elapsed();
        Ok(WalletOverview {
            balances,
            activity,
            unresolved_assets,
            state,
            transactions: u32::try_from(read.ledger.len()).unwrap_or(u32::MAX),
            // A read that ended well is complete through a slot.
            through: read.ledger.through().unwrap_or(0),
            output_tree_id: read.output_tree_id,
            resumed: read.resumed,
            timing: ReadTiming {
                slot_ms: millis(read.slot),
                indexer_ms: millis(read.asked.time),
                indexer_requests: read.asked.requests,
                registry_ms: millis(read.asked.registry),
                local_ms: millis(
                    total.saturating_sub(read.slot + read.asked.time + read.asked.registry),
                ),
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
/// It reads balances, history and what the user registry says of the
/// account, and it builds the account's transactions, unsigned. It holds no
/// Solana key, and a spend is proved by the prover it was opened with.
///
/// The wallet keeps nothing of the chain between calls. `overview` returns
/// what it read as bytes for the application to store, and a read given them
/// back asks the indexer only for what came after: the application owns that
/// state, as it owns the keys. A read given none reads the whole history.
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
    /// entry per asset each transaction moved. An entry has its slot and no
    /// time: the application asks the RPC for the times it shows.
    pub async fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.read(Wallet::activity).await
    }

    /// `balances` and `activity` from one read of the indexer, the assets of
    /// notes that could be included in neither, and the state to store and
    /// give the next read as `from.state`: that read then asks only for what
    /// came after this one. `balances` and `activity` take no state and read
    /// the whole history each time.
    pub async fn overview(&self, from: ReadFrom) -> Result<WalletOverview, WalletError> {
        self.read(move |wallet| wallet.overview(&from)).await
    }

    /// The registration step still missing, as a transaction `fee_payer`
    /// pays for: the registry record, with its rent, then the record's
    /// opt-in to merges. `None` when both are on chain. The wallet's account
    /// signs each beside the fee payer.
    pub async fn registration_step(
        &self,
        fee_payer: String,
    ) -> Result<Option<RegistrationTransaction>, WalletError> {
        self.read(move |wallet| wallet.registration_step(&fee_payer))
            .await
    }

    /// Whether the shielded pool has registered `mint`. A deposit of a mint
    /// it has not sets `createInterface`.
    pub async fn asset_registered(&self, mint: String) -> Result<bool, WalletError> {
        self.read(move |wallet| wallet.asset_registered(&mint))
            .await
    }

    /// A deposit of public funds into this wallet's private balance: of
    /// `depositor`'s, or of the wallet's own account when `None`. One
    /// transaction for all of `deposits`, which `fee_payer` pays for and the
    /// depositor signs. Source, assets and amounts are public.
    ///
    /// `tree_id` is the tree the notes are appended to: give
    /// `WalletOverview.outputTreeId` of the last read. `None` is the pool's
    /// first tree, which the pool refuses once it has paused it.
    #[uniffi::method(default(tree_id = None))]
    pub async fn deposit(
        &self,
        fee_payer: String,
        depositor: Option<String>,
        deposits: Vec<DepositRequest>,
        tree_id: Option<u16>,
    ) -> Result<UnsignedTransaction, WalletError> {
        self.read(move |wallet| {
            wallet.deposit(&fee_payer, depositor.as_deref(), &deposits, tree_id)
        })
        .await
    }

    /// The pool's `deposit` of one asset from `depositor` into this wallet's
    /// private balance, as an instruction for a transaction the caller
    /// builds: a depositor that cannot sign one itself, as a multisig.
    /// `tree_id` is as `deposit` takes it.
    #[uniffi::method(default(tree_id = None))]
    pub async fn deposit_instruction(
        &self,
        depositor: String,
        deposit: DepositRequest,
        tree_id: Option<u16>,
    ) -> Result<PoolInstruction, WalletError> {
        self.read(move |wallet| wallet.deposit_instruction(&depositor, &deposit, tree_id))
            .await
    }

    /// A private transfer of `amount` of `mint`, SOL when `None`, in base
    /// units. Reads the wallet from `from`, as `overview` does, picks the
    /// notes, and has the prover prove it: seconds. `fee_payer` pays the fee
    /// and the pool's charge; the wallet's account signs beside it.
    pub async fn transfer(
        &self,
        from: ReadFrom,
        fee_payer: String,
        recipient: TransferRecipient,
        mint: Option<String>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        self.read(move |wallet| {
            wallet.transfer(&from, &fee_payer, &recipient, mint.as_deref(), amount)
        })
        .await
    }

    /// A withdrawal of `amount` of `mint`, SOL when `None`, to the public
    /// account `recipient`, read from `from` as a transfer is. A token names
    /// its `token_program` and goes to the recipient's associated token
    /// account, created first when missing at `fee_payer`'s cost.
    /// Destination, asset and amount are public.
    pub async fn withdraw(
        &self,
        from: ReadFrom,
        fee_payer: String,
        recipient: String,
        mint: Option<String>,
        token_program: Option<String>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        self.read(move |wallet| {
            wallet.withdraw(
                &from,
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

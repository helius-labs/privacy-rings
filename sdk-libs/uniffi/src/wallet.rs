//! The wallet as Swift and Kotlin hold it: `spr-wallet`'s, with every call on
//! a thread of the library's own.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

use spr_wallet::Wallet;

use crate::{
    error::WalletError,
    transport::{self, SprTransport},
    types::{
        ActivityEntry, CacheTarget, Operation, Output, OutputOpening, RegistrationStatus,
        SpendableUtxo, TokenBalance, TransactionLookup, TransactionSignature, WalletConfig,
        WalletKeys, WalletOverview,
    },
    worker,
};

/// A proved, unsigned transaction and the UTXOs it reserves. Sign
/// `message` with every account in `signers` and hand the signatures to
/// `submit`, or send the transaction yourself and `confirm` it.
#[derive(uniffi::Object)]
pub struct PreparedTransaction(spr_wallet::PreparedTransaction);

impl PreparedTransaction {
    fn new(pending: spr_wallet::PreparedTransaction) -> Arc<Self> {
        Arc::new(Self(pending))
    }
}

#[uniffi::export]
impl PreparedTransaction {
    /// What it does, with what it moves and to whom.
    pub fn operation(&self) -> Operation {
        self.0.operation()
    }

    /// The base58 account that pays the network fee: the first signer.
    pub fn fee_payer(&self) -> String {
        self.0.fee_payer()
    }

    /// The last block height at which the message can still land. Past it,
    /// `refresh` gives it a new blockhash without a new proof.
    pub fn last_valid_block_height(&self) -> u64 {
        self.0.last_valid_block_height()
    }

    /// The serialized Solana message every signer signs with Ed25519.
    pub fn message(&self) -> Vec<u8> {
        self.0.message()
    }

    /// Total priority fee in lamports, added to the base transaction fee.
    pub fn priority_fee_lamports(&self) -> u64 {
        self.0.priority_fee_lamports()
    }

    /// Base58 public keys that must sign, in signature order.
    pub fn signers(&self) -> Vec<String> {
        self.0.signers()
    }

    /// Predicted output of a cache-targeted merge; persist with the transaction.
    pub fn cached_output(&self) -> Option<Arc<CachedOutput>> {
        self.0.cached_output().map(CachedOutput).map(Arc::new)
    }

    /// Output slots of a spend, in proof order, including padding. Empty
    /// unless this is a spend. Do not log them.
    pub fn outputs(&self) -> Vec<OutputOpening> {
        self.0.outputs()
    }

    /// The transaction with `signatures` in their signers' slots: the bytes
    /// an RPC or a sponsor takes, for an application that sends it itself.
    ///
    /// A signer without a signature keeps an empty slot for whoever signs
    /// next, as a sponsor does. Fails on a signature of an account that does
    /// not sign the message, and on one that does not verify.
    pub fn signed_transaction(
        &self,
        signatures: Vec<TransactionSignature>,
    ) -> Result<Vec<u8>, WalletError> {
        self.0.signed_transaction(signatures)
    }
}

/// The output a cache-targeted merge will make, spendable before it lands.
#[derive(uniffi::Object)]
pub struct CachedOutput(spr_wallet::CachedOutput);

impl CachedOutput {
    /// The wallet's outputs behind the binding's handles.
    fn unwrapped(outputs: &[Arc<Self>]) -> Vec<spr_wallet::CachedOutput> {
        outputs.iter().map(|output| output.0.clone()).collect()
    }
}

#[uniffi::export]
impl CachedOutput {
    pub fn target(&self) -> CacheTarget {
        self.0.target()
    }

    pub fn amount(&self) -> u64 {
        self.0.amount()
    }

    pub fn commitment(&self) -> Vec<u8> {
        self.0.commitment()
    }

    pub fn mint(&self) -> Option<String> {
        self.0.mint()
    }
}

/// The wallet while it is open.
struct Open {
    /// Set by `discard` before it waits for the running calls.
    closed: AtomicBool,
    /// `None` once `discard` has dropped the wallet and its keys.
    wallet: RwLock<Option<Wallet>>,
}

// A call that panicked left the wallet whole: its state is behind locks of
// its own, each released in a consistent state. The lock is taken regardless.
impl Open {
    fn read(&self) -> RwLockReadGuard<'_, Option<Wallet>> {
        self.wallet.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Option<Wallet>> {
        self.wallet.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A private wallet for SOL and SPL tokens, read through the application's
/// transport.
///
/// The Solana key never enters this library: the application's signer signs,
/// once, the message from `derivationMessage`, and the signature seeds the
/// wallet's nullifier and viewing keys, which stay in this process until
/// `discard`.
///
/// Every `prepare` call returns a proved, unsigned [`PreparedTransaction`];
/// the wallet signs nothing, and a spend is proved by the prover it was
/// opened with.
///
/// Every call but `shieldedAddress` is `async` and runs on a thread of the
/// library's own. A call that prepares a spend or a merge selects UTXOs and
/// runs alone; the others run side by side. A call cannot be cancelled:
/// cancelling the Swift task or the Kotlin coroutine that awaits it stops
/// the wait, never the call.
#[derive(uniffi::Object)]
pub struct SprWallet {
    open: Arc<Open>,
    /// Public, and the same for as long as the wallet is open.
    shielded_address: String,
}

impl SprWallet {
    fn opened(wallet: Wallet) -> Arc<Self> {
        Arc::new(Self {
            shielded_address: wallet.shielded_address(),
            open: Arc::new(Open {
                closed: AtomicBool::new(false),
                wallet: RwLock::new(Some(wallet)),
            }),
        })
    }

    fn refuse_closed(&self) -> Result<Arc<Open>, WalletError> {
        if self.open.closed.load(Ordering::Acquire) {
            return Err(WalletError::WalletClosed);
        }
        Ok(Arc::clone(&self.open))
    }

    /// A call that shares the wallet with other calls.
    async fn shared<T, F>(&self, call: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&Wallet) -> Result<T, WalletError> + Send + 'static,
    {
        let open = self.refuse_closed()?;
        worker::run(move || call(open.read().as_ref().ok_or(WalletError::WalletClosed)?)).await
    }

    /// A call that runs alone: a read of the wallet's UTXOs, or a prepared
    /// transaction that reserves some.
    async fn alone<T, F>(&self, call: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Wallet) -> Result<T, WalletError> + Send + 'static,
    {
        let open = self.refuse_closed()?;
        worker::run(move || call(open.write().as_mut().ok_or(WalletError::WalletClosed)?)).await
    }
}

#[uniffi::export]
impl SprWallet {
    /// Open the wallet of `solana_pubkey` from its Ed25519 signature over
    /// `derivationMessage(solana_pubkey)`. Every request of the wallet goes
    /// through `transport`.
    #[uniffi::constructor]
    pub async fn open(
        config: WalletConfig,
        solana_pubkey: String,
        derivation_signature: Vec<u8>,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        worker::run(move || {
            Wallet::open(
                config,
                solana_pubkey,
                derivation_signature,
                transport::transport(transport),
            )
        })
        .await
        .map(Self::opened)
    }

    /// Open the wallet of `solana_pubkey` from keys `exportKeys` returned,
    /// without a derivation signature.
    #[uniffi::constructor]
    pub async fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: String,
        keys: WalletKeys,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        worker::run(move || {
            Wallet::open_with_keys(config, solana_pubkey, keys, transport::transport(transport))
        })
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
        self.open.closed.store(true, Ordering::Release);
        let open = Arc::clone(&self.open);
        let dropped = worker::run(move || {
            open.write().take();
            Ok(())
        })
        .await;
        // No thread to wait on: the wait for the running calls is here.
        if dropped.is_err() {
            self.open.write().take();
        }
    }

    /// This wallet's shielded address, base58.
    pub fn shielded_address(&self) -> String {
        self.shielded_address.clone()
    }

    /// The keys `openWithKeys` opens this wallet from. Store them as a
    /// secret and never log them.
    pub async fn export_keys(&self) -> Result<WalletKeys, WalletError> {
        self.shared(|wallet| Ok(wallet.export_keys())).await
    }

    /// Whether the user registry publishes this wallet's shielded address.
    pub async fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        self.shared(Wallet::registration_status).await
    }

    /// The account's registration, with its opt-in to merges when
    /// `enable_merging`. `None` when it is already registered.
    pub async fn prepare_registration(
        &self,
        priority_fee_lamports: Option<u64>,
        enable_merging: bool,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.shared(move |wallet| {
            wallet
                .prepare_registration(priority_fee_lamports, enable_merging)
                .map(|pending| pending.map(PreparedTransaction::new))
        })
        .await
    }

    /// Whether this account's user record lets merges of its UTXOs run.
    pub async fn merging_enabled(&self) -> Result<bool, WalletError> {
        self.shared(Wallet::merging_enabled).await
    }

    /// Turn merges of this account's UTXOs on or off. `None` when the record
    /// already says so.
    pub async fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.shared(move |wallet| {
            wallet
                .prepare_merging(enabled, priority_fee_lamports)
                .map(|pending| pending.map(PreparedTransaction::new))
        })
        .await
    }

    /// Spendable private balances, read from the indexer now.
    pub async fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        self.shared(Wallet::balances).await
    }

    /// The spendable balance of `mint`, SOL when `None`, in base units.
    pub async fn private_balance(&self, mint: Option<String>) -> Result<u64, WalletError> {
        self.shared(move |wallet| wallet.private_balance(mint))
            .await
    }

    /// Transaction history, read from the indexer now, newest first.
    pub async fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.shared(Wallet::activity).await
    }

    /// `balances` and `activity` from one read of the indexer, and the assets
    /// of UTXOs that could be included in neither.
    pub async fn overview(&self) -> Result<WalletOverview, WalletError> {
        self.shared(Wallet::overview).await
    }

    /// The wallet's spendable UTXOs, by the ids `prepareCachedMerge` takes.
    pub async fn spendable_utxos(&self) -> Result<Vec<SpendableUtxo>, WalletError> {
        self.shared(Wallet::spendable_utxos).await
    }

    /// What `signature` did to this wallet, without a history scan. Pass the
    /// prepared transaction it was sent from to authenticate its padding.
    pub async fn transaction(
        &self,
        signature: String,
        prepared: Option<Arc<PreparedTransaction>>,
    ) -> Result<TransactionLookup, WalletError> {
        self.shared(move |wallet| match prepared {
            Some(prepared) => wallet.transaction_with_prepared(signature, &prepared.0),
            None => wallet.transaction(signature),
        })
        .await
    }

    /// A deposit of `amount` of `mint`, SOL when `None`, from the account's
    /// public balance.
    pub async fn prepare_deposit(
        &self,
        mint: Option<String>,
        amount: u64,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.shared(move |wallet| {
            wallet
                .prepare_deposit(mint, amount, priority_fee_lamports)
                .map(PreparedTransaction::new)
        })
        .await
    }

    /// A spend of `mint`, SOL when `None`, to `outputs`: reads the wallet,
    /// picks the UTXOs and has the prover prove it. `fee_payer` pays the fee
    /// when given; the wallet's account signs beside it.
    pub async fn prepare_spend(
        &self,
        outputs: Vec<Output>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.alone(move |wallet| {
            wallet
                .prepare_spend(outputs, mint, fee_payer, priority_fee_lamports)
                .map(PreparedTransaction::new)
        })
        .await
    }

    /// A merge of up to `max_inputs` UTXOs of `mint` into one.
    pub async fn prepare_merge(
        &self,
        mint: Option<String>,
        max_inputs: Option<u32>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.alone(move |wallet| {
            wallet
                .prepare_merge(mint, max_inputs, fee_payer, priority_fee_lamports)
                .map(PreparedTransaction::new)
        })
        .await
    }

    /// A merge whose output goes to a sponsor's cache.
    ///
    /// With `input_ids` it merges exactly those UTXOs, in that order, and
    /// `mint` and `max_inputs` must be `None`: a UTXO that is missing or
    /// reserved fails the call, and no other is taken in its place.
    pub async fn prepare_cached_merge(
        &self,
        target: CacheTarget,
        mint: Option<String>,
        max_inputs: Option<u32>,
        priority_fee_lamports: Option<u64>,
        input_ids: Option<Vec<String>>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.alone(move |wallet| {
            wallet
                .prepare_cached_merge(target, mint, max_inputs, priority_fee_lamports, input_ids)
                .map(PreparedTransaction::new)
        })
        .await
    }

    /// A spend of `cached_inputs` alone, the outputs of cache-targeted merges
    /// not yet on chain. It adds no UTXO of the wallet's trees.
    pub async fn prepare_cached_spend(
        &self,
        outputs: Vec<Output>,
        cached_inputs: Vec<Arc<CachedOutput>>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.alone(move |wallet| {
            wallet
                .prepare_cached_spend(
                    outputs,
                    CachedOutput::unwrapped(&cached_inputs),
                    mint,
                    fee_payer,
                    priority_fee_lamports,
                )
                .map(PreparedTransaction::new)
        })
        .await
    }

    /// Check `outputs` against their cache accounts on chain.
    pub async fn verify_cached_outputs(
        &self,
        outputs: Vec<Arc<CachedOutput>>,
    ) -> Result<(), WalletError> {
        self.shared(move |wallet| wallet.verify_cached_outputs(CachedOutput::unwrapped(&outputs)))
            .await
    }

    /// Send `pending` with `signatures`, one per signer in `signers` order,
    /// and wait for its outcome. Returns the transaction signature, base58.
    pub async fn submit(
        &self,
        pending: Arc<PreparedTransaction>,
        signatures: Vec<Vec<u8>>,
    ) -> Result<String, WalletError> {
        self.shared(move |wallet| wallet.submit(&pending.0, signatures))
            .await
    }

    /// Wait for `pending`, which the application sent itself as `signature`.
    pub async fn confirm(
        &self,
        pending: Arc<PreparedTransaction>,
        signature: String,
    ) -> Result<(), WalletError> {
        self.shared(move |wallet| wallet.confirm(&pending.0, signature))
            .await
    }

    /// Wait for the outcome of `signature` without its prepared transaction.
    pub async fn wait_for_transaction(
        &self,
        signature: String,
        last_valid_block_height: Option<u64>,
    ) -> Result<(), WalletError> {
        self.shared(move |wallet| wallet.wait_for_transaction(signature, last_valid_block_height))
            .await
    }

    /// `pending` with a new blockhash and the same proof.
    pub async fn refresh(
        &self,
        pending: Arc<PreparedTransaction>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.shared(move |wallet| wallet.refresh(&pending.0).map(PreparedTransaction::new))
            .await
    }

    /// Give up `pending`: its UTXOs can be selected again.
    pub async fn release(&self, pending: Arc<PreparedTransaction>) -> Result<(), WalletError> {
        self.shared(move |wallet| {
            wallet.release(&pending.0);
            Ok(())
        })
        .await
    }

    /// `pending` as a string `restorePreparedTransaction` takes, for an
    /// application that may restart before it sends. Keep it private.
    pub async fn export_prepared_transaction(
        &self,
        pending: Arc<PreparedTransaction>,
    ) -> Result<String, WalletError> {
        self.shared(move |wallet| wallet.export_prepared_transaction(&pending.0))
            .await
    }

    /// The prepared transaction of `snapshot`, with its UTXOs reserved again.
    pub async fn restore_prepared_transaction(
        &self,
        snapshot: String,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.shared(move |wallet| {
            wallet
                .restore_prepared_transaction(snapshot)
                .map(PreparedTransaction::new)
        })
        .await
    }
}

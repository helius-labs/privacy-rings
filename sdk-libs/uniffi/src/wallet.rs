//! The wallet as Swift and Kotlin hold it: `spr-wallet`'s, with every call on
//! a thread of the library's own.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, PoisonError, RwLock,
};

use spr_wallet::Wallet;

use crate::{
    error::WalletError,
    transport::{self, SprTransport},
    types::{
        ActivityEntry, CacheTarget, MergeInputs, Operation, OutputOpening, Payment,
        RegistrationStatus, SpendableUtxo, TokenBalance, TransactionLookup, TransactionSignature,
        WalletConfig, WalletKeys, WalletOverview,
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
    pub fn output_openings(&self) -> Vec<OutputOpening> {
        self.0.output_openings()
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

/// The wallet until `discard` drops it.
struct Open {
    /// Set by `discard` before it waits for the running calls.
    closed: AtomicBool,
    /// `None` once `discard` has dropped the wallet and its keys.
    wallet: RwLock<Option<Wallet>>,
}

impl Open {
    fn new(wallet: Wallet) -> Self {
        Self {
            closed: AtomicBool::new(false),
            wallet: RwLock::new(Some(wallet)),
        }
    }

    fn refuse_closed(&self) -> Result<(), WalletError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WalletError::WalletClosed);
        }
        Ok(())
    }

    /// `call` on the wallet, beside the other calls.
    fn call<T>(
        &self,
        call: impl FnOnce(&Wallet) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        // A call that panicked left the wallet whole: its state is behind
        // locks of its own. The lock is taken regardless.
        let wallet = self.wallet.read().unwrap_or_else(PoisonError::into_inner);
        call(wallet.as_ref().ok_or(WalletError::WalletClosed)?)
    }

    /// Refuse every call from now on.
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Drop the wallet and its keys, once the running calls have returned.
    fn drop_wallet(&self) {
        self.wallet
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

/// A prepared transaction on its way to the application. Dropped on the
/// way, as when a cancelled Kotlin coroutine stopped waiting for the call,
/// it releases the UTXOs the call reserved: the application has nothing to
/// release them with.
struct Unclaimed {
    open: Arc<Open>,
    pending: Option<spr_wallet::PreparedTransaction>,
    /// Whether the call reserved its UTXOs: not when the application holds
    /// the transaction already.
    reserved: bool,
}

impl Drop for Unclaimed {
    fn drop(&mut self) {
        if let (true, Some(pending)) = (self.reserved, &self.pending) {
            // A closed wallet holds nothing.
            let _ = self.open.call(|wallet| {
                wallet.release(pending);
                Ok(())
            });
        }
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
/// library's own, beside the others: calls that prepare at the same time
/// take different UTXOs. A call cannot be cancelled:
/// cancelling the Swift task or the Kotlin coroutine that awaits it stops
/// the wait, never the call. A transaction prepared for a wait that stopped
/// releases its UTXOs; a restored one keeps them.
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
            open: Arc::new(Open::new(wallet)),
        })
    }

    /// `call` on the wallet, on a thread of the library's own.
    async fn call<T, F>(&self, call: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&Wallet) -> Result<T, WalletError> + Send + 'static,
    {
        self.open.refuse_closed()?;
        let open = Arc::clone(&self.open);
        worker::run(move || open.call(call)).await
    }

    /// [`Self::call`] for a transaction that reserves UTXOs.
    async fn prepare<F>(&self, prepare: F) -> Result<Arc<PreparedTransaction>, WalletError>
    where
        F: FnOnce(&Wallet) -> Result<spr_wallet::PreparedTransaction, WalletError> + Send + 'static,
    {
        self.hand(move |wallet| Ok((prepare(wallet)?, true))).await
    }

    /// [`Self::call`] for a transaction, and whether the call reserved its
    /// UTXOs: one that did releases them when nobody waits for it any more.
    async fn hand<F>(&self, call: F) -> Result<Arc<PreparedTransaction>, WalletError>
    where
        F: FnOnce(&Wallet) -> Result<(spr_wallet::PreparedTransaction, bool), WalletError>
            + Send
            + 'static,
    {
        let open = Arc::clone(&self.open);
        let mut unclaimed = self
            .call(move |wallet| {
                let (pending, reserved) = call(wallet)?;
                Ok(Unclaimed {
                    open,
                    pending: Some(pending),
                    reserved,
                })
            })
            .await?;
        let pending = unclaimed.pending.take().expect("claimed once");
        Ok(PreparedTransaction::new(pending))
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
        self.open.close();
        let open = Arc::clone(&self.open);
        let dropped = worker::run(move || {
            open.drop_wallet();
            Ok(())
        })
        .await;
        // No thread to wait on: the wait for the running calls is here.
        if dropped.is_err() {
            self.open.drop_wallet();
        }
    }

    /// This wallet's shielded address, base58.
    pub fn shielded_address(&self) -> String {
        self.shielded_address.clone()
    }

    /// The keys `openWithKeys` opens this wallet from. Store them as a
    /// secret and never log them.
    pub async fn export_keys(&self) -> Result<WalletKeys, WalletError> {
        self.call(|wallet| Ok(wallet.export_keys())).await
    }

    /// Whether the user registry publishes this wallet's shielded address.
    pub async fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        self.call(Wallet::registration_status).await
    }

    /// The account's registration, with its opt-in to merges when
    /// `enable_merging`. `None` when it is already registered. `fee_payer`
    /// pays the fee and the record's rent, this account when `None`.
    pub async fn prepare_registration(
        &self,
        enable_merging: bool,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.call(move |wallet| {
            wallet
                .prepare_registration(enable_merging, fee_payer, priority_fee_lamports)
                .map(|pending| pending.map(PreparedTransaction::new))
        })
        .await
    }

    /// Whether this account's user record lets merges of its UTXOs run.
    pub async fn merging_enabled(&self) -> Result<bool, WalletError> {
        self.call(Wallet::merging_enabled).await
    }

    /// Turn merges of this account's UTXOs on or off. `None` when the record
    /// already says so; turning them on fails for an account without one.
    pub async fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.call(move |wallet| {
            wallet
                .prepare_merging(enabled, priority_fee_lamports)
                .map(|pending| pending.map(PreparedTransaction::new))
        })
        .await
    }

    /// Spendable private balances, read from the indexer now.
    pub async fn balances(&self) -> Result<Vec<TokenBalance>, WalletError> {
        self.call(Wallet::balances).await
    }

    /// The spendable balance of `mint`, SOL when `None`, in base units.
    pub async fn private_balance(&self, mint: Option<String>) -> Result<u64, WalletError> {
        self.call(move |wallet| wallet.private_balance(mint)).await
    }

    /// Transaction history, read from the indexer now, newest first.
    pub async fn activity(&self) -> Result<Vec<ActivityEntry>, WalletError> {
        self.call(Wallet::activity).await
    }

    /// `balances` and `activity` from one read of the indexer, and the assets
    /// of UTXOs that could be included in neither.
    pub async fn overview(&self) -> Result<WalletOverview, WalletError> {
        self.call(Wallet::overview).await
    }

    /// The wallet's spendable UTXOs, by the ids `prepareCachedMerge` takes.
    pub async fn spendable_utxos(&self) -> Result<Vec<SpendableUtxo>, WalletError> {
        self.call(Wallet::spendable_utxos).await
    }

    /// What `signature` did to this wallet, without a history scan. Pass the
    /// prepared transaction it was sent from to authenticate its padding.
    pub async fn transaction(
        &self,
        signature: String,
        prepared: Option<Arc<PreparedTransaction>>,
    ) -> Result<TransactionLookup, WalletError> {
        let openings = prepared.map_or_else(Vec::new, |prepared| prepared.0.output_openings());
        self.call(move |wallet| wallet.transaction(signature, openings))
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
        self.prepare(move |wallet| wallet.prepare_deposit(mint, amount, priority_fee_lamports))
            .await
    }

    /// A spend of `mint`, SOL when `None`, on `payments`: reads the wallet,
    /// picks the UTXOs and has the prover prove it. `fee_payer` pays the fee
    /// when given; the wallet's account signs beside it.
    pub async fn prepare_spend(
        &self,
        payments: Vec<Payment>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            wallet.prepare_spend(payments, mint, fee_payer, priority_fee_lamports)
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
        self.prepare(move |wallet| {
            wallet.prepare_merge(mint, max_inputs, fee_payer, priority_fee_lamports)
        })
        .await
    }

    /// A merge of `inputs` whose output goes to a sponsor's cache.
    pub async fn prepare_cached_merge(
        &self,
        target: CacheTarget,
        inputs: MergeInputs,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            wallet.prepare_cached_merge(target, inputs, priority_fee_lamports)
        })
        .await
    }

    /// A spend of `cached_inputs` alone, the outputs of cache-targeted merges
    /// not yet on chain. It adds no UTXO of the wallet's trees.
    pub async fn prepare_cached_spend(
        &self,
        payments: Vec<Payment>,
        cached_inputs: Vec<Arc<CachedOutput>>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            wallet.prepare_cached_spend(
                payments,
                CachedOutput::unwrapped(&cached_inputs),
                mint,
                fee_payer,
                priority_fee_lamports,
            )
        })
        .await
    }

    /// Check `outputs` against their cache accounts on chain.
    pub async fn verify_cached_outputs(
        &self,
        outputs: Vec<Arc<CachedOutput>>,
    ) -> Result<(), WalletError> {
        self.call(move |wallet| wallet.verify_cached_outputs(CachedOutput::unwrapped(&outputs)))
            .await
    }

    /// Send `pending` with `signatures`, one per signer in `signers` order,
    /// and wait for its outcome. Returns the transaction signature, base58.
    pub async fn submit(
        &self,
        pending: Arc<PreparedTransaction>,
        signatures: Vec<Vec<u8>>,
    ) -> Result<String, WalletError> {
        self.call(move |wallet| wallet.submit(&pending.0, signatures))
            .await
    }

    /// Wait for `pending`, which the application sent itself as `signature`.
    pub async fn confirm(
        &self,
        pending: Arc<PreparedTransaction>,
        signature: String,
    ) -> Result<(), WalletError> {
        self.call(move |wallet| wallet.confirm(&pending.0, signature))
            .await
    }

    /// Wait for the outcome of `signature` without its prepared transaction.
    pub async fn wait_for_transaction(
        &self,
        signature: String,
        last_valid_block_height: Option<u64>,
    ) -> Result<(), WalletError> {
        self.call(move |wallet| wallet.wait_for_transaction(signature, last_valid_block_height))
            .await
    }

    /// `pending` with a new blockhash and the same proof.
    pub async fn refresh(
        &self,
        pending: Arc<PreparedTransaction>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.hand(move |wallet| {
            let refreshed = wallet.refresh(&pending.0)?;
            // The same blockhash makes it `pending`, which the application holds.
            let another = refreshed.message() != pending.0.message();
            Ok((refreshed, another))
        })
        .await
    }

    /// Give up `pending`: its UTXOs can be selected again.
    pub async fn release(&self, pending: Arc<PreparedTransaction>) -> Result<(), WalletError> {
        self.call(move |wallet| {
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
        self.call(move |wallet| wallet.export_prepared_transaction(&pending.0))
            .await
    }

    /// The prepared transaction of `snapshot`, with its UTXOs reserved again.
    pub async fn restore_prepared_transaction(
        &self,
        snapshot: String,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        // Its UTXOs stay reserved, as those of a transaction that may have
        // been sent: restoring the snapshot again returns it.
        self.call(move |wallet| wallet.restore_prepared_transaction(snapshot))
            .await
            .map(PreparedTransaction::new)
    }
}

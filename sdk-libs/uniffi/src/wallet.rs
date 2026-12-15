//! UniFFI async wallet object over [`spr_wallet::Wallet<SolanaRpc>`].

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, PoisonError, RwLock,
};

use spr_client::SolanaRpc;
use spr_wallet::{ReconcileTarget, Wallet};

use crate::{
    error::WalletError,
    transport::{self, SprTransport},
    types::{
        parse_opt_pubkey, parse_pubkey, parse_signature_bytes, parse_signature_str, Operation,
        Payment, RegistrationStatus, ScanResult, TransactionOutcome, TransactionSignature,
        WalletConfig, WalletKeys,
    },
    worker,
};

/// Immutable unsigned transaction returned by `prepare_*` calls.
#[derive(uniffi::Object)]
pub struct PreparedTransaction(spr_wallet::PreparedTransaction);

impl PreparedTransaction {
    fn new(pending: spr_wallet::PreparedTransaction) -> Arc<Self> {
        Arc::new(Self(pending))
    }
}

#[uniffi::export]
impl PreparedTransaction {
    pub fn operation(&self) -> Operation {
        Operation::from(self.0.operation())
    }

    pub fn fee_payer(&self) -> String {
        self.0.fee_payer().to_string()
    }

    pub fn last_valid_block_height(&self) -> u64 {
        self.0.last_valid_block_height()
    }

    pub fn message(&self) -> Vec<u8> {
        self.0.message_bytes()
    }

    pub fn priority_fee_lamports(&self) -> u64 {
        self.0.priority_fee_lamports()
    }

    pub fn signers(&self) -> Vec<String> {
        self.0.signers().iter().map(ToString::to_string).collect()
    }
}

struct Open {
    closed: AtomicBool,
    wallet: RwLock<Option<Wallet<SolanaRpc>>>,
}

impl Open {
    fn new(wallet: Wallet<SolanaRpc>) -> Self {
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

    fn call<T>(
        &self,
        call: impl FnOnce(&Wallet<SolanaRpc>) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let wallet = self.wallet.read().unwrap_or_else(PoisonError::into_inner);
        call(wallet.as_ref().ok_or(WalletError::WalletClosed)?)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn drop_wallet(&self) {
        self.wallet
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}

/// Cancels a newly prepared transaction if the caller stopped awaiting it
/// (for example a cancelled Kotlin coroutine), releasing its reserved UTXOs.
struct Unclaimed {
    open: Arc<Open>,
    pending: Option<spr_wallet::PreparedTransaction>,
}

impl Drop for Unclaimed {
    fn drop(&mut self) {
        if let Some(pending) = &self.pending {
            let _ = self.open.call(|wallet| {
                let _ = wallet.cancel(pending.id());
                Ok(())
            });
        }
    }
}

/// Async Swift/Kotlin wrapper over [`spr_wallet::Wallet`].
#[derive(uniffi::Object)]
pub struct SprWallet {
    open: Arc<Open>,
    shielded_address: String,
}

impl SprWallet {
    fn opened(wallet: Wallet<SolanaRpc>) -> Arc<Self> {
        Arc::new(Self {
            shielded_address: wallet.shielded_address().to_string(),
            open: Arc::new(Open::new(wallet)),
        })
    }

    async fn call<T, F>(&self, call: F) -> Result<T, WalletError>
    where
        T: Send + 'static,
        F: FnOnce(&Wallet<SolanaRpc>) -> Result<T, WalletError> + Send + 'static,
    {
        self.open.refuse_closed()?;
        let open = Arc::clone(&self.open);
        worker::run(move || open.call(call)).await
    }

    async fn prepare_opt<F>(
        &self,
        prepare: F,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError>
    where
        F: FnOnce(
                &Wallet<SolanaRpc>,
            ) -> Result<Option<spr_wallet::PreparedTransaction>, WalletError>
            + Send
            + 'static,
    {
        let open = Arc::clone(&self.open);
        let mut unclaimed = self
            .call(move |wallet| {
                Ok(Unclaimed {
                    pending: prepare(wallet)?,
                    open,
                })
            })
            .await?;
        Ok(unclaimed.pending.take().map(PreparedTransaction::new))
    }

    async fn prepare<F>(&self, prepare: F) -> Result<Arc<PreparedTransaction>, WalletError>
    where
        F: FnOnce(&Wallet<SolanaRpc>) -> Result<spr_wallet::PreparedTransaction, WalletError>
            + Send
            + 'static,
    {
        Ok(self
            .prepare_opt(move |wallet| Ok(Some(prepare(wallet)?)))
            .await?
            .expect("Some returned"))
    }
}

fn apply_config(
    wallet: Wallet<SolanaRpc>,
    config: &WalletConfig,
) -> Result<Wallet<SolanaRpc>, WalletError> {
    match config.max_spend_inputs {
        Some(max) => Ok(wallet.with_max_spend_inputs(max as usize)?),
        None => Ok(wallet),
    }
}

#[uniffi::export]
impl SprWallet {
    #[uniffi::constructor]
    pub async fn open(
        config: WalletConfig,
        solana_pubkey: String,
        derivation_signature: Vec<u8>,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        worker::run(move || {
            let owner = parse_pubkey(&solana_pubkey)?;
            let client = transport::build_client(&config, transport)?;
            let wallet = Wallet::from_derivation_signature(owner, &derivation_signature, client)?;
            apply_config(wallet, &config)
        })
        .await
        .map(Self::opened)
    }

    #[uniffi::constructor]
    pub async fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: String,
        keys: WalletKeys,
        transport: Arc<dyn SprTransport>,
    ) -> Result<Arc<Self>, WalletError> {
        worker::run(move || {
            let owner = parse_pubkey(&solana_pubkey)?;
            let keys = keys.try_into()?;
            let client = transport::build_client(&config, transport)?;
            let wallet = Wallet::from_keys(owner, keys, client)?;
            apply_config(wallet, &config)
        })
        .await
        .map(Self::opened)
    }

    /// Close the wallet, refusing new calls with `WalletClosed` and waiting
    /// for in-flight calls to complete before dropping keys.
    pub async fn discard(&self) {
        self.open.close();
        let open = Arc::clone(&self.open);
        let dropped = worker::run(move || {
            open.drop_wallet();
            Ok(())
        })
        .await;
        if dropped.is_err() {
            self.open.drop_wallet();
        }
    }

    pub fn shielded_address(&self) -> String {
        self.shielded_address.clone()
    }

    pub async fn export_keys(&self) -> Result<WalletKeys, WalletError> {
        self.call(|wallet| Ok(wallet.export_keys().into())).await
    }

    pub async fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        self.call(|wallet| Ok(wallet.registration_status()?.into()))
            .await
    }

    pub async fn scan(&self) -> Result<ScanResult, WalletError> {
        self.call(|wallet| Ok(wallet.scan()?.into())).await
    }

    pub async fn prepare_registration(
        &self,
        enable_merging: bool,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.prepare_opt(move |wallet| {
            let fee_payer = parse_opt_pubkey(fee_payer)?;
            Ok(wallet.prepare_registration(enable_merging, fee_payer, priority_fee_lamports)?)
        })
        .await
    }

    pub async fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<Arc<PreparedTransaction>>, WalletError> {
        self.prepare_opt(move |wallet| Ok(wallet.prepare_merging(enabled, priority_fee_lamports)?))
            .await
    }

    pub async fn prepare_deposit(
        &self,
        mint: Option<String>,
        amount: u64,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            let mint = parse_opt_pubkey(mint)?;
            Ok(wallet.prepare_deposit(mint, amount, priority_fee_lamports)?)
        })
        .await
    }

    pub async fn prepare_spend(
        &self,
        payments: Vec<Payment>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            let mint = parse_opt_pubkey(mint)?;
            let fee_payer = parse_opt_pubkey(fee_payer)?;
            let payments = payments
                .into_iter()
                .map(spr_wallet::Payment::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(wallet.prepare_spend(mint, payments, fee_payer, priority_fee_lamports)?)
        })
        .await
    }

    pub async fn prepare_merge(
        &self,
        mint: Option<String>,
        max_inputs: Option<u32>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Arc<PreparedTransaction>, WalletError> {
        self.prepare(move |wallet| {
            let mint = parse_opt_pubkey(mint)?;
            let fee_payer = parse_opt_pubkey(fee_payer)?;
            let max_inputs = max_inputs.map(|m| m as usize);
            Ok(wallet.prepare_merge(mint, max_inputs, fee_payer, priority_fee_lamports)?)
        })
        .await
    }

    pub async fn submit(
        &self,
        pending: Arc<PreparedTransaction>,
        signatures: Vec<Vec<u8>>,
    ) -> Result<TransactionOutcome, WalletError> {
        self.call(move |wallet| {
            let sigs = signatures
                .iter()
                .map(|bytes| parse_signature_bytes(bytes))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(wallet.submit(pending.0.id(), &sigs)?.into())
        })
        .await
    }

    pub async fn signed_transaction(
        &self,
        pending: Arc<PreparedTransaction>,
        signatures: Vec<TransactionSignature>,
    ) -> Result<Vec<u8>, WalletError> {
        self.call(move |wallet| {
            let pairs = signatures
                .iter()
                .map(|sig| {
                    Ok((
                        parse_pubkey(&sig.signer)?,
                        parse_signature_bytes(&sig.signature)?,
                    ))
                })
                .collect::<Result<Vec<_>, WalletError>>()?;
            Ok(wallet.signed_transaction(pending.0.id(), &pairs)?)
        })
        .await
    }

    pub async fn reconcile(
        &self,
        pending: Arc<PreparedTransaction>,
    ) -> Result<TransactionOutcome, WalletError> {
        self.call(move |wallet| Ok(wallet.reconcile(pending.0.id())?.into()))
            .await
    }

    pub async fn reconcile_external(
        &self,
        pending: Arc<PreparedTransaction>,
        signature: String,
    ) -> Result<TransactionOutcome, WalletError> {
        self.call(move |wallet| {
            let signature = parse_signature_str(&signature)?;
            Ok(wallet
                .reconcile(ReconcileTarget::External {
                    id: pending.0.id(),
                    signature,
                })?
                .into())
        })
        .await
    }

    #[uniffi::method(default(needs_indexing = true))]
    pub async fn reconcile_signature(
        &self,
        signature: String,
        last_valid_block_height: Option<u64>,
        needs_indexing: bool,
    ) -> Result<TransactionOutcome, WalletError> {
        self.call(move |wallet| {
            let signature = parse_signature_str(&signature)?;
            Ok(wallet
                .reconcile(ReconcileTarget::Signature {
                    signature,
                    last_valid_block_height,
                    needs_indexing,
                })?
                .into())
        })
        .await
    }

    pub async fn cancel(&self, pending: Arc<PreparedTransaction>) -> Result<(), WalletError> {
        self.call(move |wallet| Ok(wallet.cancel(pending.0.id())?))
            .await
    }
}

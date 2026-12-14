//! Signature validation, submission and outcome reconciliation.

use std::{
    collections::{BTreeMap, VecDeque},
    str::FromStr,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex, TryLockError, Weak,
    },
    thread::sleep,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use solana_commitment_config::CommitmentConfig;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status_client_types::TransactionStatus;
use spr_client::{ClientError, IndexerPollConfig, Rpc, SolanaRpc, SprClient};
use spr_keypair::PublicKey;

use crate::{
    error::{client_message, settles_the_send, WalletError},
    operation::Operation,
    prepared::PreparedTransaction,
    wallet::{lock, Wallet},
};

/// What is known of sending a message. Every prepared transaction of the
/// message shares it, in any wallet of the process, and a reservation keeps
/// that of each blockhash it was held under: it lasts while anything can
/// still send the message.
#[derive(Default)]
pub(crate) struct SendState {
    /// [`SENT`], [`REFUSED`], or zero while it was never sent.
    known: AtomicU8,
    /// Held while it is sent: the next send of it knows of this one.
    sending: Mutex<()>,
}

/// It may have gone out, and the chain did not run and refuse it.
const SENT: u8 = 1;
/// The chain refused it with nothing of it on its way: it will not land
/// unless it is sent again.
const REFUSED: u8 = 2;

pub(crate) type Sent = Arc<SendState>;

impl SendState {
    /// It may have gone out. That is known for [`PREPARED_AGAIN`] even with
    /// no prepared transaction of the message left.
    pub(crate) fn mark(self: &Arc<Self>) {
        self.known.store(SENT, Ordering::SeqCst);
        lock(&SENDS).keep(Arc::clone(self), Instant::now());
    }

    /// The chain refused it in simulation. Whether it never went out: by no
    /// earlier send, and by none of the application's during this one.
    fn refused_unsent(&self) -> bool {
        let refused = |known| (known != SENT).then_some(REFUSED);
        self.known
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, refused)
            .is_ok()
    }

    /// The chain ran it and refused it: it will never land.
    fn fail(&self) {
        self.known.store(REFUSED, Ordering::SeqCst);
    }

    pub(crate) fn is_sent(&self) -> bool {
        self.known.load(Ordering::SeqCst) == SENT
    }

    pub(crate) fn is_refused(&self) -> bool {
        self.known.load(Ordering::SeqCst) == REFUSED
    }

    /// Whether it may land or have landed: it is being sent, or may have
    /// gone out.
    pub(crate) fn may_land(&self) -> bool {
        match self.sending.try_lock() {
            Err(TryLockError::WouldBlock) => true,
            // Read with no send running: one that ends meanwhile is not missed.
            _idle => self.is_sent(),
        }
    }
}

/// How long a message that may have gone out is known with no prepared
/// transaction of it left: longer than its blockhash can be prepared again.
const PREPARED_AGAIN: Duration = Duration::from_secs(300);

/// The [`SendState`] of each message that something can still send.
pub(crate) struct Sends {
    /// By the hash of the message.
    known: BTreeMap<[u8; 32], Weak<SendState>>,
    /// The ones marked in the last [`PREPARED_AGAIN`].
    marked: VecDeque<(Instant, Sent)>,
}

static SENDS: Mutex<Sends> = Mutex::new(Sends::new());

impl Sends {
    pub(crate) const fn new() -> Self {
        Self {
            known: BTreeMap::new(),
            marked: VecDeque::new(),
        }
    }

    /// What is known of sending `message`.
    pub(crate) fn of(&mut self, message: &VersionedMessage, now: Instant) -> Sent {
        self.forget(now);
        let hash = Sha256::digest(message.serialize()).into();
        let known = self.known.entry(hash).or_default();
        known.upgrade().unwrap_or_else(|| {
            let state = Sent::default();
            *known = Arc::downgrade(&state);
            state
        })
    }

    pub(crate) fn keep(&mut self, state: Sent, now: Instant) {
        self.forget(now);
        self.marked.push_back((now, state));
    }

    /// How many messages are known at `now`.
    #[cfg(test)]
    pub(crate) fn known(&mut self, now: Instant) -> usize {
        self.forget(now);
        self.known.len()
    }

    /// Drop what nothing can send any more.
    fn forget(&mut self, now: Instant) {
        let old = |(at, _): &(Instant, Sent)| now.duration_since(*at) > PREPARED_AGAIN;
        while self.marked.front().is_some_and(old) {
            self.marked.pop_front();
        }
        self.known.retain(|_, state| state.strong_count() > 0);
    }
}

/// What is known of sending `message`, for a prepared transaction of it.
pub(crate) fn send_state(message: &VersionedMessage) -> Sent {
    lock(&SENDS).of(message, Instant::now())
}

impl Wallet {
    /// Attach the signatures, send, and wait as [`Self::confirm`] does.
    /// Returns the signature.
    ///
    /// `signatures` follows [`PreparedTransaction::signers`]; each is checked
    /// before anything is sent. A spend's UTXOs are released once the send
    /// has an outcome: spent when it landed, free again when the chain
    /// refused it or it spent a UTXO the chain already had. An unknown
    /// outcome does not release them. Ordinary preparation reservations expire
    /// at the last valid block height; cached and restored ones remain held.
    ///
    /// A transaction that may have gone out before has the outcome its
    /// history shows: the chain's refusal of the new send says nothing of the
    /// earlier one. That is one sent without an outcome, here or by the
    /// application ([`Self::confirm`],
    /// [`PreparedTransaction::signed_transaction`]), and a restored one,
    /// through any prepared transaction of the same message in any wallet of
    /// the process. An application that sent it any other way calls
    /// [`Self::confirm`], not this.
    ///
    /// One call sends a transaction at a time: another waits for that send.
    /// While it is sent it may land: no refusal of the same spend with
    /// another blockhash frees its UTXOs.
    ///
    /// UTXOs released since `pending` was prepared, as by the chain's
    /// refusal of an earlier send of it, are held again before it is sent.
    /// When another prepared transaction holds one by now, it fails with
    /// nothing sent, unless it may have gone out before.
    ///
    /// [`WalletError::TransactionNotIndexed`] means it landed and the indexer
    /// did not have it in time: it must not be sent again.
    pub fn submit(
        &self,
        pending: &PreparedTransaction,
        signatures: Vec<Vec<u8>>,
    ) -> Result<String, WalletError> {
        self.own(pending)?;
        let transaction = VersionedTransaction {
            signatures: checked_signatures(pending, &signatures)?,
            message: pending.message.clone(),
        };
        let signature = transaction.signatures[0];
        // One send of a message at a time: the next knows of this one.
        let sending = lock(&pending.sent.sending);
        self.reserve_sent(pending)?;
        self.settle(pending, || {
            let outcome = self.client.rpc().send_and_confirm(transaction);
            let refused = matches!(&outcome, Err(failure) if settles_the_send(failure));
            let unsent = refused && pending.sent.refused_unsent();
            // Only a send the chain refused left nothing on its way.
            if !refused {
                pending.sent.mark();
            }
            drop(sending);
            let slot = match outcome {
                // Confirmed: it landed, or the chain ran and refused it.
                Ok((_, status)) => self.landed(pending, confirmed(status))?,
                // The chain refused it in simulation: it never went out.
                Err(failure) if unsent => return Err(failure.into()),
                // An earlier send may have landed whatever the chain says of
                // this one: only its history tells.
                Err(_) if refused => self.landed(pending, at_once(&self.client, signature))?,
                // A send can fail after the transaction went out, such as
                // when the RPC loses the confirmation: look for it.
                Err(_) => self.landed(pending, self.history(pending, signature))?,
            };
            self.wait_indexed(pending, signature, slot)
        })?;
        Ok(signature.to_string())
    }

    /// Wait for a transaction the application sent itself, as
    /// [`Self::submit`] waits for a send whose response was lost: until Solana
    /// confirms it and, for shielded-pool transactions, the indexer has it,
    /// so the next balance or spend reads the UTXOs it created and not the
    /// ones it spent; the chain's error when the chain refused it;
    /// [`WalletError::TransactionOutcomeUnknown`] when history cannot
    /// establish its outcome, even after blockhash expiry. A spend's UTXOs
    /// are held again if they were released, and released with every outcome
    /// but the unknown one.
    ///
    /// `signature` is the transaction signature, the fee payer's; it is
    /// checked against `pending` before anything is asked.
    pub fn confirm(
        &self,
        pending: &PreparedTransaction,
        signature: String,
    ) -> Result<(), WalletError> {
        self.own(pending)?;
        let signature = parse_signature(&signature)?;
        let fee_payer = &pending.signer_keys()[0];
        if !signed_by(fee_payer, &pending.message(), signature.as_array()) {
            return Err(WalletError::SignatureInvalid);
        }
        // The application sent it.
        pending.sent.mark();
        self.reserve_sent(pending)?;
        self.settle(pending, || {
            let slot = self.landed(pending, self.history(pending, signature))?;
            self.wait_indexed(pending, signature, slot)
        })
    }

    /// Recover a shielded-pool transaction by its signature, including after
    /// an application restart. Only the RPC's confirmed status settles it:
    /// an indexer's event alone does not. Success waits for the indexer so
    /// balances include the transaction; confirmed chain errors are returned
    /// immediately.
    ///
    /// Missing history returns [`WalletError::TransactionOutcomeUnknown`],
    /// even after blockhash expiry: absence does not prove it never landed.
    /// `last_valid_block_height` can stop the wait early, but does not make a
    /// replacement payment safe. Keep the signature to check again.
    pub fn wait_for_transaction(
        &self,
        signature: String,
        last_valid_block_height: Option<u64>,
    ) -> Result<(), WalletError> {
        let signature = parse_signature(&signature)?;
        let landed = reconcile(
            &self.client,
            signature,
            last_valid_block_height,
            self.settings.send_lookup,
        )
        .and_then(|slot| {
            wait_for_indexer(&self.client, signature, slot, self.settings.send_lookup)
        });
        self.recent().forget();
        landed
    }

    /// Wait until the indexer has `pending`'s transaction, so the next read
    /// sees its UTXOs: in `slot`, where it landed. A registration or a
    /// merging change has none.
    fn wait_indexed(
        &self,
        pending: &PreparedTransaction,
        signature: Signature,
        slot: u64,
    ) -> Result<(), WalletError> {
        if matches!(
            pending.operation,
            Operation::Registration | Operation::Merging { .. }
        ) {
            return Ok(());
        }
        wait_for_indexer(&self.client, signature, slot, self.settings.send_lookup)
    }

    /// What RPC history says of `pending`, sent as `signature`, as
    /// [`reconcile`] waits for it.
    fn history(
        &self,
        pending: &PreparedTransaction,
        signature: Signature,
    ) -> Result<u64, WalletError> {
        reconcile(
            &self.client,
            signature,
            Some(pending.last_valid_block_height),
            self.settings.send_lookup,
        )
    }

    /// The slot `pending` landed in, as `history` has it. One the chain ran
    /// and refused will never land.
    fn landed(
        &self,
        pending: &PreparedTransaction,
        history: Result<u64, WalletError>,
    ) -> Result<u64, WalletError> {
        if matches!(&history, Err(failure) if !is_unknown(failure)) {
            pending.sent.fail();
        }
        history
    }

    /// The outcome `send` finds for `pending`. Its UTXOs are released once
    /// spent: it landed, or the chain already had one. They are free again
    /// when the chain refused it, unless it was refreshed since or may land
    /// with another blockhash: that refusal says nothing of those. An
    /// unknown outcome keeps them. A read begun before the outcome is
    /// forgotten first: it may hold what the transaction spent.
    fn settle(
        &self,
        pending: &PreparedTransaction,
        send: impl FnOnce() -> Result<(), WalletError>,
    ) -> Result<(), WalletError> {
        let outcome = send();
        self.recent().forget();
        match &outcome {
            Err(failure) if is_unknown(failure) => {}
            Ok(())
            | Err(WalletError::TransactionNotIndexed { .. } | WalletError::UtxosAlreadySpent) => {
                self.release(pending)
            }
            Err(_) => self.reservations().release_refused(pending),
        }
        outcome
    }
}

/// `signatures` as the transaction's, each checked against its signer of
/// `pending`.
fn checked_signatures(
    pending: &PreparedTransaction,
    signatures: &[Vec<u8>],
) -> Result<Vec<Signature>, WalletError> {
    let message = pending.message();
    let signers = pending.signer_keys();
    if signatures.len() != signers.len() {
        return Err(WalletError::SignatureCountMismatch {
            expected: signers.len() as u64,
            got: signatures.len() as u64,
        });
    }
    signers
        .iter()
        .zip(signatures)
        .map(|(signer, signature)| checked_signature(signer, &message, signature))
        .collect()
}

/// `signature` as a transaction's, once it verifies as `signer`'s of
/// `message`.
pub(crate) fn checked_signature(
    signer: &Pubkey,
    message: &[u8],
    signature: &[u8],
) -> Result<Signature, WalletError> {
    <[u8; 64]>::try_from(signature)
        .ok()
        .filter(|signature| signed_by(signer, message, signature))
        .map(Signature::from)
        .ok_or(WalletError::SignatureInvalid)
}

/// Whether `signature` is `signer`'s Ed25519 signature over `message`.
pub(crate) fn signed_by(signer: &Pubkey, message: &[u8], signature: &[u8; 64]) -> bool {
    PublicKey::from_ed25519(&signer.to_bytes()).verify_message(message, signature)
}

/// A base58 transaction signature.
pub(crate) fn parse_signature(signature: &str) -> Result<Signature, WalletError> {
    Signature::from_str(signature).map_err(|_| WalletError::SignatureInvalid)
}

/// Retry schedule for confirmation and indexing after a send.
pub(crate) const SEND_LOOKUP: IndexerPollConfig = IndexerPollConfig {
    num_retries: 10,
    delay_ms: 400,
    max_delay_ms: 8_000,
};

/// The waits of `poll`, the first attempt at once.
fn attempts(poll: &IndexerPollConfig) -> impl Iterator<Item = Duration> + '_ {
    std::iter::once(Duration::ZERO).chain(poll.backoff())
}

/// Whether the indexer has the transaction in `slot`, where it landed, and
/// has persisted that slot.
fn indexed(
    client: &SprClient<SolanaRpc>,
    signature: Signature,
    slot: u64,
) -> Result<bool, ClientError> {
    let response = client.get_shielded_transactions_by_signature(signature, None)?;
    Ok(response.transactions.iter().any(|event| {
        let event = &event.transaction;
        event.tx_signature == signature && event.slot == slot && slot <= response.context.slot
    }))
}

/// What one look at RPC history says of a transaction.
enum Look {
    /// Confirmed: it landed, in this slot, or the chain refused it.
    Settled(Result<u64, WalletError>),
    /// History does not have it confirmed, which is no evidence of failure.
    Missing(String),
}

fn look(client: &SprClient<SolanaRpc>, signature: Signature) -> Look {
    let status = client
        .rpc()
        .client()
        .get_signature_statuses_with_history(&[signature])
        .map(|response| response.value.into_iter().next().flatten());
    match status {
        Ok(Some(status)) if status.satisfies_commitment(CommitmentConfig::confirmed()) => {
            Look::Settled(confirmed(status))
        }
        Ok(Some(_)) => Look::Missing("landed but not confirmed".to_string()),
        Ok(None) => Look::Missing("transaction not found in RPC history".to_string()),
        Err(failure) => Look::Missing(client_message(&ClientError::Rpc(failure.to_string()))),
    }
}

/// What a confirmed `status` says: the slot the transaction landed in, or the
/// error the chain refused it with after running it.
fn confirmed(status: TransactionStatus) -> Result<u64, WalletError> {
    match status.err {
        None => Ok(status.slot),
        Some(failure) => Err(ClientError::SolanaRpcTransaction {
            operation: "process_transaction",
            source: failure.into(),
        }
        .into()),
    }
}

fn is_unknown(failure: &WalletError) -> bool {
    matches!(failure, WalletError::TransactionOutcomeUnknown { .. })
}

/// What one look at RPC history says of a transaction: the slot it landed in.
fn at_once(client: &SprClient<SolanaRpc>, signature: Signature) -> Result<u64, WalletError> {
    match look(client, signature) {
        Look::Settled(outcome) => outcome,
        Look::Missing(message) => Err(unknown(signature, message)),
    }
}

fn unknown(signature: Signature, message: String) -> WalletError {
    WalletError::TransactionOutcomeUnknown {
        signature: signature.to_string(),
        message,
    }
}

/// The slot a transaction landed in, from RPC history. Missing history
/// cannot establish that it never landed, even after expiry.
pub(crate) fn reconcile(
    client: &SprClient<SolanaRpc>,
    signature: Signature,
    last_valid_block_height: Option<u64>,
    poll: IndexerPollConfig,
) -> Result<u64, WalletError> {
    let mut last = String::new();
    for delay in attempts(&poll) {
        sleep(delay);
        match look(client, signature) {
            Look::Settled(outcome) => return outcome,
            Look::Missing(message) => last = message,
        }
        let expired = |height| {
            client
                .get_block_height()
                .is_ok_and(|current| current > height)
        };
        if last_valid_block_height.is_some_and(expired) {
            break;
        }
    }
    Err(unknown(signature, last))
}

/// Confirmation is already established. Wait only for the indexed UTXOs;
/// checking the recent RPC cache again would lose historical successes.
fn wait_for_indexer(
    client: &SprClient<SolanaRpc>,
    signature: Signature,
    slot: u64,
    poll: IndexerPollConfig,
) -> Result<(), WalletError> {
    let not_indexed = |message| WalletError::TransactionNotIndexed {
        signature: signature.to_string(),
        message,
    };
    let mut last_error = None;
    for delay in attempts(&poll) {
        sleep(delay);
        match indexed(client, signature, slot) {
            Ok(true) => return Ok(()),
            Ok(false) => last_error = None,
            Err(failure) if client.indexer().should_retry(&failure) => {
                last_error = Some(client_message(&failure));
            }
            Err(failure) => return Err(not_indexed(client_message(&failure))),
        }
    }
    Err(not_indexed(last_error.unwrap_or_else(|| {
        client_message(&ClientError::IndexerTimeout)
    })))
}

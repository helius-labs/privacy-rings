use std::collections::{HashMap, HashSet};

use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{BlockingIndexer, BlockingRpc, UnsignedMessage};
use spr_keypair::PublicKey;

use crate::{asset::AssetCache, error::WalletError, wallet::Wallet};

/// Opaque wallet-local identifier for a pending transaction.
///
/// Includes the creating wallet's unique id so a handle from another wallet
/// never matches this wallet's pending map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendingId {
    wallet: u64,
    seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payment {
    Private { recipient: Pubkey, amount: u64 },
    Public { recipient: Pubkey, amount: u64 },
}

impl Payment {
    pub fn recipient(&self) -> Pubkey {
        match *self {
            Self::Private { recipient, .. } | Self::Public { recipient, .. } => recipient,
        }
    }

    pub fn amount(&self) -> u64 {
        match *self {
            Self::Private { amount, .. } | Self::Public { amount, .. } => amount,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Registration {
        enable_merging: bool,
    },
    Merging {
        enabled: bool,
    },
    Deposit {
        mint: Pubkey,
        amount: u64,
        creates_spl_interface: bool,
    },
    Spend {
        mint: Pubkey,
        payments: Vec<Payment>,
        created_token_accounts: Vec<Pubkey>,
    },
    Merge {
        mint: Pubkey,
        amount: u64,
    },
}

impl Operation {
    pub(crate) fn needs_indexing(&self) -> bool {
        !matches!(self, Self::Registration { .. } | Self::Merging { .. })
    }
}

/// Immutable unsigned v1 Solana transaction prepared by [`Wallet`].
#[derive(Clone, Debug)]
pub struct PreparedTransaction {
    id: PendingId,
    operation: Operation,
    message: VersionedMessage,
    last_valid_block_height: u64,
}

impl PreparedTransaction {
    pub(crate) fn new(id: PendingId, operation: Operation, unsigned: UnsignedMessage) -> Self {
        Self {
            id,
            operation,
            message: unsigned.message,
            last_valid_block_height: unsigned.last_valid_block_height,
        }
    }

    pub fn id(&self) -> PendingId {
        self.id
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn message(&self) -> &VersionedMessage {
        &self.message
    }

    pub fn message_bytes(&self) -> Vec<u8> {
        self.message.serialize()
    }

    /// Required signers in signature order. The first signer is the fee payer.
    pub fn signers(&self) -> &[Pubkey] {
        signer_keys(&self.message)
    }

    pub fn fee_payer(&self) -> Pubkey {
        self.signers()[0]
    }

    pub fn last_valid_block_height(&self) -> u64 {
        self.last_valid_block_height
    }

    pub fn priority_fee_lamports(&self) -> u64 {
        match &self.message {
            VersionedMessage::V1(message) => message.config.priority_fee.unwrap_or(0),
            _ => 0,
        }
    }
}

/// Target inspected by [`Wallet::reconcile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileTarget {
    Pending(PendingId),
    External {
        id: PendingId,
        signature: Signature,
    },
    Signature {
        signature: Signature,
        last_valid_block_height: Option<u64>,
        needs_indexing: bool,
    },
}

impl From<PendingId> for ReconcileTarget {
    fn from(id: PendingId) -> Self {
        Self::Pending(id)
    }
}

/// Outcome of [`Wallet::submit`] or [`Wallet::reconcile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionOutcome {
    /// Confirmed on Solana for a transaction with no shielded-pool indexer events.
    Confirmed { signature: Signature, slot: u64 },
    /// Confirmed on Solana and persisted by the shielded-pool indexer.
    Indexed { signature: Signature, slot: u64 },
    /// Confirmed on Solana, awaiting indexer persistence. Reserved inputs stay held.
    PendingIndexing { signature: Signature, slot: u64 },
    /// Not confirmed in RPC history (even if expired). Reserved inputs stay held.
    Unknown {
        signature: Signature,
        reason: String,
    },
}

impl TransactionOutcome {
    pub fn signature(&self) -> Signature {
        match *self {
            Self::Confirmed { signature, .. }
            | Self::Indexed { signature, .. }
            | Self::PendingIndexing { signature, .. }
            | Self::Unknown { signature, .. } => signature,
        }
    }

    pub fn is_final(&self) -> bool {
        matches!(self, Self::Confirmed { .. } | Self::Indexed { .. })
    }
}

/// Wallet-owned mutable state guarded by a single mutex (never held across I/O).
#[derive(Default)]
pub(crate) struct WalletState {
    pub assets: AssetCache,
    next_seq: u64,
    pub settled_epoch: u64,
    pub pending: HashMap<PendingId, PendingEntry>,
}

pub(crate) struct PendingEntry {
    pub needs_indexing: bool,
    pub spends: Vec<[u8; 32]>,
    pub state: PendingState,
}

pub(crate) enum PendingState {
    Preparing,
    Prepared {
        message: VersionedMessage,
        last_valid_block_height: u64,
    },
    Submitting,
    External {
        message: VersionedMessage,
        last_valid_block_height: u64,
    },
    Submitted {
        signature: Signature,
        last_valid_block_height: u64,
    },
    Confirmed {
        signature: Signature,
        slot: u64,
    },
}

impl WalletState {
    pub(crate) fn settle(&mut self, id: PendingId) {
        if self.pending.remove(&id).is_some() {
            self.settled_epoch = self.settled_epoch.wrapping_add(1);
        }
    }

    pub(crate) fn reserved_nullifiers(&self) -> HashSet<[u8; 32]> {
        self.pending
            .values()
            .flat_map(|entry| entry.spends.iter().copied())
            .collect()
    }

    pub(crate) fn insert_prepared(
        &mut self,
        wallet: u64,
        operation: Operation,
        unsigned: UnsignedMessage,
    ) -> PreparedTransaction {
        let id = self.begin_preparing(wallet, Vec::new());
        self.finish_preparing(id, operation, unsigned)
    }

    pub(crate) fn begin_preparing(&mut self, wallet: u64, spends: Vec<[u8; 32]>) -> PendingId {
        self.next_seq += 1;
        let id = PendingId {
            wallet,
            seq: self.next_seq,
        };
        self.pending.insert(
            id,
            PendingEntry {
                needs_indexing: true,
                spends,
                state: PendingState::Preparing,
            },
        );
        id
    }

    pub(crate) fn finish_preparing(
        &mut self,
        id: PendingId,
        operation: Operation,
        unsigned: UnsignedMessage,
    ) -> PreparedTransaction {
        let entry = self.pending.get_mut(&id).expect("preparing entry exists");
        entry.needs_indexing = operation.needs_indexing();
        entry.state = PendingState::Prepared {
            message: unsigned.message.clone(),
            last_valid_block_height: unsigned.last_valid_block_height,
        };
        PreparedTransaction::new(id, operation, unsigned)
    }
}

/// Drops a `Preparing` reservation if preparation fails or unwinds.
pub(crate) struct PreparingGuard<'a, R, I> {
    wallet: &'a Wallet<R, I>,
    id: Option<PendingId>,
}

impl<'a, R, I> PreparingGuard<'a, R, I> {
    pub(crate) fn new(wallet: &'a Wallet<R, I>, id: PendingId) -> Self {
        Self {
            wallet,
            id: Some(id),
        }
    }

    pub(crate) fn disarm(mut self) -> PendingId {
        self.id.take().expect("guard not disarmed")
    }
}

impl<R, I> Drop for PreparingGuard<'_, R, I> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.wallet.state().pending.remove(&id);
        }
    }
}

/// Transitions `Submitting -> Submitted` on error or unwind so reserved inputs
/// remain held until reconciled.
pub(crate) struct SubmittingGuard<'a, R, I> {
    wallet: &'a Wallet<R, I>,
    pending: Option<(PendingId, Signature, u64)>,
}

impl<'a, R, I> SubmittingGuard<'a, R, I> {
    pub(crate) fn new(
        wallet: &'a Wallet<R, I>,
        id: PendingId,
        signature: Signature,
        last_valid_block_height: u64,
    ) -> Self {
        Self {
            wallet,
            pending: Some((id, signature, last_valid_block_height)),
        }
    }

    pub(crate) fn disarm(mut self) {
        self.pending = None;
    }
}

impl<R, I> Drop for SubmittingGuard<'_, R, I> {
    fn drop(&mut self) {
        if let Some((id, signature, last_valid_block_height)) = self.pending.take() {
            if let Some(entry) = self.wallet.state().pending.get_mut(&id) {
                if matches!(entry.state, PendingState::Submitting) {
                    entry.state = PendingState::Submitted {
                        signature,
                        last_valid_block_height,
                    };
                }
            }
        }
    }
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    /// Cancel an unsent prepared transaction and release its reserved inputs.
    pub fn cancel(&self, id: PendingId) -> Result<(), WalletError> {
        let mut state = self.state();
        let entry = state
            .pending
            .get(&id)
            .ok_or(WalletError::UnknownPendingTransaction)?;
        if !matches!(entry.state, PendingState::Prepared { .. }) {
            return Err(WalletError::InvalidPendingState(
                "only an unsent prepared transaction can be cancelled",
            ));
        }
        state.pending.remove(&id);
        Ok(())
    }

    /// Assemble a wire-serialized [`VersionedTransaction`] with partial or full
    /// `(signer, signature)` pairs for external or sponsored broadcast.
    pub fn signed_transaction(
        &self,
        id: PendingId,
        signatures: &[(Pubkey, Signature)],
    ) -> Result<Vec<u8>, WalletError> {
        let mut state = self.state();
        let entry = state
            .pending
            .get_mut(&id)
            .ok_or(WalletError::UnknownPendingTransaction)?;
        let PendingState::Prepared {
            message,
            last_valid_block_height,
        } = &entry.state
        else {
            return Err(WalletError::InvalidPendingState(
                "transaction is no longer in Prepared state",
            ));
        };
        let slots = verify_partial_signatures(message, signatures)?;
        let fee_payer_sig = (slots[0] != Signature::default()).then_some(slots[0]);
        let bytes = wincode::serialize(&VersionedTransaction {
            signatures: slots,
            message: message.clone(),
        })
        .map_err(|err| WalletError::Client {
            message: format!("failed to serialize transaction: {err}"),
        })?;
        let last_valid_block_height = *last_valid_block_height;
        entry.state = match fee_payer_sig {
            Some(signature) => PendingState::Submitted {
                signature,
                last_valid_block_height,
            },
            None => PendingState::External {
                message: message.clone(),
                last_valid_block_height,
            },
        };
        Ok(bytes)
    }
}

pub(crate) fn signer_keys(message: &VersionedMessage) -> &[Pubkey] {
    &message.static_account_keys()[..usize::from(message.header().num_required_signatures)]
}

pub(crate) fn verify_ed25519(signer: &Pubkey, message: &[u8], signature: &Signature) -> bool {
    PublicKey::from_ed25519(&signer.to_bytes()).verify_message(message, signature.as_array())
}

pub(crate) fn verify_all_signatures(
    message: &VersionedMessage,
    signatures: &[Signature],
) -> Result<Vec<Signature>, WalletError> {
    let signers = signer_keys(message);
    if signatures.len() != signers.len() {
        return Err(WalletError::SignatureCountMismatch {
            expected: signers.len(),
            got: signatures.len(),
        });
    }
    let bytes = message.serialize();
    if !signers
        .iter()
        .zip(signatures)
        .all(|(signer, sig)| verify_ed25519(signer, &bytes, sig))
    {
        return Err(WalletError::SignatureInvalid);
    }
    Ok(signatures.to_vec())
}

fn verify_partial_signatures(
    message: &VersionedMessage,
    signatures: &[(Pubkey, Signature)],
) -> Result<Vec<Signature>, WalletError> {
    let signers = signer_keys(message);
    let bytes = message.serialize();
    let mut slots = vec![Signature::default(); signers.len()];
    let mut filled = vec![false; signers.len()];
    for (signer, signature) in signatures {
        let Some(index) = signers.iter().position(|key| key == signer) else {
            return Err(WalletError::SignatureInvalid);
        };
        if filled[index] || !verify_ed25519(signer, &bytes, signature) {
            return Err(WalletError::SignatureInvalid);
        }
        slots[index] = *signature;
        filled[index] = true;
    }
    Ok(slots)
}

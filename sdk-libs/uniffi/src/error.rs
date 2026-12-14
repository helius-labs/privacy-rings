//! Binding-level error type exported to Swift and Kotlin.
//!
//! Uses `reason` instead of `message` because Kotlin's `Exception` base class
//! already defines `message`.

use std::fmt;

use crate::types::mint_name;

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum WalletError {
    InsufficientPrivateBalance { requested: u64, available: u64 },
    MergeRequired { amount: u64, max_inputs: u64 },
    TooManyInputTrees { trees: u64, max_trees: u64 },
    AmountZero,
    NoPayments,
    NothingToMerge { mint: Option<String> },
    MergingDisabled,
    IndexerBehind { indexer_slot: u64, rpc_slot: u64 },
    UtxosAlreadySpent,
    UtxosReserved { amount: u64 },
    RecipientNotRegistered { recipient: String },
    RecipientKeysMismatch { recipient: String },
    RegistrationConflict { owner: String },
    AssetNotSupported { mint: String },
    InvalidPubkey { value: String },
    InvalidMaxSpendInputs { max_inputs: u64, limit: u64 },
    InvalidDerivationSignature,
    InvalidWalletKeys,
    SignatureInvalid,
    SignatureCountMismatch { expected: u64, got: u64 },
    UnknownPendingTransaction,
    InvalidPendingState { reason: String },
    ProverPolicyMissing,
    ProofMalformed,
    ProofInvalid,
    TransactionTooLarge,
    WalletClosed,
    Client { reason: String },
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WalletError {}

impl From<spr_wallet::WalletError> for WalletError {
    fn from(error: spr_wallet::WalletError) -> Self {
        use spr_wallet::WalletError as Core;
        match error {
            Core::InsufficientPrivateBalance {
                requested,
                available,
            } => Self::InsufficientPrivateBalance {
                requested,
                available,
            },
            Core::MergeRequired { amount, max_inputs } => Self::MergeRequired {
                amount,
                max_inputs: max_inputs as u64,
            },
            Core::TooManyInputTrees { trees, max_trees } => Self::TooManyInputTrees {
                trees: trees as u64,
                max_trees: max_trees as u64,
            },
            Core::AmountZero => Self::AmountZero,
            Core::NoPayments => Self::NoPayments,
            Core::NothingToMerge { mint } => Self::NothingToMerge {
                mint: mint_name(&mint),
            },
            Core::MergingDisabled => Self::MergingDisabled,
            Core::IndexerBehind {
                indexer_slot,
                rpc_slot,
            } => Self::IndexerBehind {
                indexer_slot,
                rpc_slot,
            },
            Core::UtxosAlreadySpent => Self::UtxosAlreadySpent,
            Core::UtxosReserved { amount } => Self::UtxosReserved { amount },
            Core::RecipientNotRegistered { recipient } => Self::RecipientNotRegistered {
                recipient: recipient.to_string(),
            },
            Core::RecipientKeysMismatch { recipient } => Self::RecipientKeysMismatch {
                recipient: recipient.to_string(),
            },
            Core::RegistrationConflict { owner } => Self::RegistrationConflict {
                owner: owner.to_string(),
            },
            Core::AssetNotSupported { mint } => Self::AssetNotSupported {
                mint: mint.to_string(),
            },
            Core::InvalidMaxSpendInputs { max_inputs, limit } => Self::InvalidMaxSpendInputs {
                max_inputs: max_inputs as u64,
                limit: limit as u64,
            },
            Core::InvalidDerivationSignature => Self::InvalidDerivationSignature,
            Core::InvalidWalletKeys => Self::InvalidWalletKeys,
            Core::SignatureInvalid => Self::SignatureInvalid,
            Core::SignatureCountMismatch { expected, got } => Self::SignatureCountMismatch {
                expected: expected as u64,
                got: got as u64,
            },
            Core::UnknownPendingTransaction => Self::UnknownPendingTransaction,
            Core::InvalidPendingState(reason) => Self::InvalidPendingState {
                reason: reason.to_string(),
            },
            Core::ProofMalformed => Self::ProofMalformed,
            Core::ProofInvalid => Self::ProofInvalid,
            Core::TransactionTooLarge => Self::TransactionTooLarge,
            Core::Client { message } => Self::Client { reason: message },
        }
    }
}

pub(crate) fn failed(reason: impl Into<String>) -> WalletError {
    WalletError::Client {
        reason: reason.into(),
    }
}

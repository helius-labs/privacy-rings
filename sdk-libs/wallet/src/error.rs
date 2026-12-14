use solana_instruction::error::InstructionError;
use solana_pubkey::Pubkey;
use solana_transaction_error::TransactionError as ChainError;
use spr_client::ClientError;
use spr_instruction::instruction::DepositBuildError;
use spr_interface::error::ShieldedPoolError;
use spr_keypair::KeypairError;
use spr_transaction::TransactionError;

/// Domain errors returned by [`Wallet`](crate::Wallet).
///
/// No variant carries secret key material, and `api-key=` query values are
/// redacted from [`WalletError::Client`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WalletError {
    #[error("private balance {available} does not cover {requested}")]
    InsufficientPrivateBalance { requested: u64, available: u64 },
    #[error("{amount} requires more than {max_inputs} UTXOs; merge first")]
    MergeRequired { amount: u64, max_inputs: usize },
    #[error("UTXOs span {trees} trees, at most {max_trees} allowed; merge first")]
    TooManyInputTrees { trees: usize, max_trees: usize },
    #[error("amount must be greater than zero")]
    AmountZero,
    #[error("spend must include at least one payment")]
    NoPayments,
    #[error("fewer than two free plain UTXOs of {mint} to merge")]
    NothingToMerge { mint: Pubkey },
    #[error("merging is not enabled for this account")]
    MergingDisabled,
    #[error("indexer is at slot {indexer_slot}, behind confirmed slot {rpc_slot}")]
    IndexerBehind { indexer_slot: u64, rpc_slot: u64 },
    #[error("a UTXO of this transaction is already spent")]
    UtxosAlreadySpent,
    #[error("only reserved UTXOs cover {amount}")]
    UtxosReserved { amount: u64 },
    #[error("recipient {recipient} has no registered shielded address")]
    RecipientNotRegistered { recipient: Pubkey },
    #[error("RPC and indexer disagree on shielded keys for {recipient}")]
    RecipientKeysMismatch { recipient: Pubkey },
    #[error("user registry holds different keys for {owner}")]
    RegistrationConflict { owner: Pubkey },
    #[error("mint {mint} is not supported by the shielded pool")]
    AssetNotSupported { mint: Pubkey },
    #[error("max_spend_inputs {max_inputs} is outside 1..={limit}")]
    InvalidMaxSpendInputs { max_inputs: usize, limit: usize },
    #[error("derivation signature does not verify")]
    InvalidDerivationSignature,
    #[error("wallet keys are malformed or do not match their public keys")]
    InvalidWalletKeys,
    #[error("signature is invalid")]
    SignatureInvalid,
    #[error("expected {expected} signatures, got {got}")]
    SignatureCountMismatch { expected: usize, got: usize },
    #[error("unknown or inactive pending transaction")]
    UnknownPendingTransaction,
    #[error("invalid pending transaction state: {0}")]
    InvalidPendingState(&'static str),
    #[error("prover response is not a valid proof of the pinned key")]
    ProofMalformed,
    #[error("proof verification failed")]
    ProofInvalid,
    #[error("transaction exceeds Solana v1 size or address limits")]
    TransactionTooLarge,
    #[error("{message}")]
    Client { message: String },
}

impl From<ClientError> for WalletError {
    fn from(failure: ClientError) -> Self {
        match failure {
            ClientError::Transaction(failure) => failure.into(),
            ClientError::UserRegistryKeysMismatch { owner }
            | ClientError::MergeViewingKeyMismatch { owner } => {
                Self::RegistrationConflict { owner }
            }
            ClientError::MergeEncryptionSchemeUnsupported { .. } => Self::MergingDisabled,
            ClientError::IndexerNotCaughtUp {
                required, indexed, ..
            } => Self::IndexerBehind {
                indexer_slot: indexed,
                rpc_slot: required,
            },
            ClientError::SolanaRpcTransaction { ref source, .. }
                if program_error(source.get_transaction_error().as_ref())
                    == Some(ShieldedPoolError::NullifierAlreadyQueued as u32) =>
            {
                Self::UtxosAlreadySpent
            }
            ClientError::ProofVerification(_) | ClientError::ProvingKeyMismatch { .. } => {
                Self::ProofInvalid
            }
            ClientError::ProofParse(_) | ClientError::MissingProvingKeySha256 { .. } => {
                Self::ProofMalformed
            }
            failure => Self::Client {
                message: client_message(&failure),
            },
        }
    }
}

impl From<KeypairError> for WalletError {
    fn from(failure: KeypairError) -> Self {
        ClientError::from(failure).into()
    }
}

impl From<DepositBuildError> for WalletError {
    fn from(failure: DepositBuildError) -> Self {
        ClientError::from(failure).into()
    }
}

impl From<TransactionError> for WalletError {
    fn from(failure: TransactionError) -> Self {
        match failure {
            TransactionError::InsufficientBalance {
                requested,
                available,
            } => Self::InsufficientPrivateBalance {
                requested,
                available,
            },
            TransactionError::SpendNeedsMerge { amount, max_inputs } => {
                Self::MergeRequired { amount, max_inputs }
            }
            TransactionError::TooManyInputTrees { got, max } => Self::TooManyInputTrees {
                trees: got,
                max_trees: max,
            },
            TransactionError::SpendNeedsExcludedUtxos { amount } => Self::UtxosReserved { amount },
            TransactionError::ZeroSpendAmount => Self::AmountZero,
            TransactionError::NothingToMerge { asset } => Self::NothingToMerge { mint: asset },
            failure => Self::Client {
                message: client_message(&ClientError::from(failure)),
            },
        }
    }
}

fn program_error(failure: Option<&ChainError>) -> Option<u32> {
    match failure? {
        ChainError::InstructionError(_, InstructionError::Custom(code)) => Some(*code),
        _ => None,
    }
}

/// True when `failure` proves preflight refused an unsent transaction (or
/// execution failed on chain). `AlreadyProcessed` and transport errors never
/// settle a send.
pub(crate) fn settles_the_send(failure: &ClientError) -> bool {
    matches!(failure, ClientError::SolanaRpcTransaction { source, .. }
        if !matches!(source.get_transaction_error(), None | Some(ChainError::AlreadyProcessed)))
}

pub(crate) fn client_message(error: &ClientError) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let cause_message = cause.to_string();
        if !message.contains(&cause_message) {
            message.push_str(": ");
            message.push_str(&cause_message);
        }
        source = cause.source();
    }
    redact_api_keys(&message)
}

pub(crate) fn redact_api_keys(message: &str) -> String {
    const PARAMETER: &str = "api-key=";
    let mut redacted = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(start) = rest.find(PARAMETER) {
        let (head, tail) = rest.split_at(start + PARAMETER.len());
        redacted.push_str(head);
        redacted.push_str("redacted");
        let end = tail
            .find(|c: char| c == '&' || c == ')' || c == '"' || c.is_whitespace())
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    redacted.push_str(rest);
    redacted
}

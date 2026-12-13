//! What a wallet call fails with: the wallet's own error, as it is.

pub use spr_wallet::WalletError;

/// See `spr_wallet::WalletError`. `Client` carries what has no variant of its
/// own, with `api-key=` values masked.
#[uniffi::remote(Error)]
pub enum WalletError {
    InsufficientPrivateBalance { requested: u64, available: u64 },
    MergeRequired { amount: u64, max_inputs: u64 },
    TooManyInputTrees { trees: u64, max_trees: u64 },
    AmountZero,
    NoOutputs,
    NothingToMerge { mint: Option<String> },
    MergingDisabled,
    IndexerBehind { indexer_slot: u64, rpc_slot: u64 },
    NotesAlreadySpent,
    NotesReserved { amount: u64 },
    RecipientNotRegistered { recipient: String },
    RegistrationConflict { owner: String },
    AssetNotSupported { mint: String },
    MintNotConfigured { mint: String },
    InvalidMint { mint: String },
    InvalidTokenProgram { mint: String, token_program: String },
    InvalidPubkey { value: String },
    InvalidMaxSpendInputs { max_inputs: u64, limit: u64 },
    InvalidDerivationSignature,
    InvalidWalletKeys,
    TransportFailed { message: String },
    SignatureInvalid,
    SignatureCountMismatch { expected: u64, got: u64 },
    TransactionOutcomeUnknown { signature: String, message: String },
    ProverPolicyMissing,
    ProofMalformed,
    ProofInvalid,
    UnsupportedCircuit,
    RpcUrlInsecure { url: String },
    IndexerUrlInsecure { url: String },
    ProverUrlInsecure { url: String },
    PoseidonInputCountInvalid { count: u64 },
    PoseidonInputLengthInvalid { index: u64, length: u64 },
    SignerMissing,
    SignerMismatch { wallet: String, signer: String },
    UnexpectedSigners { signers: Vec<String> },
    WalletClosed,
    Client { message: String },
}

/// A failure of the bindings themselves, or of a request they refuse.
pub(crate) fn failed(message: impl Into<String>) -> WalletError {
    WalletError::Client {
        message: message.into(),
    }
}

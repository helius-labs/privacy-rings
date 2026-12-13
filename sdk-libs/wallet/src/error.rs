//! What a wallet call reports when it fails. The bindings carry it as data,
//! so the application reads the fields instead of parsing a message.

use solana_instruction::error::InstructionError;
use solana_transaction_error::TransactionError as ChainError;
use spr_client::ClientError;
use spr_interface::error::ShieldedPoolError;
use spr_keypair::KeypairError;
use spr_program::instruction::DepositBuildError;
use spr_transaction::TransactionError;

/// Every failure a wallet call reports. Amounts are in base units, accounts
/// and mints base58. No variant carries key material, and no message a URL.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque))]
pub enum WalletError {
    /// The spendable notes of the asset do not cover `requested`.
    #[error("the private balance {available} does not cover {requested}")]
    InsufficientPrivateBalance { requested: u64, available: u64 },
    /// `amount` needs more than `max_inputs` notes, the most one spend
    /// takes. Merge first.
    #[error("{amount} takes more than {max_inputs} notes; merge first")]
    MergeRequired { amount: u64, max_inputs: u64 },
    /// The notes that cover the amount are on `trees` trees, and a spend
    /// takes notes from at most `max_trees`. Merge first.
    #[error("the notes are on {trees} trees, a spend takes {max_trees}; merge first")]
    TooManyInputTrees { trees: u64, max_trees: u64 },
    /// A spend of zero.
    #[error("the amount is zero")]
    AmountZero,
    /// A spend with no outputs.
    #[error("the spend has no outputs")]
    NoOutputs,
    /// Fewer than two notes of `mint` (`None` for SOL) are free to merge on
    /// any one tree.
    #[error("fewer than two notes of {} are free to merge", mint.as_deref().unwrap_or("SOL"))]
    NothingToMerge { mint: Option<String> },
    /// This account's user record does not enable merging:
    /// `prepare_merging(true)` turns it on.
    #[error("merging is not enabled for this account")]
    MergingDisabled,
    /// The indexer has persisted only `indexer_slot`, behind the RPC's
    /// confirmed `rpc_slot`, so the wallet's notes could include one already
    /// spent. Try again once it catches up.
    #[error("the indexer is at slot {indexer_slot}, behind confirmed slot {rpc_slot}")]
    IndexerBehind { indexer_slot: u64, rpc_slot: u64 },
    /// The chain already spent a note this transaction spends: the indexer
    /// was behind when it was prepared, or another session spent it. Prepare
    /// it again once the indexer has the spend.
    #[error("a note of this transaction is already spent")]
    NotesAlreadySpent,
    /// Only notes a prepared spend reserves would cover `amount`. Submit,
    /// confirm or release that spend first.
    #[error("only notes of a prepared spend cover {amount}")]
    NotesReserved { amount: u64 },
    /// `recipient` has not registered a shielded address. A public output
    /// pays it publicly.
    #[error("{recipient} has no shielded address")]
    RecipientNotRegistered { recipient: String },
    /// The user registry holds other keys for `owner`. The wallet never
    /// replaces them.
    #[error("the user registry holds other keys for {owner}")]
    RegistrationConflict { owner: String },
    /// The shielded pool has not registered `mint`, so it has no notes to
    /// spend or merge, or its registry entry does not decode. A deposit
    /// registers it, unless the pool's protocol config lets only its
    /// authority do so.
    #[error("the shielded pool has not registered mint {mint}")]
    AssetNotSupported { mint: String },
    /// `mint` is not in [`WalletConfig::mints`](crate::WalletConfig::mints),
    /// so the wallet does not know its token program.
    #[error("mint {mint} is not configured")]
    MintNotConfigured { mint: String },
    /// `mint` is not a base58 key.
    #[error("mint {mint} is not a base58 key")]
    InvalidMint { mint: String },
    /// The configured `token_program` of `mint` is neither SPL Token nor
    /// Token-2022.
    #[error("{token_program}, the token program of {mint}, is neither SPL Token nor Token-2022")]
    InvalidTokenProgram { mint: String, token_program: String },
    /// `value` is not a base58 public key.
    #[error("{value} is not a base58 public key")]
    InvalidPubkey { value: String },
    /// [`WalletConfig::max_spend_inputs`](crate::WalletConfig::max_spend_inputs)
    /// is `max_inputs`, outside 1 to `limit`.
    #[error("max_spend_inputs is {max_inputs}, outside 1 to {limit}")]
    InvalidMaxSpendInputs { max_inputs: u64, limit: u64 },
    /// The derivation signature is not the account's signature over the
    /// derivation message.
    #[error("the derivation signature does not verify")]
    InvalidDerivationSignature,
    /// The saved keys are malformed or do not match their public keys.
    #[error("the wallet keys are malformed")]
    InvalidWalletKeys,
    /// The Solana RPC client could not be built.
    #[error("{message}")]
    TransportFailed { message: String },
    /// A signature is not 64 bytes, not base58, or not the signer's signature
    /// over the message.
    #[error("a signature is invalid")]
    SignatureInvalid,
    /// [`Wallet::submit`](crate::Wallet::submit) received `got` signatures
    /// for `expected` signers.
    #[error("{got} signatures for {expected} signers")]
    SignatureCountMismatch { expected: u64, got: u64 },
    /// RPC history and the indexer could not establish a confirmed outcome.
    /// Keep the signature and check with
    /// [`Wallet::wait_for_transaction`](crate::Wallet::wait_for_transaction)
    /// again. An expired blockhash does not prove that the payment never
    /// succeeded.
    #[error("the outcome of {signature} is unknown: {message}")]
    TransactionOutcomeUnknown { signature: String, message: String },
    /// [`WalletConfig::prover_url`](crate::WalletConfig::prover_url) is not
    /// loopback and
    /// [`WalletConfig::prover_tee_network`](crate::WalletConfig::prover_tee_network)
    /// names no network to attest it against.
    #[error("the prover is not loopback and no TEE network is configured")]
    ProverPolicyMissing,
    /// The prover's response is not a proof of the pinned proving key.
    #[error("the prover's response is not a proof of the pinned key")]
    ProofMalformed,
    /// The proof does not verify against the pinned verifying key.
    #[error("the proof does not verify")]
    ProofInvalid,
    /// The merge's input count is not one a pinned key proves.
    #[error("no pinned key proves a merge of this many inputs")]
    UnsupportedCircuit,
    /// A plaintext Solana RPC URL off loopback. For a wrapper that checks the
    /// configured URLs: this crate hands every URL to the transport.
    #[error("the Solana RPC URL is plaintext off loopback")]
    RpcUrlInsecure { url: String },
    /// As [`Self::RpcUrlInsecure`], for the indexer URL.
    #[error("the indexer URL is plaintext off loopback")]
    IndexerUrlInsecure { url: String },
    /// As [`Self::RpcUrlInsecure`], for the prover.
    #[error("the prover URL is plaintext off loopback")]
    ProverUrlInsecure { url: String },
    /// Poseidon takes 1 to 12 inputs.
    #[error("Poseidon takes 1 to 12 inputs, not {count}")]
    PoseidonInputCountInvalid { count: u64 },
    /// Poseidon input `index` has `length` bytes; each input is 32.
    #[error("Poseidon input {index} has {length} bytes, not 32")]
    PoseidonInputLengthInvalid { index: u64, length: u64 },
    /// For a wrapper that holds the application's signer: the wallet was
    /// opened without one. The `prepare` methods work.
    #[error("the wallet has no signer")]
    SignerMissing,
    /// As [`Self::SignerMissing`]: the signer signs for `signer`, not for
    /// `wallet`.
    #[error("the signer signs for {signer}, not for {wallet}")]
    SignerMismatch { wallet: String, signer: String },
    /// As [`Self::SignerMissing`]: the transaction needs `signers`, not the
    /// wallet's account alone.
    #[error("the transaction needs other signers: {}", signers.join(", "))]
    UnexpectedSigners { signers: Vec<String> },
    /// For a wrapper whose wallet can be closed: it was.
    #[error("the wallet is closed")]
    WalletClosed,
    /// Any other failure of the Zolana client: the error and its causes,
    /// without key material, with `api-key` values masked.
    #[error("{message}")]
    Client { message: String },
}

impl From<ClientError> for WalletError {
    fn from(failure: ClientError) -> Self {
        match failure {
            ClientError::Transaction(failure) => failure.into(),
            ClientError::UserRegistryKeysMismatch { owner }
            | ClientError::MergeViewingKeyMismatch { owner } => Self::RegistrationConflict {
                owner: owner.to_string(),
            },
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
                Self::NotesAlreadySpent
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
            TransactionError::SpendNeedsMerge { amount, max_inputs } => Self::MergeRequired {
                amount,
                max_inputs: max_inputs as u64,
            },
            TransactionError::TooManyInputTrees { got, max } => Self::TooManyInputTrees {
                trees: got as u64,
                max_trees: max as u64,
            },
            TransactionError::SpendNeedsExcludedUtxos { amount } => Self::NotesReserved { amount },
            TransactionError::ZeroSpendAmount => Self::AmountZero,
            TransactionError::NothingToMerge { asset } => Self::NothingToMerge {
                mint: crate::asset::mint_name(&asset),
            },
            failure => Self::Client {
                message: client_message(&ClientError::from(failure)),
            },
        }
    }
}

/// A request the wallet refuses, or state it cannot use, said in words.
pub(crate) fn invalid(message: &str) -> WalletError {
    WalletError::Client {
        message: message.to_owned(),
    }
}

/// The custom error code of a failed instruction, such as the shielded pool's.
fn program_error(failure: Option<&ChainError>) -> Option<u32> {
    match failure? {
        ChainError::InstructionError(_, InstructionError::Custom(code)) => Some(*code),
        _ => None,
    }
}

/// Whether `failure` settles a send: the chain ran the transaction and
/// refused it, or refused it in simulation, so it was never sent. A
/// simulation that found it already processed does not settle it, since it
/// may have landed; nor does any other failure, which may have come after
/// the transaction went out.
pub(crate) fn settles_the_send(failure: &ClientError) -> bool {
    matches!(failure, ClientError::SolanaRpcTransaction { source, .. }
    if !matches!(
        source.get_transaction_error(),
        None | Some(ChainError::AlreadyProcessed)
    ))
}

/// The error and its causes, so a failed request says why it failed (DNS,
/// connection, TLS). Client and transaction errors describe what failed
/// without key material; keep it that way when adding variants. Request
/// errors name their URL, so `api-key` values are masked.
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

fn redact_api_keys(message: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_every_api_key_in_a_message() {
        assert_eq!(
            redact_api_keys("url (https://h/?a=1&api-key=k&b=2) and api-key=k"),
            "url (https://h/?a=1&api-key=redacted&b=2) and api-key=redacted"
        );
    }

    #[test]
    fn sdk_errors_keep_their_data() {
        assert_eq!(
            WalletError::from(ClientError::Transaction(
                TransactionError::SpendNeedsMerge {
                    amount: 7,
                    max_inputs: 5
                }
            )),
            WalletError::MergeRequired {
                amount: 7,
                max_inputs: 5
            }
        );
        assert_eq!(
            WalletError::from(ClientError::ProofVerification("x".into())),
            WalletError::ProofInvalid
        );
        assert_eq!(
            WalletError::from(ClientError::IndexerNotCaughtUp {
                required: 100,
                indexed: 90,
                attempts: 6
            }),
            WalletError::IndexerBehind {
                indexer_slot: 90,
                rpc_slot: 100
            }
        );
        let owner = solana_address::Address::new_unique();
        assert_eq!(
            WalletError::from(ClientError::MergeEncryptionSchemeUnsupported { owner }),
            WalletError::MergingDisabled
        );
        assert_eq!(
            WalletError::from(ClientError::MergeViewingKeyMismatch { owner }),
            WalletError::RegistrationConflict {
                owner: owner.to_string()
            }
        );
        assert_eq!(
            WalletError::from(TransactionError::NothingToMerge {
                asset: spr_transaction::SOL_MINT
            }),
            WalletError::NothingToMerge { mint: None }
        );
        assert!(matches!(
            WalletError::from(ClientError::Rpc("api-key=k".into())),
            WalletError::Client { message } if message.contains("api-key=redacted")
        ));
    }

    #[test]
    fn a_message_names_the_data_and_no_url() {
        assert_eq!(
            WalletError::NothingToMerge { mint: None }.to_string(),
            "fewer than two notes of SOL are free to merge"
        );
        assert_eq!(
            WalletError::UnexpectedSigners {
                signers: vec!["a".into(), "b".into()]
            }
            .to_string(),
            "the transaction needs other signers: a, b"
        );
        let url = "http://rpc.example/?api-key=k".to_owned();
        assert!(!WalletError::RpcUrlInsecure { url }
            .to_string()
            .contains("api-key"));
    }
}

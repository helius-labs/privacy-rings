//! What a wallet call fails with.

use spr_client::ClientError;
use spr_transaction::TransactionError;

/// A failure of a wallet call. Kotlin throws it as `WalletException`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum WalletError {
    /// Not a base58 Solana address.
    InvalidAddress { address: String },
    /// Not the account's Ed25519 signature over `derivationMessage`.
    InvalidDerivationSignature,
    /// Saved keys that are malformed, or a private key that does not yield
    /// the public key saved beside it.
    InvalidWalletKeys,
    /// The indexer has not reached the slot the Solana RPC is at, after
    /// about ten seconds of asking. A read now could miss a spend.
    IndexerBehind { indexer_slot: u64, rpc_slot: u64 },
    /// `discard` was called.
    WalletClosed,
    /// A spend from a wallet opened without a prover.
    NoProver,
    /// The account a private transfer names has no shielded address in the
    /// user registry: nothing can be sent to it privately.
    RecipientNotRegistered,
    /// Not a shielded address.
    InvalidShieldedAddress,
    /// The wallet holds less of the asset than a spend asks for, in base
    /// units. `available` is zero for an asset it holds none of.
    InsufficientBalance { requested: u64, available: u64 },
    /// The wallet holds the amount, in more UTXOs than one spend takes:
    /// `max_inputs` of them do not cover it. Merging them first does.
    SpendNeedsMerge { amount: u64, max_inputs: u32 },
    /// The user registry's record of this account holds other keys, so
    /// there is no registration step to build: `registrationStatus` is
    /// `Conflict`.
    RegistrationConflict,
    /// A request the wallet cannot build a transaction from.
    InvalidRequest { reason: String },
    /// Any other failure of the Zolana client, a failed request included:
    /// the error and its causes, without key material, with `api-key`
    /// values masked.
    Client { reason: String },
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Client { reason } => formatter.write_str(reason),
            other => write!(formatter, "{other:?}"),
        }
    }
}

impl std::error::Error for WalletError {}

impl From<ClientError> for WalletError {
    fn from(failure: ClientError) -> Self {
        match failure {
            ClientError::IndexerNotCaughtUp {
                required, indexed, ..
            } => Self::IndexerBehind {
                indexer_slot: indexed,
                rpc_slot: required,
            },
            ClientError::InsufficientBalance {
                requested,
                available,
            }
            | ClientError::Transaction(TransactionError::InsufficientBalance {
                requested,
                available,
            }) => Self::InsufficientBalance {
                requested,
                available,
            },
            ClientError::Transaction(TransactionError::SpendNeedsMerge { amount, max_inputs }) => {
                Self::SpendNeedsMerge {
                    amount,
                    max_inputs: u32::try_from(max_inputs).unwrap_or(u32::MAX),
                }
            }
            ClientError::UserRegistryKeysMismatch { .. }
            | ClientError::UserRegistryNullifierKeyMismatch { .. } => Self::RegistrationConflict,
            failure => Self::Client {
                reason: described(&failure),
            },
        }
    }
}

impl From<TransactionError> for WalletError {
    fn from(failure: TransactionError) -> Self {
        ClientError::from(failure).into()
    }
}

/// An error and its causes in one line. A request error names its URL, so
/// `api-key` values are masked, as the SDK masks them in its own errors.
pub(crate) fn described(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_message = cause.to_string();
        if !message.contains(&cause_message) {
            message.push_str(": ");
            message.push_str(&cause_message);
        }
        source = cause.source();
    }
    spr_api::redact_api_key(&message).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spend_the_wallet_cannot_make_says_which_way() {
        let short = TransactionError::InsufficientBalance {
            requested: 5,
            available: 3,
        };
        assert_eq!(
            WalletError::from(short),
            WalletError::InsufficientBalance {
                requested: 5,
                available: 3
            }
        );
        let scattered = TransactionError::SpendNeedsMerge {
            amount: 9,
            max_inputs: 4,
        };
        assert_eq!(
            WalletError::from(scattered),
            WalletError::SpendNeedsMerge {
                amount: 9,
                max_inputs: 4
            }
        );
    }

    #[test]
    fn a_failure_names_no_api_key() {
        let failure = ClientError::Rpc("POST https://h/?a=1&api-key=k&b=2 failed".into());
        let WalletError::Client { reason } = WalletError::from(failure) else {
            panic!("a typed failure");
        };
        assert!(reason.contains("api-key=redacted&b=2"), "{reason}");
        assert!(!reason.contains("api-key=k"), "{reason}");
    }
}

//! What a wallet call fails with.

use spr_client::ClientError;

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
    /// A shielded address whose account registered other keys: a stale or
    /// altered copy. Sent to, the funds would go to keys nobody holds.
    RecipientKeysMismatch,
    /// Not a shielded address.
    InvalidShieldedAddress,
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
            failure => Self::Client {
                reason: described(&failure),
            },
        }
    }
}

impl From<spr_transaction::TransactionError> for WalletError {
    fn from(failure: spr_transaction::TransactionError) -> Self {
        ClientError::from(failure).into()
    }
}

/// An error and its causes in one line. A request error names its URL, so
/// `api-key` values are masked.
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
    mask_api_keys(&message)
}

/// Whatever the letters' case, as the SDK masks them.
fn mask_api_keys(message: &str) -> String {
    const PARAMETER: &str = "api-key=";
    let mut masked = String::with_capacity(message.len());
    let mut rest = message;
    // ASCII lowercasing keeps every byte offset.
    while let Some(start) = rest.to_ascii_lowercase().find(PARAMETER) {
        let (head, tail) = rest.split_at(start + PARAMETER.len());
        masked.push_str(head);
        masked.push_str("redacted");
        let end = tail
            .find(|c: char| c == '&' || c == ')' || c == '"' || c.is_whitespace())
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    masked.push_str(rest);
    masked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_every_api_key_in_a_message() {
        assert_eq!(
            mask_api_keys("url (https://h/?a=1&api-key=k&b=2) and API-Key=k"),
            "url (https://h/?a=1&api-key=redacted&b=2) and API-Key=redacted"
        );
    }
}

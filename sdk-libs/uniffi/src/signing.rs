//! A transaction from a prepared message and its signatures, for an
//! application or a sponsor that sends it itself.

use solana_address::Address;
use solana_message::VersionedMessage;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;

use crate::{
    error::{failed, WalletError},
    types::TransactionSignature,
};

/// The transaction of `message`, a `PreparedTransaction`'s, with `signatures`
/// in their signers' slots: the bytes an RPC or a sponsor takes.
///
/// A signer without a signature keeps an empty slot for whoever signs next,
/// as a sponsor does.
///
/// Fails when `message` is not exactly one well-formed version 1 message,
/// when a signature is not of one of its signers, and when one does not
/// verify: a transaction that would be refused is not handed on.
#[uniffi::export]
pub fn signed_transaction(
    message: Vec<u8>,
    signatures: Vec<TransactionSignature>,
) -> Result<Vec<u8>, WalletError> {
    let parsed: VersionedMessage =
        wincode::deserialize(&message).map_err(|_| failed("not a transaction message"))?;
    if !matches!(parsed, VersionedMessage::V1(_)) {
        return Err(failed("not a version 1 transaction message"));
    }
    // The reader takes a message with bytes after it, and one whose header
    // counts more signers than it has accounts. The transaction carries the
    // message as it serializes, so that is what the signatures must be of.
    parsed
        .sanitize()
        .map_err(|_| failed("not a well-formed transaction message"))?;
    if parsed.serialize() != message {
        return Err(failed("bytes beside the transaction message"));
    }
    let required = usize::from(parsed.header().num_required_signatures);
    let signers = parsed
        .static_account_keys()
        .get(..required)
        .ok_or_else(|| failed("a message with fewer accounts than signers"))?;
    let mut slots = vec![Signature::default(); required];
    for given in &signatures {
        let signer: Address = given
            .signer
            .parse()
            .map_err(|_| WalletError::InvalidPubkey {
                value: given.signer.clone(),
            })?;
        let slot = signers
            .iter()
            .position(|key| *key == signer)
            .ok_or_else(|| failed("a signature of an account that does not sign this message"))?;
        let signature = Signature::try_from(given.signature.as_slice())
            .map_err(|_| WalletError::SignatureInvalid)?;
        if !signature.verify(signer.as_ref(), &message) {
            return Err(WalletError::SignatureInvalid);
        }
        slots[slot] = signature;
    }
    let transaction = VersionedTransaction {
        signatures: slots,
        message: parsed,
    };
    wincode::serialize(&transaction).map_err(|_| failed("the transaction does not serialize"))
}

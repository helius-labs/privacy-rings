//! Experimental post-quantum transaction format: one non-interactive ML-KEM
//! key exchange per sender-recipient pair, then AES alone for every output.
//!
//! - [`KeyExchangeMessage`] is the published exchange. A sender puts it in a
//!   transaction's `messages`, tagged for the recipient like an output.
//! - [`PairedConfidential`] encrypts the confidential output plaintext under
//!   the pair secret. It is 33 bytes smaller than the X25519 `Confidential`
//!   output, which embeds the recipient viewing key.
//! - [`PairedEncryption`] encrypts a finalized transaction in this format and
//!   publishes an exchange for each recipient the sender has no secret for.
//!
//! PQ keys and pair secrets are supplied separately from shielded addresses.
//! Wallet scanning, shielded addresses and Solana program scheme recognition
//! are not integrated.

mod message;
mod output;
mod transaction;

pub use message::KeyExchangeMessage;
pub use output::{PairedConfidential, PairedEncode};
pub use transaction::{OutputOwnerKey, PairedEncryption, PairedProofInputs};

use borsh::BorshDeserialize;
use spr_event::{MessageData, OutputDataEncoding};

use crate::{EncryptedScheme, TransactionError};

fn encrypted_message(
    scheme: EncryptedScheme,
    view_tag: [u8; 32],
    body: &[u8],
) -> Result<MessageData, TransactionError> {
    let blob = [[scheme.as_byte()].as_slice(), body].concat();
    let data = borsh::to_vec(&OutputDataEncoding::Encrypted(blob))
        .map_err(|error| TransactionError::Serialize(error.to_string()))?;
    Ok(MessageData { view_tag, data })
}

/// The scheme and the body that follows its byte.
fn encrypted_body(data: &[u8]) -> Result<(EncryptedScheme, Vec<u8>), TransactionError> {
    let OutputDataEncoding::Encrypted(mut blob) = OutputDataEncoding::try_from_slice(data)
        .map_err(|error| TransactionError::Deserialize(error.to_string()))?
    else {
        return Err(TransactionError::MissingEncryptionContext);
    };
    let &scheme_byte = blob.first().ok_or(TransactionError::MissingOutput)?;
    blob.drain(..1);
    Ok((EncryptedScheme::from_byte(scheme_byte)?, blob))
}

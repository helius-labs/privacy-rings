use spr_event::MessageData;
use spr_keypair::{constants::SALT_LEN, key_exchange::PairSecret};

use super::{encrypted_body, encrypted_message};
use crate::{
    serialization::confidential::ConfidentialOutputPlaintext, EncryptedScheme, TransactionError,
};

pub struct PairedEncode<'a> {
    pub pair_secret: &'a PairSecret,
    pub salt: [u8; SALT_LEN],
    pub slot_index: u32,
}

/// The confidential output plaintext encrypted with AES-256-CTR under a pair
/// secret. The ciphertext is exactly as long as the plaintext.
pub struct PairedConfidential;

impl PairedConfidential {
    pub fn encode_plaintext(
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &PairedEncode<'_>,
    ) -> Result<MessageData, TransactionError> {
        let ciphertext = cx.pair_secret.encrypt(
            &plaintext.serialize()?,
            &context(&view_tag, cx.salt, cx.slot_index),
        )?;
        encrypted_message(EncryptedScheme::ConfidentialPaired, view_tag, &ciphertext)
    }

    /// The ciphertext carries no authentication tag. A wrong secret, salt,
    /// slot or owner tag yields a plaintext that fails to parse or does not
    /// hash to the output's commitment, which the caller must check.
    pub fn decode(
        message: &MessageData,
        pair_secret: &PairSecret,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<ConfidentialOutputPlaintext, TransactionError> {
        let (scheme, ciphertext) = encrypted_body(&message.data)?;
        if scheme != EncryptedScheme::ConfidentialPaired {
            return Err(TransactionError::BadDiscriminator(scheme.as_byte()));
        }
        let plaintext =
            pair_secret.decrypt(&ciphertext, &context(&message.view_tag, salt, slot_index))?;
        ConfidentialOutputPlaintext::deserialize(&plaintext)
    }
}

/// The random per-transaction salt keeps the keystream of one pair secret from
/// repeating across transactions, the slot index within one.
fn context(view_tag: &[u8; 32], salt: [u8; SALT_LEN], slot_index: u32) -> Vec<u8> {
    [
        salt.as_slice(),
        slot_index.to_be_bytes().as_slice(),
        view_tag.as_slice(),
    ]
    .concat()
}

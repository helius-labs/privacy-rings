//! Confidential outputs under AES-256-CTR alone. Each body opens with the
//! sender's `sender_index` into the transaction's senders; the scheme byte
//! tells the recipient where the key comes from:
//!
//! ```text
//! ConfidentialAes      = sender_index || AES-256-CTR(tx_key, salt, slot, plaintext)
//! DecryptionServiceAes = sender_index || encrypted_utxo_key || AES-256-CTR(utxo_key, salt, slot, plaintext)
//! ```
//!
//! A `ConfidentialAes` recipient derives `tx_key` from the pair secret of the
//! sender. A `DecryptionServiceAes` output is keyed by a UTXO key the
//! decryption service issued, which the sender wraps under its own `tx_key`.

use spr_event::MessageData;
use spr_keypair::{
    constants::SALT_LEN,
    v2::{TxKey, TX_KEY_LEN},
};

use super::{confidential::ConfidentialOutputPlaintext, encrypted_body, encrypted_message};
use crate::{EncryptedScheme, TransactionError};

pub struct ConfidentialAesEncode<'a> {
    pub sender_index: u8,
    /// The key for the output owner's slots in this transaction.
    pub tx_key: &'a TxKey,
    pub salt: [u8; SALT_LEN],
    pub slot_index: u32,
}

pub struct ConfidentialAes {
    /// Resolves to the sender whose pair secret `tx_key` derives from.
    pub sender_index: u8,
    ciphertext: Vec<u8>,
}

impl ConfidentialAes {
    pub fn encode_plaintext(
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &ConfidentialAesEncode<'_>,
    ) -> Result<MessageData, TransactionError> {
        let ciphertext = cx
            .tx_key
            .encrypt_slot(&plaintext.serialize()?, cx.salt, cx.slot_index)?;
        encrypted_message(
            EncryptedScheme::ConfidentialAes,
            cx.sender_index,
            view_tag,
            &ciphertext,
        )
    }

    pub fn decode(message: &MessageData) -> Result<Self, TransactionError> {
        let (sender_index, ciphertext) = encrypted_body(message, EncryptedScheme::ConfidentialAes)?;
        Ok(Self {
            sender_index,
            ciphertext,
        })
    }

    pub fn decrypt(
        &self,
        tx_key: &TxKey,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<ConfidentialOutputPlaintext, TransactionError> {
        decrypt_slot(&self.ciphertext, tx_key, salt, slot_index)
    }
}

pub struct DecryptionServiceAesEncode<'a> {
    pub sender_index: u8,
    /// The UTXO key the decryption service issued for the output's owner.
    pub utxo_key: &'a TxKey,
    /// The sender's own `tx_key`, the key of its change outputs.
    pub sender_key: &'a TxKey,
    /// The salt the decryption service drew with `utxo_key`.
    pub salt: [u8; SALT_LEN],
    pub slot_index: u32,
}

pub struct DecryptionServiceAes {
    /// Resolves to the sender. Its owner tag is the tag the recipient names to
    /// the decryption service to have the output decrypted.
    pub sender_index: u8,
    encrypted_utxo_key: [u8; TX_KEY_LEN],
    ciphertext: Vec<u8>,
}

impl DecryptionServiceAes {
    pub fn encode_plaintext(
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &DecryptionServiceAesEncode<'_>,
    ) -> Result<MessageData, TransactionError> {
        let encrypted_utxo_key =
            cx.sender_key
                .wrap_utxo_key(cx.utxo_key, cx.salt, cx.slot_index)?;
        let ciphertext =
            cx.utxo_key
                .encrypt_slot(&plaintext.serialize()?, cx.salt, cx.slot_index)?;
        encrypted_message(
            EncryptedScheme::DecryptionServiceAes,
            cx.sender_index,
            view_tag,
            &[encrypted_utxo_key.as_slice(), &ciphertext].concat(),
        )
    }

    pub fn decode(message: &MessageData) -> Result<Self, TransactionError> {
        let (sender_index, body) = encrypted_body(message, EncryptedScheme::DecryptionServiceAes)?;
        let (encrypted_utxo_key, ciphertext) =
            body.split_first_chunk::<TX_KEY_LEN>()
                .ok_or(TransactionError::InvalidLength {
                    expected: TX_KEY_LEN,
                    actual: body.len(),
                })?;
        Ok(Self {
            sender_index,
            encrypted_utxo_key: *encrypted_utxo_key,
            ciphertext: ciphertext.to_vec(),
        })
    }

    /// What the recipient sends to the decryption service to have the output
    /// decrypted.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Sender side: the UTXO key, recovered with the sender's own `tx_key`
    /// without the service.
    pub fn utxo_key(
        &self,
        sender_key: &TxKey,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<TxKey, TransactionError> {
        Ok(sender_key.unwrap_utxo_key(&self.encrypted_utxo_key, salt, slot_index)?)
    }

    pub fn decrypt(
        &self,
        utxo_key: &TxKey,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<ConfidentialOutputPlaintext, TransactionError> {
        decrypt_slot(&self.ciphertext, utxo_key, salt, slot_index)
    }
}

/// The ciphertext carries no authentication tag. A wrong key, salt or slot
/// yields a plaintext that fails to parse or does not hash to the output's
/// commitment, which the caller must check.
fn decrypt_slot(
    ciphertext: &[u8],
    key: &TxKey,
    salt: [u8; SALT_LEN],
    slot_index: u32,
) -> Result<ConfidentialOutputPlaintext, TransactionError> {
    ConfidentialOutputPlaintext::deserialize(&key.decrypt_slot(ciphertext, salt, slot_index)?)
}

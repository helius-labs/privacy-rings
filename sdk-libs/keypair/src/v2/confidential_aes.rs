//! ConfidentialAes: AES-256-CTR under a per-transaction key derived from a
//! pair secret, in place of the ECDH input of the X25519 key derivation.
//!
//! ```text
//! tx_key = HKDF-SHA3-512(salt = first_nullifier, IKM = pair_secret,
//!                        info = "TSPP/aes/tx_key" || owner_tag, L = 32)
//! okm    = HKDF-SHA3-512(salt = none, IKM = tx_key,
//!                        info = "TSPP/aes/tx" || salt || u32_be(slot), L = 44)
//! ```
//!
//! A decryption service output is keyed by a UTXO key the service issued. The
//! sender wraps it under its own `tx_key` (`sender_key`) so it can reopen the
//! output from its view root alone:
//!
//! ```text
//! mask               = HKDF-SHA3-512(salt = none, IKM = sender_key,
//!                                    info = "TSPP/aes/utxo_key" || salt || u32_be(slot), L = 32)
//! encrypted_utxo_key = utxo_key XOR mask
//! ```
//!
//! AES-CTR carries no authentication tag: the reader checks the plaintext
//! against the output's proof-verified commitment.

use hkdf::Hkdf;
use sha3::Sha3_512;
use zeroize::Zeroizing;

use super::{
    derivation::{INFO_AES_TX, INFO_AES_TX_KEY, INFO_AES_UTXO_KEY},
    view_root::PairSecret,
};
use crate::{
    constants::{CTR_NONCE_LEN, SALT_LEN},
    encryption::ctr_apply,
    KeypairError,
};

pub const TX_KEY_LEN: usize = 32;

/// Opens one owner's slots in one transaction. Disclosing a transaction takes
/// the `TxKey` of each owner in it.
#[derive(Clone)]
pub struct TxKey {
    secret: Zeroizing<[u8; TX_KEY_LEN]>,
}

impl PairSecret {
    /// The key for the slots of `owner_tag` in the transaction whose input
    /// slot 0 publishes `first_nullifier`. The sender's own slots use the pair
    /// secret for its own owner tag.
    pub fn tx_key(
        &self,
        first_nullifier: &[u8; 32],
        owner_tag: &[u8; 32],
    ) -> Result<TxKey, KeypairError> {
        let mut secret = Zeroizing::new([0u8; TX_KEY_LEN]);
        Hkdf::<Sha3_512>::new(Some(first_nullifier), self.secret_bytes().as_slice())
            .expand_multi_info(&[INFO_AES_TX_KEY, owner_tag], secret.as_mut_slice())
            .map_err(|_| KeypairError::Hkdf)?;
        Ok(TxKey { secret })
    }
}

impl TxKey {
    pub fn from_bytes(secret: &[u8; TX_KEY_LEN]) -> Self {
        Self {
            secret: Zeroizing::new(*secret),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; TX_KEY_LEN]> {
        self.secret.clone()
    }

    /// `salt` is the transaction's salt and `slot_index` the ciphertext
    /// ordinal. The pair must not repeat under one key: it fully determines
    /// the keystream, and CTR keystream reuse leaks the XOR of two plaintexts.
    pub fn encrypt_slot(
        &self,
        plaintext: &[u8],
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<Vec<u8>, KeypairError> {
        let mut okm = Zeroizing::new([0u8; 32 + CTR_NONCE_LEN]);
        Hkdf::<Sha3_512>::new(None, self.secret.as_slice())
            .expand_multi_info(
                &[INFO_AES_TX, &salt, &slot_index.to_be_bytes()],
                okm.as_mut_slice(),
            )
            .map_err(|_| KeypairError::Hkdf)?;
        let (key, nonce) = okm
            .as_slice()
            .split_first_chunk::<32>()
            .ok_or(KeypairError::Hkdf)?;
        let mut buffer = plaintext.to_vec();
        ctr_apply(
            key,
            nonce.try_into().map_err(|_| KeypairError::Hkdf)?,
            &mut buffer,
        );
        Ok(buffer)
    }

    /// CTR is its own inverse. A wrong key, salt or slot is not an error here;
    /// it yields unrelated bytes.
    pub fn decrypt_slot(
        &self,
        ciphertext: &[u8],
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<Vec<u8>, KeypairError> {
        self.encrypt_slot(ciphertext, salt, slot_index)
    }

    /// Sender side, with `self` the sender's own `tx_key`: wraps the UTXO key
    /// of the output in `slot_index`. Each slot gets its own mask, so a UTXO
    /// key repeated across one recipient's slots wraps to unrelated bytes.
    pub fn wrap_utxo_key(
        &self,
        utxo_key: &TxKey,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<[u8; TX_KEY_LEN], KeypairError> {
        Ok(*self.mask_utxo_key(&utxo_key.secret, salt, slot_index)?)
    }

    /// The wrap carries no authentication tag: a wrong key, salt or slot
    /// yields an unrelated key, caught when the output fails its commitment.
    pub fn unwrap_utxo_key(
        &self,
        encrypted_utxo_key: &[u8; TX_KEY_LEN],
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<TxKey, KeypairError> {
        Ok(TxKey {
            secret: self.mask_utxo_key(encrypted_utxo_key, salt, slot_index)?,
        })
    }

    fn mask_utxo_key(
        &self,
        key: &[u8; TX_KEY_LEN],
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<Zeroizing<[u8; TX_KEY_LEN]>, KeypairError> {
        let mut masked = Zeroizing::new([0u8; TX_KEY_LEN]);
        Hkdf::<Sha3_512>::new(None, self.secret.as_slice())
            .expand_multi_info(
                &[INFO_AES_UTXO_KEY, &salt, &slot_index.to_be_bytes()],
                masked.as_mut_slice(),
            )
            .map_err(|_| KeypairError::Hkdf)?;
        masked
            .iter_mut()
            .zip(key)
            .for_each(|(masked, key)| *masked ^= key);
        Ok(masked)
    }
}

//! The key exchange message: hands a sender's pair secret to one recipient.
//! It is published under [`EncryptedScheme::KeyExchange`] with the
//! recipient's owner tag as its view tag and the sender's `sender_index`.

use spr_event::MessageData;
use spr_keypair::{
    v2::{
        MlKemKeypair, MlKemPubkey, PairSecret, ENCRYPTED_PAIR_SECRET_LEN,
        ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_512_CIPHERTEXT_LEN, ML_KEM_768_CIPHERTEXT_LEN,
    },
    KeyVersion, ViewingScheme,
};
use wincode::{SchemaRead, SchemaWrite};

use super::{encrypted_body, encrypted_message};
use crate::{EncryptedScheme, TransactionError};

/// An ML-KEM ciphertext behind its one-byte [`ViewingScheme::tag`]; the
/// wincode tags must equal those. The scheme fixes the length, so the
/// ciphertext carries no length prefix.
#[derive(SchemaWrite, SchemaRead, Clone, Debug, PartialEq, Eq)]
#[wincode(tag_encoding = "u8")]
enum KemCiphertext {
    #[wincode(tag = 5)]
    MlKem512(Box<[u8; ML_KEM_512_CIPHERTEXT_LEN]>),
    #[wincode(tag = 6)]
    MlKem768(Box<[u8; ML_KEM_768_CIPHERTEXT_LEN]>),
    #[wincode(tag = 7)]
    MlKem1024(Box<[u8; ML_KEM_1024_CIPHERTEXT_LEN]>),
}

impl KemCiphertext {
    fn new(scheme: ViewingScheme, bytes: Vec<u8>) -> Result<Self, TransactionError> {
        match scheme {
            ViewingScheme::MlKem512 => boxed(bytes).map(Self::MlKem512),
            ViewingScheme::MlKem768 => boxed(bytes).map(Self::MlKem768),
            ViewingScheme::MlKem1024 => boxed(bytes).map(Self::MlKem1024),
            ViewingScheme::X25519 => Err(TransactionError::BadDiscriminator(scheme.tag())),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlKem512(bytes) => bytes.as_slice(),
            Self::MlKem768(bytes) => bytes.as_slice(),
            Self::MlKem1024(bytes) => bytes.as_slice(),
        }
    }
}

fn boxed<const N: usize>(bytes: Vec<u8>) -> Result<Box<[u8; N]>, TransactionError> {
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| TransactionError::InvalidLength {
            expected: N,
            actual: bytes.len(),
        })
}

#[derive(SchemaWrite, SchemaRead, Clone, Debug, PartialEq, Eq)]
pub struct KeyExchangeMessage {
    kem_ciphertext: KemCiphertext,
    encrypted_pair_secret: [u8; ENCRYPTED_PAIR_SECRET_LEN],
}

impl KeyExchangeMessage {
    /// `sender` is the public key the message's `sender_index` resolves to.
    pub fn new(
        recipient_pubkey: &MlKemPubkey,
        pair_secret: &PairSecret,
        sender: &[u8; 32],
        recipient_owner_tag: &[u8; 32],
    ) -> Result<Self, TransactionError> {
        let (kem_ciphertext, encrypted_pair_secret) =
            recipient_pubkey.wrap_pair_secret(pair_secret, sender, recipient_owner_tag)?;
        Ok(Self {
            kem_ciphertext: KemCiphertext::new(recipient_pubkey.scheme(), kem_ciphertext)?,
            encrypted_pair_secret,
        })
    }

    /// Recipient side: the pair secret `sender` handed over.
    pub fn accept(
        &self,
        recipient: &MlKemKeypair,
        sender: &[u8; 32],
        recipient_owner_tag: &[u8; 32],
    ) -> Result<PairSecret, TransactionError> {
        Ok(recipient.unwrap_pair_secret(
            self.kem_ciphertext.as_bytes(),
            &self.encrypted_pair_secret,
            sender,
            recipient_owner_tag,
        )?)
    }

    pub fn scheme(&self) -> ViewingScheme {
        match self.kem_ciphertext {
            KemCiphertext::MlKem512(_) => ViewingScheme::MlKem512,
            KemCiphertext::MlKem768(_) => ViewingScheme::MlKem768,
            KemCiphertext::MlKem1024(_) => ViewingScheme::MlKem1024,
        }
    }

    pub fn serialize(&self) -> Result<Vec<u8>, TransactionError> {
        Ok(wincode::serialize(self)?)
    }

    /// Rejects an unknown scheme, and a body shorter or longer than its
    /// scheme fixes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, TransactionError> {
        let &scheme = bytes.first().ok_or(TransactionError::InvalidLength {
            expected: 1,
            actual: 0,
        })?;
        ViewingScheme::from_tag(scheme)
            .filter(|scheme| scheme.version() == KeyVersion::V2)
            .ok_or(TransactionError::BadDiscriminator(scheme))?;
        Ok(wincode::deserialize_exact(bytes)?)
    }

    pub fn encode(
        &self,
        sender_index: u8,
        recipient_owner_tag: [u8; 32],
    ) -> Result<MessageData, TransactionError> {
        encrypted_message(
            EncryptedScheme::KeyExchange,
            sender_index,
            recipient_owner_tag,
            &self.serialize()?,
        )
    }

    /// The message and its `sender_index`, which the caller resolves to the
    /// `sender` that [`Self::accept`] takes.
    pub fn decode(message: &MessageData) -> Result<(u8, Self), TransactionError> {
        let (sender_index, body) = encrypted_body(message, EncryptedScheme::KeyExchange)?;
        Ok((sender_index, Self::deserialize(&body)?))
    }
}

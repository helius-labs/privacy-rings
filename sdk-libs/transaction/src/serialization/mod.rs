use solana_address::Address;
use spr_event::{MessageData, OutputDataEncoding};
use spr_keypair::v1::{ViewingKey, X25519Pubkey};
use spr_keypair::{constants::SALT_LEN, SigningPubkey};

use crate::{
    error::TransactionError, instructions::transact::ShieldedTransaction, utxo::Utxo,
    AssetRegistry, EncryptedScheme,
};

pub mod confidential;
pub mod confidential_aes;
pub mod key_exchange;
pub mod plaintext;
pub mod proofless;
pub mod scheme;

/// `scheme || sender_index || body` in the [`OutputDataEncoding::Encrypted`]
/// the program expects, tagged with `view_tag`. `sender_index` points into the
/// transaction's senders, so the body names its sender in one byte.
pub(crate) fn encrypted_message(
    scheme: EncryptedScheme,
    sender_index: u8,
    view_tag: [u8; 32],
    body: &[u8],
) -> Result<MessageData, TransactionError> {
    let blob = [[scheme.as_byte(), sender_index].as_slice(), body].concat();
    let data = borsh::to_vec(&OutputDataEncoding::Encrypted(blob))
        .map_err(|error| TransactionError::Serialize(error.to_string()))?;
    Ok(MessageData { view_tag, data })
}

/// The `sender_index` and body of an encrypted `message`, which must carry
/// `scheme`.
pub(crate) fn encrypted_body(
    message: &MessageData,
    scheme: EncryptedScheme,
) -> Result<(u8, Vec<u8>), TransactionError> {
    let OutputDataEncoding::Encrypted(blob) =
        borsh::BorshDeserialize::try_from_slice(&message.data)
            .map_err(|error: borsh::io::Error| TransactionError::Deserialize(error.to_string()))?
    else {
        return Err(TransactionError::OutputNotEncrypted);
    };
    let [scheme_byte, sender_index, body @ ..] = blob.as_slice() else {
        return Err(TransactionError::InvalidLength {
            expected: 2,
            actual: blob.len(),
        });
    };
    if *scheme_byte != scheme.as_byte() {
        return Err(TransactionError::BadDiscriminator(*scheme_byte));
    }
    Ok((*sender_index, body.to_vec()))
}

pub use proofless::{Proofless, ProoflessEncode};

pub struct DecodeCx<'a> {
    pub viewing_key: &'a ViewingKey,
    pub tx_viewing_pk: Option<X25519Pubkey>,
    pub salt: Option<[u8; SALT_LEN]>,
    pub slot_index: u32,
    pub first_nullifier: Option<[u8; 32]>,
}

impl<'a> DecodeCx<'a> {
    pub fn for_slot(
        viewing_key: &'a ViewingKey,
        transaction: &ShieldedTransaction,
        slot_index: u32,
    ) -> Self {
        Self {
            viewing_key,
            tx_viewing_pk: transaction.tx_viewing_pk,
            salt: transaction.salt,
            slot_index,
            first_nullifier: transaction.nullifiers.first().copied(),
        }
    }
}

pub(crate) struct ChangeSlots {
    pub spl: u32,
    pub sol: u32,
    pub recipients: u32,
}

pub(crate) fn change_slots(spl_present: bool, sol_present: bool) -> ChangeSlots {
    let sol = u32::from(spl_present);
    ChangeSlots {
        spl: 0,
        sol,
        recipients: sol + u32::from(sol_present),
    }
}

pub struct OwnerCx<'a> {
    pub owner: SigningPubkey,
    pub assets: &'a AssetRegistry,
    pub ring_program_id: Option<Address>,
    /// The transaction's first nullifier, which a transact output blinding
    /// derives from. `None` for a rail whose payload holds the blinding itself
    /// (deposits, confidential slots).
    pub first_nullifier: Option<[u8; 32]>,
}

pub trait UtxoSerialization {
    const SCHEME: EncryptedScheme;
    type Plaintext;
    type EncodeCx;

    fn decrypt(body: &[u8], cx: &DecodeCx) -> Result<Vec<u8>, TransactionError>;

    fn deserialize(bytes: &[u8]) -> Result<Self::Plaintext, TransactionError>;

    fn into_utxos(plaintext: Self::Plaintext, cx: &OwnerCx) -> Result<Vec<Utxo>, TransactionError>;

    fn decode(body: &[u8], cx: &DecodeCx) -> Result<Self::Plaintext, TransactionError> {
        let bytes = Self::decrypt(body, cx)?;
        Self::deserialize(&bytes)
    }

    fn from_utxos(
        utxos: &[Utxo],
        owner: &OwnerCx,
        cx: &Self::EncodeCx,
    ) -> Result<Self::Plaintext, TransactionError>;

    fn serialize(plaintext: &Self::Plaintext) -> Result<Vec<u8>, TransactionError>;

    fn encrypt(bytes: &[u8], cx: &Self::EncodeCx) -> Result<Vec<u8>, TransactionError>;

    fn encode(
        utxos: &[Utxo],
        owner: &OwnerCx,
        view_tag: [u8; 32],
        cx: &Self::EncodeCx,
    ) -> Result<MessageData, TransactionError> {
        let plaintext = Self::from_utxos(utxos, owner, cx)?;
        Self::encode_plaintext(&plaintext, view_tag, cx)
    }

    /// Compute an already-built plaintext into a published data slot: serialize,
    /// encrypt, prefix the scheme byte, and wrap in the borsh
    /// [`OutputDataEncoding`] the program expects. `encode` is `from_utxos`
    /// followed by this; a builder that owns plaintext construction calls this
    /// directly. The returned [`MessageData`] pairs the owner `view_tag` with the
    /// computed `data` bytes that become the on-chain output ciphertext.
    fn encode_plaintext(
        plaintext: &Self::Plaintext,
        view_tag: [u8; 32],
        cx: &Self::EncodeCx,
    ) -> Result<MessageData, TransactionError> {
        let bytes = Self::serialize(plaintext)?;
        let ciphertext = Self::encrypt(&bytes, cx)?;
        let mut blob = Vec::with_capacity(1 + ciphertext.len());
        blob.push(Self::SCHEME.as_byte());
        blob.extend_from_slice(&ciphertext);
        let output_data = match Self::SCHEME {
            EncryptedScheme::Proofless | EncryptedScheme::PlaintextTransfer => {
                OutputDataEncoding::Plaintext(blob)
            }
            EncryptedScheme::Merge => OutputDataEncoding::VerifiablyEncrypted(blob),
            _ => OutputDataEncoding::Encrypted(blob),
        };
        let data = borsh::to_vec(&output_data)
            .map_err(|e| TransactionError::Deserialize(e.to_string()))?;
        Ok(MessageData { view_tag, data })
    }
}

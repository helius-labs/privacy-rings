//! Experimental confidential output codec. The plaintext and outer encrypted
//! output framing match `Confidential`; PQ keys are supplied separately from
//! shielded addresses. Wallet scanning and on-chain marker handling are unchanged.

use borsh::BorshDeserialize;
use spr_event::{MessageData, OutputDataEncoding};
use spr_keypair::{
    constants::SALT_LEN,
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemPubkey, MlKemRecoveryKey},
};

use super::confidential::ConfidentialOutputPlaintext;
use crate::{EncryptedScheme, TransactionError};

pub struct MlKemEncode<'a> {
    pub recipient_pubkey: &'a MlKemPubkey,
    pub recovery_key: &'a MlKemRecoveryKey,
    pub salt: [u8; SALT_LEN],
    pub slot_index: u32,
}

pub struct MlKemConfidential;

impl MlKemConfidential {
    pub fn encode_plaintext(
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &MlKemEncode<'_>,
    ) -> Result<MessageData, TransactionError> {
        let scheme = match cx.recipient_pubkey.parameter_set() {
            MlKemParameterSet::MlKem768 => EncryptedScheme::ConfidentialMlKem768,
            MlKemParameterSet::MlKem1024 => EncryptedScheme::ConfidentialMlKem1024,
        };
        let mut blob = vec![scheme.as_byte()];
        blob.extend_from_slice(&cx.recipient_pubkey.encrypt(
            &plaintext.serialize()?,
            &context(scheme, &view_tag, cx.salt, cx.slot_index),
            cx.recovery_key,
        )?);
        let encoded = borsh::to_vec(&OutputDataEncoding::Encrypted(blob))
            .map_err(|error| TransactionError::Serialize(error.to_string()))?;
        Ok(MessageData {
            view_tag,
            data: encoded,
        })
    }

    pub fn decode(
        message: &MessageData,
        recipient: &MlKemKeypair,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<ConfidentialOutputPlaintext, TransactionError> {
        let (scheme, parameter_set, blob) = split(message)?;
        if recipient.pubkey().parameter_set() != parameter_set {
            return Err(TransactionError::BadDiscriminator(scheme.as_byte()));
        }
        let body = blob.get(1..).ok_or(TransactionError::MissingOutput)?;
        let plaintext =
            recipient.decrypt(body, &context(scheme, &message.view_tag, salt, slot_index))?;
        ConfidentialOutputPlaintext::deserialize(&plaintext)
    }

    pub fn decrypt_with_recovery_key(
        message: &MessageData,
        recovery: &MlKemRecoveryKey,
        salt: [u8; SALT_LEN],
        slot_index: u32,
    ) -> Result<ConfidentialOutputPlaintext, TransactionError> {
        let (scheme, parameter_set, blob) = split(message)?;
        let body = blob.get(1..).ok_or(TransactionError::MissingOutput)?;
        let plaintext = recovery.decrypt(
            parameter_set,
            body,
            &context(scheme, &message.view_tag, salt, slot_index),
        )?;
        ConfidentialOutputPlaintext::deserialize(&plaintext)
    }
}

fn split(
    message: &MessageData,
) -> Result<(EncryptedScheme, MlKemParameterSet, Vec<u8>), TransactionError> {
    let OutputDataEncoding::Encrypted(blob) = OutputDataEncoding::try_from_slice(&message.data)
        .map_err(|error| TransactionError::Deserialize(error.to_string()))?
    else {
        return Err(TransactionError::MissingEncryptionContext);
    };
    let &scheme_byte = blob.first().ok_or(TransactionError::MissingOutput)?;
    let scheme = EncryptedScheme::from_byte(scheme_byte)?;
    let parameter_set = match scheme {
        EncryptedScheme::ConfidentialMlKem768 => MlKemParameterSet::MlKem768,
        EncryptedScheme::ConfidentialMlKem1024 => MlKemParameterSet::MlKem1024,
        _ => return Err(TransactionError::BadDiscriminator(scheme_byte)),
    };
    Ok((scheme, parameter_set, blob))
}

fn context(
    scheme: EncryptedScheme,
    view_tag: &[u8; 32],
    salt: [u8; SALT_LEN],
    slot_index: u32,
) -> [u8; 1 + SALT_LEN + 4 + 32] {
    let mut context = [0; 1 + SALT_LEN + 4 + 32];
    for (destination, source) in context.iter_mut().zip(
        [scheme.as_byte()]
            .iter()
            .chain(&salt)
            .chain(&slot_index.to_be_bytes())
            .chain(view_tag),
    ) {
        *destination = *source;
    }
    context
}

use spr_event::MessageData;
use spr_keypair::{
    key_exchange::PairSecret,
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemPubkey, MlKemRecoveryKey},
};

use super::{encrypted_body, encrypted_message};
use crate::{EncryptedScheme, TransactionError};

/// A published key exchange. The message carries the recipient's owner tag as
/// its view tag, so the recipient fetches it the way it fetches its outputs,
/// and the tag is bound into the pair secret.
pub struct KeyExchangeMessage;

impl KeyExchangeMessage {
    /// Returns the message to publish and the pair secret it establishes.
    pub fn encode(
        recipient_pubkey: &MlKemPubkey,
        recipient_tag: [u8; 32],
        recovery_key: &MlKemRecoveryKey,
    ) -> Result<(MessageData, PairSecret), TransactionError> {
        let scheme = match recipient_pubkey.parameter_set() {
            MlKemParameterSet::MlKem768 => EncryptedScheme::KeyExchangeMlKem768,
            MlKemParameterSet::MlKem1024 => EncryptedScheme::KeyExchangeMlKem1024,
        };
        let (body, pair_secret) =
            recipient_pubkey.key_exchange(&context(scheme, &recipient_tag), recovery_key)?;
        Ok((
            encrypted_message(scheme, recipient_tag, &body)?,
            pair_secret,
        ))
    }

    /// Recipient side: the pair secret of an exchange sent to `recipient`.
    pub fn accept(
        message: &MessageData,
        recipient: &MlKemKeypair,
    ) -> Result<PairSecret, TransactionError> {
        let (scheme, parameter_set, body) = split(message)?;
        if recipient.parameter_set() != parameter_set {
            return Err(TransactionError::BadDiscriminator(scheme.as_byte()));
        }
        Ok(recipient.accept_key_exchange(&body, &context(scheme, &message.view_tag))?)
    }

    /// Sender side: the pair secret of an exchange `recovery_key` sent.
    pub fn recover(
        message: &MessageData,
        recovery_key: &MlKemRecoveryKey,
    ) -> Result<PairSecret, TransactionError> {
        let (scheme, parameter_set, body) = split(message)?;
        Ok(recovery_key.recover_key_exchange(
            parameter_set,
            &body,
            &context(scheme, &message.view_tag),
        )?)
    }
}

fn split(
    message: &MessageData,
) -> Result<(EncryptedScheme, MlKemParameterSet, Vec<u8>), TransactionError> {
    let (scheme, body) = encrypted_body(&message.data)?;
    let parameter_set = match scheme {
        EncryptedScheme::KeyExchangeMlKem768 => MlKemParameterSet::MlKem768,
        EncryptedScheme::KeyExchangeMlKem1024 => MlKemParameterSet::MlKem1024,
        _ => return Err(TransactionError::BadDiscriminator(scheme.as_byte())),
    };
    Ok((scheme, parameter_set, body))
}

fn context(scheme: EncryptedScheme, recipient_tag: &[u8; 32]) -> Vec<u8> {
    [[scheme.as_byte()].as_slice(), recipient_tag.as_slice()].concat()
}

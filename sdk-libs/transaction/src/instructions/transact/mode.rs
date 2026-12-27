use solana_address::Address;
use spr_keypair::{constants::SALT_LEN, v2::TxKey, ShieldedAddress, ViewingPubkey};

use super::ConfidentialTransaction;
use crate::error::TransactionError;

/// How a recipient's output is encrypted. The recipient's registry record
/// decides it: a V1 record publishes an X25519 key, a V2 record an ML-KEM key,
/// and an owner without a record reads through the decryption service.
#[derive(Clone)]
pub enum TransferMode {
    /// To the recipient's X25519 viewing key.
    Confidential,
    /// AES under the sender's pair secret for the recipient. `key_exchange`
    /// attaches the message that hands the recipient that pair secret; leave
    /// it out only when the recipient already holds it.
    ConfidentialAes { key_exchange: bool },
    /// AES under a UTXO key the decryption service issued for the recipient,
    /// together with the salt passed to [`ConfidentialTransaction::with_salt`].
    DecryptionServiceAes { utxo_key: TxKey },
}

impl TransferMode {
    /// The mode of an output that names no mode: a ring output and an X25519
    /// owner get [`Self::Confidential`], an ML-KEM owner gets
    /// [`Self::ConfidentialAes`] with a key exchange unless it is the sender.
    fn infer(
        owner: &ShieldedAddress,
        ring_program_id: Option<Address>,
        sender: &ShieldedAddress,
    ) -> Self {
        match owner.viewing_pubkey {
            ViewingPubkey::MlKem(_) if ring_program_id.is_none() => Self::ConfidentialAes {
                key_exchange: owner.signing_pubkey != sender.signing_pubkey,
            },
            _ => Self::Confidential,
        }
    }
}

impl ConfidentialTransaction {
    /// Like [`Self::transfer`], encrypting the output as `mode` says.
    pub fn transfer_with_mode(
        &mut self,
        recipient: &ShieldedAddress,
        asset: Address,
        amount: u64,
        mode: TransferMode,
    ) -> Result<&mut Self, TransactionError> {
        let slot_index = self.check_transfer_mode(recipient, &mode)?;
        self.transfer(recipient, asset, amount)?;
        self.output_modes.push((slot_index, mode));
        Ok(self)
    }

    /// Like [`Self::transfer_sol`], encrypting the output as `mode` says.
    pub fn transfer_sol_with_mode(
        &mut self,
        recipient: &ShieldedAddress,
        amount: u64,
        mode: TransferMode,
    ) -> Result<&mut Self, TransactionError> {
        let slot_index = self.check_transfer_mode(recipient, &mode)?;
        self.transfer_sol(recipient, amount)?;
        self.output_modes.push((slot_index, mode));
        Ok(self)
    }

    /// Encrypt every output under `salt` instead of a random one. A
    /// [`TransferMode::DecryptionServiceAes`] output requires the salt the
    /// service drew with its UTXO key.
    #[must_use]
    pub fn with_salt(mut self, salt: [u8; SALT_LEN]) -> Self {
        self.salt = Some(salt);
        self
    }

    /// The slot the next output takes, once `mode` is checked against the
    /// recipient's viewing key.
    fn check_transfer_mode(
        &self,
        recipient: &ShieldedAddress,
        mode: &TransferMode,
    ) -> Result<usize, TransactionError> {
        let slot_index = self.outputs.len();
        if self.ring_program_id.is_some() && !matches!(mode, TransferMode::Confidential) {
            return Err(TransactionError::RingOutputRequiresConfidential { slot_index });
        }
        let matches = match mode {
            TransferMode::Confidential => {
                matches!(recipient.viewing_pubkey, ViewingPubkey::X25519(_))
            }
            TransferMode::ConfidentialAes { .. } => {
                matches!(recipient.viewing_pubkey, ViewingPubkey::MlKem(_))
            }
            TransferMode::DecryptionServiceAes { .. } => true,
        };
        if !matches {
            return Err(TransactionError::TransferModeViewingKeyMismatch { slot_index });
        }
        Ok(slot_index)
    }

    /// One mode per output slot, `None` for a dummy: the mode the transfer
    /// named, else the inferred one.
    pub(super) fn resolved_output_modes(
        &self,
        sender: &ShieldedAddress,
    ) -> Vec<Option<TransferMode>> {
        self.outputs
            .iter()
            .enumerate()
            .map(|(slot_index, output)| {
                let owner = output.owner_address.as_ref()?;
                let named = self
                    .output_modes
                    .iter()
                    .find(|(index, _)| *index == slot_index)
                    .map(|(_, mode)| mode.clone());
                Some(
                    named.unwrap_or_else(|| {
                        TransferMode::infer(owner, output.ring_program_id, sender)
                    }),
                )
            })
            .collect()
    }
}

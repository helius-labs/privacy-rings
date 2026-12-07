use spr_event::MessageData;
use spr_interface::instruction::instruction_data::transact::TransactOutput;
use spr_keypair::{
    key_exchange::PairSecret,
    ml_kem::{MlKemPubkey, MlKemRecoveryKey},
    random_salt,
    x25519::X25519_PUBKEY_LEN,
};

use super::{KeyExchangeMessage, PairedConfidential, PairedEncode};
use crate::{
    error::TransactionError,
    instructions::transact::{ExternalData, FinalizedTransaction, SppProofInputs},
    serialization::confidential::ConfidentialOutputPlaintext,
    Data, SOL_ASSET_ID,
};

/// What the sender holds for the owner of an output.
pub enum OutputOwnerKey<'a> {
    /// The pair secret of a key exchange the sender published earlier.
    Paired(&'a PairSecret),
    /// No exchange yet: one is published as a message of this transaction.
    Unpaired(&'a MlKemPubkey),
}

/// Encrypts a finalized transaction in the paired format.
pub struct PairedEncryption<'a> {
    pub recovery_key: &'a MlKemRecoveryKey,
    /// One entry per output owner other than the sender, by resolved owner tag.
    pub owners: &'a [([u8; 32], OutputOwnerKey<'a>)],
}

pub struct PairedProofInputs {
    pub proof_inputs: SppProofInputs,
    /// The pair secret of each key exchange this transaction publishes, by
    /// owner tag. The sender keeps them for later transactions, or recovers
    /// them from the published messages.
    pub new_pair_secrets: Vec<([u8; 32], PairSecret)>,
}

impl PairedEncryption<'_> {
    /// Consume the transaction and encrypt its outputs with AES under pair
    /// secrets.
    ///
    /// Steps:
    /// 1. Require one owner tag per output slot.
    /// 2. Resolve the pair secret of each real output: the sender's own
    ///    outputs use its self secret, a paired owner its supplied secret. The
    ///    first output of an unpaired owner publishes one key exchange message.
    /// 3. Encrypt each real output using a fresh salt from the OS RNG. A
    ///    random dummy gets a length-matched random ciphertext; compact padding
    ///    is left out.
    /// 4. Build the external data. The transaction viewing key field is unused
    ///    by this format and stays zero.
    pub fn encrypt(
        self,
        transaction: FinalizedTransaction,
    ) -> Result<PairedProofInputs, TransactionError> {
        // 1. Require one owner tag per output slot.
        let output_utxos = transaction.output_utxos();
        let owner_tags = transaction.owner_tags();
        if owner_tags.len() != output_utxos.len() {
            return Err(TransactionError::OwnerTagCountMismatch {
                got: owner_tags.len(),
                expected: output_utxos.len(),
            });
        }

        let salt = random_salt();
        let sender_tag = transaction
            .sender()
            .signing_pubkey
            .confidential_view_tag()?;
        let mut pair_secrets = vec![(sender_tag, self.recovery_key.self_pair_secret(&sender_tag)?)];
        let mut new_pair_secrets = Vec::new();
        let mut messages: Vec<MessageData> = Vec::new();
        let dummy_len = PairedConfidential::encode_plaintext(
            &ConfidentialOutputPlaintext {
                asset_id: SOL_ASSET_ID,
                amount: 0,
                blinding: [0u8; 32],
                ring_program_id: transaction.ring_program_id(),
                data: Data::default(),
            },
            [0u8; 32],
            &PairedEncode {
                pair_secret: &PairSecret::from_bytes(&[0u8; 32]),
                salt,
                slot_index: 0,
            },
        )?
        .data
        .len();

        let mut transact_outputs = Vec::with_capacity(output_utxos.len());
        let mut resolved_owner_tags = Vec::with_capacity(output_utxos.len());
        for (slot_index, (output, owner_tag)) in output_utxos.iter().zip(owner_tags).enumerate() {
            // Compact padding is the trailing suffix SPP fills back in.
            if output.is_compact() {
                continue;
            }
            let data = if output.owner_address.is_some() {
                // 2. Resolve the owner's pair secret.
                let tag = owner_tag.resolved;
                let pair_secret = match pair_secrets.iter().find(|(owner, _)| *owner == tag) {
                    Some((_, pair_secret)) => pair_secret.clone(),
                    None => {
                        let pair_secret = match self.owners.iter().find(|(owner, _)| *owner == tag)
                        {
                            Some((_, OutputOwnerKey::Paired(pair_secret))) => {
                                (*pair_secret).clone()
                            }
                            Some((_, OutputOwnerKey::Unpaired(pubkey))) => {
                                let (message, pair_secret) =
                                    KeyExchangeMessage::encode(pubkey, tag, self.recovery_key)?;
                                messages.push(message);
                                new_pair_secrets.push((tag, pair_secret.clone()));
                                pair_secret
                            }
                            None => return Err(TransactionError::MissingPairSecret { slot_index }),
                        };
                        pair_secrets.push((tag, pair_secret.clone()));
                        pair_secret
                    }
                };
                // 3. Encrypt the output.
                PairedConfidential::encode_plaintext(
                    &ConfidentialOutputPlaintext {
                        asset_id: output.asset.asset_id,
                        amount: output.amount,
                        blinding: output.blinding,
                        ring_program_id: output.ring_program_id,
                        data: output.data.clone(),
                    },
                    tag,
                    &PairedEncode {
                        pair_secret: &pair_secret,
                        salt,
                        slot_index: u32::try_from(slot_index)
                            .map_err(|_| TransactionError::TooManyOutputs)?,
                    },
                )?
                .data
            } else {
                std::iter::repeat_with(random_salt)
                    .flatten()
                    .take(dummy_len)
                    .collect()
            };
            transact_outputs.push(TransactOutput {
                utxo_hash: output.hash(transaction.output_tree_id())?,
                owner_tag: owner_tag.tag,
                data: Some(data),
            });
            resolved_owner_tags.push(owner_tag.resolved);
        }

        // 4. Build the external data.
        let mut external_data = ExternalData::new(
            [0u8; X25519_PUBKEY_LEN],
            salt,
            transact_outputs,
            resolved_owner_tags,
            messages,
        )
        .with_interface_transfers(transaction.interface_transfers().to_vec())?;
        external_data.expiry_unix_ts = transaction.expiry_unix_ts();

        Ok(PairedProofInputs {
            proof_inputs: SppProofInputs {
                input_utxos: transaction.input_utxos().to_vec(),
                output_utxos: output_utxos.to_vec(),
                blinding_seed: *transaction.blinding_seed(),
                output_tree_id: transaction.output_tree_id(),
                external_data,
                payer: transaction.payer(),
                cache_accounts: Default::default(),
            },
            new_pair_secrets,
        })
    }
}

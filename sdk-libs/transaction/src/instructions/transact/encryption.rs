use borsh::BorshDeserialize;
use solana_address::Address;
use spr_event::{MessageData, OutputDataEncoding};
use spr_interface::instruction::instruction_data::transact::{OwnerTag, TransactOutput};
use spr_keypair::{
    constants::SALT_LEN,
    random_salt,
    v1::ViewingKey,
    v2::{TxKey, TX_KEY_LEN},
    ShieldedAddress, SigningPubkey, ViewingPubkey,
};

use super::{
    inputs::owner_signer_pubkeys, sender_owner_tag, ConfidentialTransaction, FinalizedTransaction,
    TransferMode,
};
use crate::{
    error::TransactionError,
    instructions::transact::{ExternalData, SppProofInputs},
    keys::{
        first_input_transaction_key, transaction_viewing_pubkey, KeyExchangeRequest, ShieldedKeys,
        TxKeyRequest,
    },
    serialization::{
        confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
        confidential_aes::{
            ConfidentialAes, ConfidentialAesEncode, DecryptionServiceAes,
            DecryptionServiceAesEncode,
        },
        key_exchange::KeyExchangeMessage,
        UtxoSerialization,
    },
    Data, EncryptedScheme, SOL_ASSET_ID,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedOwnerTag {
    pub tag: OwnerTag,
    pub resolved: [u8; 32],
}

pub trait OutputEncoder {
    /// One tag per output slot, in slot order.
    fn owner_tags(
        &self,
        transaction: &ConfidentialTransaction,
        sender: &ShieldedAddress,
    ) -> Result<Vec<ResolvedOwnerTag>, TransactionError>;

    fn encode_slot(
        &self,
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &ConfidentialEncode,
    ) -> Result<MessageData, TransactionError>;
}

impl OutputEncoder for Confidential {
    fn owner_tags(
        &self,
        transaction: &ConfidentialTransaction,
        sender: &ShieldedAddress,
    ) -> Result<Vec<ResolvedOwnerTag>, TransactionError> {
        transaction.owner_tags(&sender.signing_pubkey)
    }

    fn encode_slot(
        &self,
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &ConfidentialEncode,
    ) -> Result<MessageData, TransactionError> {
        let mut message = Confidential::encode_plaintext(plaintext, view_tag, cx)?;
        if plaintext.ring_program_id.is_some() {
            let OutputDataEncoding::Encrypted(mut blob) =
                OutputDataEncoding::try_from_slice(&message.data)
                    .map_err(|error| TransactionError::Deserialize(error.to_string()))?
            else {
                return Err(TransactionError::BadDiscriminator(
                    EncryptedScheme::Confidential.as_byte(),
                ));
            };
            *blob.first_mut().ok_or(TransactionError::MissingOutput)? =
                EncryptedScheme::RingConfidential.as_byte();
            message.data = borsh::to_vec(&OutputDataEncoding::Encrypted(blob))
                .map_err(|error| TransactionError::Deserialize(error.to_string()))?;
        }
        Ok(message)
    }
}

pub struct OutputEncryption<'a, E> {
    pub sender: &'a ShieldedAddress,
    pub tx_viewing_key: &'a ViewingKey,
    pub encoder: &'a E,
}

impl<E: OutputEncoder> OutputEncryption<'_, E> {
    pub fn encrypt(
        self,
        transaction: ConfidentialTransaction,
    ) -> Result<SppProofInputs, TransactionError> {
        transaction
            .finalize_with(self.sender, self.encoder)?
            .encrypt_with(
                &OutputKeys::x25519(self.tx_viewing_key.clone()),
                self.encoder,
            )
    }
}

impl ConfidentialTransaction {
    /// Finalize the transaction, then encrypt it with keys from `shielded_keys`.
    ///
    /// Steps:
    /// 1. Get the sender address from `shielded_keys`.
    /// 2. Delegate to [`Self::finalize`] and [`FinalizedTransaction::encrypt_with_keys`].
    pub fn encrypt<K: ShieldedKeys + ?Sized>(
        self,
        shielded_keys: &K,
    ) -> Result<SppProofInputs, TransactionError> {
        // 1. Get the sender address.
        let sender = shielded_keys.address()?;
        // 2. Finalize and encrypt.
        self.finalize(&sender)?
            .encrypt_with_sender_keys(shielded_keys)
    }

    /// Finalize the transaction, then encrypt it with the supplied transaction
    /// viewing key. See [`Self::finalize`] and
    /// [`FinalizedTransaction::encrypt_with_viewing_key`].
    pub fn encrypt_with_viewing_key(
        self,
        sender: &ShieldedAddress,
        tx_viewing_key: &ViewingKey,
    ) -> Result<SppProofInputs, TransactionError> {
        self.finalize(sender)?
            .encrypt_with_viewing_key(tx_viewing_key)
    }

    pub fn sender_owner_tag(
        &self,
        sender: &SigningPubkey,
    ) -> Result<ResolvedOwnerTag, TransactionError> {
        let (tag, resolved) = sender_owner_tag(sender, &self.payer)?;
        Ok(ResolvedOwnerTag { tag, resolved })
    }

    pub fn owner_tags(
        &self,
        sender: &SigningPubkey,
    ) -> Result<Vec<ResolvedOwnerTag>, TransactionError> {
        let sender_tag = self.sender_owner_tag(sender)?;
        let mut owner_tags = Vec::with_capacity(self.outputs.len());
        for (slot_index, output) in self.outputs.iter().enumerate() {
            if output.is_compact() {
                owner_tags.push(ResolvedOwnerTag {
                    tag: OwnerTag::Inline([0u8; 32]),
                    resolved: [0u8; 32],
                });
                continue;
            }
            let resolved = match &output.owner_address {
                Some(address) => address.signing_pubkey.confidential_view_tag()?,
                None => output
                    .owner_tag
                    .ok_or(TransactionError::DummyOutputWithoutOwnerTag { slot_index })?,
            };
            // Padding that borrows the sender's tag takes the sender's encoding.
            // A different encoding would mark the slot as padding.
            owner_tags.push(if resolved == sender_tag.resolved {
                sender_tag
            } else {
                ResolvedOwnerTag {
                    tag: OwnerTag::Inline(resolved),
                    resolved,
                }
            });
        }
        Ok(owner_tags)
    }
}

/// The keys of one encryption: the X25519 transaction viewing key of
/// [`TransferMode::Confidential`] slots, the AES keys by owner tag, and the key
/// exchanges to attach by recipient owner tag.
#[derive(Default)]
struct OutputKeys {
    tx_viewing_key: Option<ViewingKey>,
    tx_keys: Vec<([u8; 32], TxKey)>,
    key_exchanges: Vec<([u8; 32], KeyExchangeMessage)>,
}

impl OutputKeys {
    fn x25519(tx_viewing_key: ViewingKey) -> Self {
        Self {
            tx_viewing_key: Some(tx_viewing_key),
            ..Self::default()
        }
    }

    fn tx_key(&self, owner_tag: &[u8; 32]) -> Result<&TxKey, TransactionError> {
        self.tx_keys
            .iter()
            .find(|(tag, _)| tag == owner_tag)
            .map(|(_, key)| key)
            .ok_or(TransactionError::NoViewRoot)
    }
}

impl FinalizedTransaction {
    /// Request the transaction's keys from `shielded_keys`, then encrypt.
    ///
    /// Steps:
    /// 1. Require `shielded_keys` to hold the sender this transaction was
    ///    finalized for.
    /// 2. Request the X25519 transaction viewing key, the AES keys and the
    ///    key exchanges the output modes need.
    /// 3. Encrypt every output under its mode.
    pub fn encrypt_with_keys<K: ShieldedKeys + ?Sized>(
        self,
        shielded_keys: &K,
    ) -> Result<SppProofInputs, TransactionError> {
        // 1. Require the finalized sender.
        if shielded_keys.address()? != self.sender {
            return Err(TransactionError::SenderAddressMismatch);
        }
        // 2.-3. Request the keys and encrypt.
        self.encrypt_with_sender_keys(shielded_keys)
    }

    /// Encrypt with the first input's cached transaction viewing key. Every
    /// output must be [`TransferMode::Confidential`]; AES outputs need
    /// [`Self::encrypt_with_keys`].
    pub fn encrypt(self) -> Result<SppProofInputs, TransactionError> {
        let secret = self
            .tx_viewing_key
            .ok_or(TransactionError::MissingSyncedTransactionKey)?;
        let key = ViewingKey::from_canonical_bytes(&secret)?;
        self.encrypt_with_viewing_key(&key)
    }

    fn encrypt_with_sender_keys<K: ShieldedKeys + ?Sized>(
        self,
        shielded_keys: &K,
    ) -> Result<SppProofInputs, TransactionError> {
        let modes = &self.output_modes;
        let first_nullifier = self.first_nullifier()?;
        // An X25519 sender publishes its transaction viewing key whatever its
        // outputs, as it did before AES outputs existed.
        let tx_viewing_key = if matches!(self.sender.viewing_pubkey, ViewingPubkey::X25519(_))
            || modes
                .iter()
                .flatten()
                .any(|mode| matches!(mode, TransferMode::Confidential))
        {
            Some(first_input_transaction_key(
                shielded_keys,
                transaction_viewing_pubkey(shielded_keys)?,
                first_nullifier,
                self.tx_viewing_key,
            )?)
        } else {
            None
        };

        let sender_tag = self.sender.signing_pubkey.confidential_view_tag()?;
        let mut requests: Vec<TxKeyRequest> = Vec::new();
        let mut exchanges: Vec<KeyExchangeRequest<'_>> = Vec::new();
        for ((output, owner_tag), mode) in self.output_utxos.iter().zip(&self.owner_tags).zip(modes)
        {
            let (Some(owner), Some(mode)) = (&output.owner_address, mode) else {
                continue;
            };
            let tag = match mode {
                TransferMode::Confidential => continue,
                TransferMode::ConfidentialAes { key_exchange } => {
                    if *key_exchange
                        && !exchanges
                            .iter()
                            .any(|request| request.recipient_owner_tag == owner_tag.resolved)
                    {
                        exchanges.push(KeyExchangeRequest {
                            recipient_pubkey: owner.viewing_pubkey.as_ml_kem()?,
                            recipient_owner_tag: owner_tag.resolved,
                        });
                    }
                    owner_tag.resolved
                }
                // The sender's own key wraps the UTXO key.
                TransferMode::DecryptionServiceAes { .. } => sender_tag,
            };
            let request = TxKeyRequest {
                first_nullifier,
                owner_tag: tag,
            };
            if !requests.contains(&request) {
                requests.push(request);
            }
        }

        let tx_keys = answered(&requests, |batch| shielded_keys.tx_keys(batch))?;
        let key_exchanges = answered(&exchanges, |batch| shielded_keys.key_exchanges(batch))?;
        let keys = OutputKeys {
            tx_viewing_key,
            tx_keys: requests
                .iter()
                .map(|request| request.owner_tag)
                .zip(tx_keys)
                .collect(),
            key_exchanges: exchanges
                .iter()
                .map(|request| request.recipient_owner_tag)
                .zip(key_exchanges)
                .collect(),
        };
        self.encrypt_with(&keys, &Confidential)
    }

    /// Consume the transaction and encrypt with its supplied transaction
    /// viewing key. Every output must be [`TransferMode::Confidential`]; AES
    /// outputs need [`Self::encrypt_with_keys`].
    ///
    /// Steps:
    /// 1. Require one owner tag per output slot.
    /// 2. Encrypt each real output under its mode, with the salt the
    ///    transaction names or a fresh one from the OS RNG.
    /// 3. Check each encrypted slot's owner tag and assemble its commitment,
    ///    owner tag and ciphertext in output order. A random dummy gets a
    ///    length-matched random ciphertext; compact padding is left out.
    /// 4. Build the external data, key exchanges included, and return the
    ///    assembled proof inputs.
    pub fn encrypt_with_viewing_key(
        self,
        tx_viewing_key: &ViewingKey,
    ) -> Result<SppProofInputs, TransactionError> {
        self.encrypt_with(&OutputKeys::x25519(tx_viewing_key.clone()), &Confidential)
    }

    fn encrypt_with<E: OutputEncoder>(
        self,
        keys: &OutputKeys,
        encoder: &E,
    ) -> Result<SppProofInputs, TransactionError> {
        // 1. Require one owner tag per output slot.
        if self.owner_tags.len() != self.output_utxos.len() {
            return Err(TransactionError::OwnerTagCountMismatch {
                got: self.owner_tags.len(),
                expected: self.output_utxos.len(),
            });
        }

        // 2. Encrypt each real output under its mode.
        let modes = &self.output_modes;
        let salt = match self.salt {
            Some(salt) => salt,
            None if modes
                .iter()
                .flatten()
                .any(|mode| matches!(mode, TransferMode::DecryptionServiceAes { .. })) =>
            {
                return Err(TransactionError::MissingDecryptionServiceSalt);
            }
            None => random_salt(),
        };
        let sender_tag = self.sender.signing_pubkey.confidential_view_tag()?;
        let names_sender = modes
            .iter()
            .flatten()
            .any(|mode| !matches!(mode, TransferMode::Confidential));
        let sender_index = if names_sender {
            self.sender_index(&sender_tag)?
        } else {
            0
        };
        let slots = self
            .output_utxos
            .iter()
            .zip(&self.owner_tags)
            .zip(modes)
            .enumerate()
            .map(|(slot_index, ((output, owner_tag), mode))| {
                let (Some(address), Some(mode)) = (&output.owner_address, mode) else {
                    return Ok(None);
                };
                let plaintext = ConfidentialOutputPlaintext {
                    asset_id: output.asset.asset_id,
                    amount: output.amount,
                    blinding: output.blinding,
                    ring_program_id: output.ring_program_id,
                    data: output.data.clone(),
                };
                let slot_index = slot_index as u32;
                let view_tag = owner_tag.resolved;
                match mode {
                    TransferMode::Confidential => encoder.encode_slot(
                        &plaintext,
                        view_tag,
                        &ConfidentialEncode {
                            tx: keys
                                .tx_viewing_key
                                .clone()
                                .ok_or(TransactionError::MissingSyncedTransactionKey)?,
                            recipient_pubkey: *address.viewing_pubkey.as_x25519()?,
                            salt,
                            slot_index,
                        },
                    ),
                    TransferMode::ConfidentialAes { .. } => ConfidentialAes::encode_plaintext(
                        &plaintext,
                        view_tag,
                        &ConfidentialAesEncode {
                            sender_index,
                            tx_key: keys.tx_key(&view_tag)?,
                            salt,
                            slot_index,
                        },
                    ),
                    TransferMode::DecryptionServiceAes { utxo_key } => {
                        DecryptionServiceAes::encode_plaintext(
                            &plaintext,
                            view_tag,
                            &DecryptionServiceAesEncode {
                                sender_index,
                                utxo_key,
                                sender_key: keys.tx_key(&sender_tag)?,
                                salt,
                                slot_index,
                            },
                        )
                    }
                }
                .map(Some)
            })
            .collect::<Result<Vec<_>, TransactionError>>()?;
        let dummy_len = if self
            .output_utxos
            .iter()
            .any(|output| output.is_dummy() && !output.is_compact())
        {
            dummy_ciphertext_len(
                encoder,
                self.ring_program_id,
                salt,
                &self.sender.viewing_pubkey,
            )?
        } else {
            0
        };

        // 3. Check owner tags and assemble commitments and ciphertexts in order.
        let mut transact_outputs = Vec::with_capacity(slots.len());
        let mut resolved_owner_tags = Vec::with_capacity(slots.len());
        for (slot_index, ((output, owner_tag), slot)) in self
            .output_utxos
            .iter()
            .zip(&self.owner_tags)
            .zip(slots)
            .enumerate()
        {
            // Compact padding is the trailing suffix SPP fills back in.
            if output.is_compact() {
                continue;
            }
            let data = match slot {
                Some(slot) if slot.view_tag != owner_tag.resolved => {
                    return Err(TransactionError::OwnerTagMismatch { slot_index });
                }
                Some(slot) => slot.data,
                None => std::iter::repeat_with(random_salt)
                    .flatten()
                    .take(dummy_len)
                    .collect(),
            };
            transact_outputs.push(TransactOutput {
                utxo_hash: output.hash(self.output_tree_id)?,
                owner_tag: owner_tag.tag,
                data: Some(data),
            });
            resolved_owner_tags.push(owner_tag.resolved);
        }

        // 4. Build external data and return the prepared input and output slots.
        let messages = keys
            .key_exchanges
            .iter()
            .map(|(recipient_owner_tag, exchange)| {
                exchange.encode(sender_index, *recipient_owner_tag)
            })
            .collect::<Result<Vec<_>, TransactionError>>()?;
        let tx_viewing_pk = keys
            .tx_viewing_key
            .as_ref()
            .map_or([0u8; 33], |key| *key.pubkey().as_bytes());
        let mut external_data = ExternalData::new(
            tx_viewing_pk,
            salt,
            transact_outputs,
            resolved_owner_tags,
            messages,
        )
        .with_interface_transfers(self.interface_transfers)?;
        external_data.expiry_unix_ts = self.expiry_unix_ts;

        Ok(SppProofInputs {
            input_utxos: self.input_utxos,
            output_utxos: self.output_utxos,
            blinding_seed: self.blinding_seed,
            output_tree_id: self.output_tree_id,
            external_data,
            payer: self.payer,
            cache_accounts: Default::default(),
        })
    }

    /// The sender's index into the transaction's owner signers, which AES
    /// bodies and key exchanges name it by.
    fn sender_index(&self, sender_tag: &[u8; 32]) -> Result<u8, TransactionError> {
        owner_signer_pubkeys(&self.input_utxos, &self.output_utxos)?
            .iter()
            .position(|signer| signer.as_array() == sender_tag)
            .and_then(|index| u8::try_from(index).ok())
            .ok_or(TransactionError::SenderNotOwnerSigner)
    }
}

/// One answer per request. An empty batch is not sent: a holder without a
/// view root refuses every call, and V1 transactions need none.
fn answered<R, T>(
    requests: &[R],
    ask: impl FnOnce(&[R]) -> Result<Vec<T>, TransactionError>,
) -> Result<Vec<T>, TransactionError> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let answers = ask(requests)?;
    if answers.len() != requests.len() {
        return Err(TransactionError::IncompleteDerivation {
            got: answers.len(),
            want: requests.len(),
        });
    }
    Ok(answers)
}

/// The length of a real output's ciphertext under the sender's scheme, which
/// a dummy matches.
fn dummy_ciphertext_len<E: OutputEncoder>(
    encoder: &E,
    ring_program_id: Option<Address>,
    salt: [u8; SALT_LEN],
    sender: &ViewingPubkey,
) -> Result<usize, TransactionError> {
    let plaintext = ConfidentialOutputPlaintext {
        asset_id: SOL_ASSET_ID,
        amount: 0,
        blinding: [0u8; 32],
        ring_program_id,
        data: Data::default(),
    };
    let message = if matches!(sender, ViewingPubkey::MlKem(_)) && ring_program_id.is_none() {
        ConfidentialAes::encode_plaintext(
            &plaintext,
            [0u8; 32],
            &ConfidentialAesEncode {
                sender_index: 0,
                tx_key: &TxKey::from_bytes(&[0u8; TX_KEY_LEN]),
                salt,
                slot_index: 0,
            },
        )?
    } else {
        let throwaway = ViewingKey::new();
        encoder.encode_slot(
            &plaintext,
            [0u8; 32],
            &ConfidentialEncode {
                recipient_pubkey: throwaway.pubkey(),
                tx: throwaway,
                salt,
                slot_index: 0,
            },
        )?
    };
    Ok(message.data.len())
}

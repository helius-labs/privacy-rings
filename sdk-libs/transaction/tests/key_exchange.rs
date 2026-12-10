//! The experimental paired format: one key exchange per sender-recipient pair,
//! then AES-only outputs.
mod common;

use borsh::BorshDeserialize;
use common::{keypair, wallet_utxo};
use spr_event::{MessageData, OutputDataEncoding};
use spr_keypair::{
    key_exchange::PairSecret,
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemRecoveryKey},
    KeypairError, ShieldedAddress, ViewingKey,
};
use spr_transaction::{
    instructions::transact::{ConfidentialTransaction, FinalizedTransaction, SppProofInputs},
    key_exchange::{
        KeyExchangeMessage, OutputOwnerKey, PairedConfidential, PairedEncode, PairedEncryption,
    },
    serialization::confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
    AssetRegistry, Data, DataRecord, EncryptedScheme, Mint, TransactionError, UtxoSerialization,
    SOL_ASSET_ID,
};

const SALT: [u8; 16] = [9; 16];
const VIEW_TAG: [u8; 32] = [5; 32];
const SLOT: u32 = 3;

fn scheme_byte(message: &MessageData) -> Option<u8> {
    let OutputDataEncoding::Encrypted(blob) =
        OutputDataEncoding::try_from_slice(&message.data).unwrap()
    else {
        panic!("expected encrypted data");
    };
    blob.first().copied()
}

fn outcome(result: Result<PairSecret, TransactionError>) -> Result<(), TransactionError> {
    result.map(|_| ())
}

#[test]
fn a_paired_output_is_33_bytes_smaller_than_the_x25519_output() {
    let pair_secret = PairSecret::from_bytes(&[1; 32]);
    let classical = ViewingKey::new();
    for records in [vec![], vec![DataRecord::Memo(vec![1; 300])]] {
        let plaintext = ConfidentialOutputPlaintext {
            asset_id: SOL_ASSET_ID,
            amount: 42,
            blinding: [7; 32],
            ring_program_id: None,
            data: Data::new(records),
        };
        let encoded = PairedConfidential::encode_plaintext(
            &plaintext,
            VIEW_TAG,
            &PairedEncode {
                pair_secret: &pair_secret,
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        let original = Confidential::encode_plaintext(
            &plaintext,
            VIEW_TAG,
            &ConfidentialEncode {
                recipient_pubkey: classical.pubkey(),
                tx: classical.clone(),
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        assert_eq!(
            (
                encoded.view_tag,
                scheme_byte(&encoded),
                original.data.len() - encoded.data.len(),
                PairedConfidential::decode(&encoded, &pair_secret, SALT, SLOT),
            ),
            (
                VIEW_TAG,
                Some(EncryptedScheme::ConfidentialPaired.as_byte()),
                33,
                Ok(plaintext.clone()),
            ),
        );

        // No authentication tag: a wrong secret or position never returns the
        // plaintext, and the commitment check rejects whatever it does return.
        let mut other_owner = encoded.clone();
        other_owner.view_tag = [4; 32];
        for (message, secret, salt, slot) in [
            (&encoded, PairSecret::from_bytes(&[2; 32]), SALT, SLOT),
            (&encoded, pair_secret.clone(), [8; 16], SLOT),
            (&encoded, pair_secret.clone(), SALT, SLOT + 1),
            (&other_owner, pair_secret.clone(), SALT, SLOT),
        ] {
            assert_ne!(
                PairedConfidential::decode(message, &secret, salt, slot).ok(),
                Some(plaintext.clone())
            );
        }
        assert_eq!(
            PairedConfidential::decode(&original, &pair_secret, SALT, SLOT),
            Err(TransactionError::BadDiscriminator(
                EncryptedScheme::Confidential.as_byte()
            )),
        );
    }
}

#[test]
fn a_key_exchange_message_is_tagged_for_and_bound_to_its_recipient() {
    for (parameter_set, other_parameter_set, scheme) in [
        (
            MlKemParameterSet::MlKem768,
            MlKemParameterSet::MlKem1024,
            EncryptedScheme::KeyExchangeMlKem768,
        ),
        (
            MlKemParameterSet::MlKem1024,
            MlKemParameterSet::MlKem768,
            EncryptedScheme::KeyExchangeMlKem1024,
        ),
    ] {
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let (message, sent) =
            KeyExchangeMessage::encode(&recipient.pubkey(), VIEW_TAG, &recovery).unwrap();
        assert_eq!(
            (
                message.view_tag,
                scheme_byte(&message),
                // borsh variant and length, scheme byte, exchange body
                message.data.len(),
                KeyExchangeMessage::accept(&message, &recipient)
                    .unwrap()
                    .secret_bytes(),
                // The sender recomputes the secret from the recipient's tag.
                recovery.pair_secret(&VIEW_TAG).unwrap().secret_bytes(),
            ),
            (
                VIEW_TAG,
                Some(scheme.as_byte()),
                1 + 4 + 1 + parameter_set.key_exchange_len(),
                sent.secret_bytes(),
                sent.secret_bytes(),
            ),
        );

        let mut other_tag = message.clone();
        other_tag.view_tag = [4; 32];
        let output = PairedConfidential::encode_plaintext(
            &ConfidentialOutputPlaintext {
                asset_id: SOL_ASSET_ID,
                amount: 1,
                blinding: [7; 32],
                ring_program_id: None,
                data: Data::default(),
            },
            VIEW_TAG,
            &PairedEncode {
                pair_secret: &sent,
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        assert_eq!(
            (
                outcome(KeyExchangeMessage::accept(&other_tag, &recipient)),
                outcome(KeyExchangeMessage::accept(
                    &message,
                    &MlKemKeypair::new(parameter_set)
                )),
                outcome(KeyExchangeMessage::accept(
                    &message,
                    &MlKemKeypair::new(other_parameter_set)
                )),
                outcome(KeyExchangeMessage::accept(&output, &recipient)),
            ),
            (
                Err(TransactionError::Keypair(
                    KeypairError::AuthenticationFailed
                )),
                Err(TransactionError::Keypair(
                    KeypairError::AuthenticationFailed
                )),
                Err(TransactionError::BadDiscriminator(scheme.as_byte())),
                Err(TransactionError::BadDiscriminator(
                    EncryptedScheme::ConfidentialPaired.as_byte()
                )),
            ),
        );
    }
}

/// Decodes every published output tagged for `reader` and returns the amounts,
/// after checking each recovered UTXO against its published commitment.
fn read_outputs(
    proof: &SppProofInputs,
    reader: &ShieldedAddress,
    pair_secret: &PairSecret,
) -> Vec<u64> {
    let tag = reader.confidential_view_tag().unwrap();
    let mut amounts = Vec::new();
    for (index, (published, resolved)) in proof
        .external_data
        .outputs
        .iter()
        .zip(&proof.external_data.resolved_owner_tags)
        .enumerate()
    {
        if *resolved != tag {
            continue;
        }
        let message = MessageData {
            view_tag: *resolved,
            data: published.data.clone().unwrap(),
        };
        let plaintext = PairedConfidential::decode(
            &message,
            pair_secret,
            proof.external_data.salt,
            index as u32,
        )
        .unwrap();
        amounts.push(plaintext.amount);
        let utxo = plaintext
            .into_utxo(reader.signing_pubkey, &AssetRegistry::default())
            .unwrap();
        assert_eq!(
            published.utxo_hash,
            utxo.hash(
                &reader.nullifier_pubkey,
                &[0; 32],
                &[0; 32],
                proof.output_tree_id
            )
            .unwrap(),
            "output {index}",
        );
    }
    amounts.sort_unstable();
    amounts
}

fn finalized(recipients: &[(&ShieldedAddress, u64)], compact: bool) -> FinalizedTransaction {
    let owner = keypair(1);
    let sender = owner.shielded_address().unwrap();
    let inputs = vec![wallet_utxo(&owner, Mint::SOL, 20, 7, 1)];
    let payer = sender.solana_address().unwrap();
    let mut tx = if compact {
        ConfidentialTransaction::new_compact(inputs, payer)
    } else {
        ConfidentialTransaction::new(inputs, payer)
    }
    .unwrap();
    for (recipient, amount) in recipients {
        tx.transfer_sol(recipient, *amount).unwrap();
    }
    tx.finalize(&sender).unwrap()
}

#[test]
fn a_transfer_publishes_one_exchange_per_unpaired_recipient_and_every_reader_recovers_its_outputs()
{
    let sender = keypair(1).shielded_address().unwrap();
    let paired = keypair(2).shielded_address().unwrap();
    let first = keypair(3).shielded_address().unwrap();
    let second = keypair(4).shielded_address().unwrap();
    let sender_tag = sender.confidential_view_tag().unwrap();
    let paired_tag = paired.confidential_view_tag().unwrap();
    let first_tag = first.confidential_view_tag().unwrap();
    let second_tag = second.confidential_view_tag().unwrap();
    let paired_keys = MlKemKeypair::new(MlKemParameterSet::MlKem768);
    let first_keys = MlKemKeypair::new(MlKemParameterSet::MlKem768);
    let second_keys = MlKemKeypair::new(MlKemParameterSet::MlKem768);
    let recovery = MlKemRecoveryKey::new();
    // An exchange published before this transaction, for example through the
    // registry. The sender keeps nothing from it.
    let (earlier_exchange, _) =
        KeyExchangeMessage::encode(&paired_keys.pubkey(), paired_tag, &recovery).unwrap();
    let paired_secret = KeyExchangeMessage::accept(&earlier_exchange, &paired_keys).unwrap();

    let proof = PairedEncryption {
        recovery_key: &recovery,
        owners: &[
            (paired_tag, OutputOwnerKey::Paired),
            (first_tag, OutputOwnerKey::Unpaired(&first_keys.pubkey())),
            (second_tag, OutputOwnerKey::Unpaired(&second_keys.pubkey())),
        ],
    }
    // The first unpaired recipient's two outputs are apart, with the second
    // recipient's output between them.
    .encrypt(finalized(
        &[(&paired, 1), (&first, 2), (&second, 4), (&first, 3)],
        true,
    ))
    .unwrap();

    // One exchange per unpaired recipient, in first-output order; the two
    // outputs to the first recipient share one.
    let [first_exchange, second_exchange] = proof.external_data.messages.as_slice() else {
        panic!("expected two key exchange messages");
    };
    let first_secret = KeyExchangeMessage::accept(first_exchange, &first_keys).unwrap();
    let second_secret = KeyExchangeMessage::accept(second_exchange, &second_keys).unwrap();
    let scheme = Some(EncryptedScheme::KeyExchangeMlKem768.as_byte());
    assert_eq!(
        (
            first_exchange.view_tag,
            scheme_byte(first_exchange),
            first_secret.secret_bytes(),
            second_exchange.view_tag,
            scheme_byte(second_exchange),
            second_secret.secret_bytes(),
            paired_secret.secret_bytes(),
            proof.external_data.tx_viewing_pk,
        ),
        (
            first_tag,
            scheme,
            // The sender recomputes every secret from its recovery key.
            recovery.pair_secret(&first_tag).unwrap().secret_bytes(),
            second_tag,
            scheme,
            recovery.pair_secret(&second_tag).unwrap().secret_bytes(),
            recovery.pair_secret(&paired_tag).unwrap().secret_bytes(),
            [0; 33],
        ),
    );
    assert_eq!(
        (
            read_outputs(&proof, &paired, &paired_secret),
            read_outputs(&proof, &first, &first_secret),
            read_outputs(&proof, &second, &second_secret),
            // Change needs no exchange.
            read_outputs(&proof, &sender, &recovery.pair_secret(&sender_tag).unwrap()),
            proof.external_data.outputs.len(),
        ),
        (vec![1], vec![2, 3], vec![4], vec![10], 5),
    );
}

#[test]
fn random_dummies_match_the_real_ciphertext_length_and_publish_no_exchange() {
    let paired = keypair(2).shielded_address().unwrap();
    let paired_tag = paired.confidential_view_tag().unwrap();
    let recovery = MlKemRecoveryKey::new();
    let proof = PairedEncryption {
        recovery_key: &recovery,
        owners: &[(paired_tag, OutputOwnerKey::Paired)],
    }
    // Two recipient outputs and the change fill three of four output slots.
    .encrypt(finalized(&[(&paired, 1), (&paired, 2)], false))
    .unwrap();
    let pair_secret = recovery.pair_secret(&paired_tag).unwrap();

    let dummies = proof
        .output_utxos
        .iter()
        .filter(|output| output.is_dummy())
        .count();
    let lengths: Vec<usize> = proof
        .external_data
        .outputs
        .iter()
        .map(|published| published.data.as_ref().unwrap().len())
        .collect();
    let real_length = *lengths.first().unwrap();
    assert_eq!(
        (
            dummies,
            lengths,
            proof.external_data.messages.len(),
            read_outputs(&proof, &paired, &pair_secret),
        ),
        (1, vec![real_length; 4], 0, vec![1, 2]),
    );
}

#[test]
fn an_output_owner_neither_paired_nor_given_a_key_is_rejected() {
    let recipient = keypair(2).shielded_address().unwrap();
    let transaction = finalized(&[(&recipient, 1)], true);
    let slot_index = transaction
        .owner_tags()
        .iter()
        .position(|tag| tag.resolved == recipient.confidential_view_tag().unwrap())
        .unwrap();
    let result = PairedEncryption {
        recovery_key: &MlKemRecoveryKey::new(),
        owners: &[],
    }
    .encrypt(transaction);
    assert_eq!(
        result.err(),
        Some(TransactionError::MissingKeyExchange { slot_index })
    );
}

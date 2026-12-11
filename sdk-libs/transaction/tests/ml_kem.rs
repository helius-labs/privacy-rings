use borsh::BorshDeserialize;
use spr_event::OutputDataEncoding;
use spr_keypair::{
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemRecoveryKey},
    KeypairError, ViewingKey,
};
use spr_transaction::{
    serialization::{
        confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
        ml_kem::{MlKemConfidential, MlKemEncode},
        UtxoSerialization,
    },
    Data, DataRecord, EncryptedScheme, TransactionError, SOL_ASSET_ID,
};

const SALT: [u8; 16] = [9; 16];
const VIEW_TAG: [u8; 32] = [5; 32];
const SLOT: u32 = 3;

#[test]
fn pq_outputs_reuse_confidential_plaintext_and_count_all_encryption_overhead() {
    for (parameter_set, scheme, extra_bytes) in [
        (
            MlKemParameterSet::MlKem768,
            EncryptedScheme::ConfidentialMlKem768,
            1151,
        ),
        (
            MlKemParameterSet::MlKem1024,
            EncryptedScheme::ConfidentialMlKem1024,
            1631,
        ),
    ] {
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let classical = ViewingKey::new();
        for records in [vec![], vec![DataRecord::Memo(vec![1; 300])]] {
            let plaintext = ConfidentialOutputPlaintext {
                asset_id: SOL_ASSET_ID,
                amount: 42,
                blinding: [7; 32],
                ring_program_id: None,
                data: Data::new(records),
            };
            let encoded = MlKemConfidential::encode_plaintext(
                &plaintext,
                VIEW_TAG,
                &MlKemEncode {
                    recipient_pubkey: &recipient.pubkey(),
                    recovery_key: &recovery,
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
            let OutputDataEncoding::Encrypted(blob) =
                OutputDataEncoding::try_from_slice(&encoded.data).unwrap()
            else {
                panic!("expected encrypted output");
            };
            assert_eq!(
                (
                    encoded.view_tag,
                    blob.first().copied(),
                    encoded.data.len() - original.data.len()
                ),
                (VIEW_TAG, Some(scheme.as_byte()), extra_bytes),
            );
            assert_eq!(
                (
                    MlKemConfidential::decode(&encoded, &recipient, SALT, SLOT).unwrap(),
                    MlKemConfidential::decrypt_with_recovery_key(&encoded, &recovery, SALT, SLOT)
                        .unwrap(),
                ),
                (plaintext.clone(), plaintext),
            );
        }
    }
}

#[test]
fn moving_an_output_to_a_different_slot_salt_owner_or_scheme_is_rejected() {
    for parameter_set in [MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024] {
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let plaintext = ConfidentialOutputPlaintext {
            asset_id: SOL_ASSET_ID,
            amount: 42,
            blinding: [7; 32],
            ring_program_id: None,
            data: Data::default(),
        };
        let encoded = MlKemConfidential::encode_plaintext(
            &plaintext,
            VIEW_TAG,
            &MlKemEncode {
                recipient_pubkey: &recipient.pubkey(),
                recovery_key: &recovery,
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        let mut other_owner = encoded.clone();
        other_owner.view_tag = [4; 32];
        for (message, salt, slot) in [
            (&encoded, SALT, SLOT + 1),
            (&encoded, [8; 16], SLOT),
            (&other_owner, SALT, SLOT),
        ] {
            assert_eq!(
                (
                    MlKemConfidential::decode(message, &recipient, salt, slot),
                    MlKemConfidential::decrypt_with_recovery_key(message, &recovery, salt, slot),
                ),
                (
                    Err(TransactionError::Keypair(
                        KeypairError::AuthenticationFailed
                    )),
                    Err(TransactionError::Keypair(
                        KeypairError::AuthenticationFailed
                    )),
                ),
            );
        }
        let OutputDataEncoding::Encrypted(mut blob) =
            OutputDataEncoding::try_from_slice(&encoded.data).unwrap()
        else {
            panic!("expected encrypted output");
        };
        *blob.first_mut().unwrap() = EncryptedScheme::Confidential.as_byte();
        let mut wrong_scheme = encoded;
        wrong_scheme.data = borsh::to_vec(&OutputDataEncoding::Encrypted(blob)).unwrap();
        assert_eq!(
            MlKemConfidential::decode(&wrong_scheme, &recipient, SALT, SLOT),
            Err(TransactionError::BadDiscriminator(
                EncryptedScheme::Confidential.as_byte()
            )),
        );
    }
}

//! View root v2 key exchange and ConfidentialAes outputs: one exchange per
//! sender-recipient pair, then outputs the recipient opens by naming the
//! sender.
use spr_keypair::{
    v2::{PairSecret, TxKey, ViewRoot},
    KeypairError, ViewingScheme,
};
use spr_transaction::{
    serialization::{
        confidential::ConfidentialOutputPlaintext,
        confidential_aes::{
            ConfidentialAes, ConfidentialAesEncode, DecryptionServiceAes,
            DecryptionServiceAesEncode,
        },
        key_exchange::KeyExchangeMessage,
    },
    Data, DataRecord, EncryptedScheme, TransactionError, SOL_ASSET_ID,
};

const SENDER: [u8; 32] = [1; 32];
const SENDER_INDEX: u8 = 3;
const RECIPIENT_TAG: [u8; 32] = [2; 32];
const FIRST_NULLIFIER: [u8; 32] = [3; 32];
const SALT: [u8; 16] = [4; 16];
const SLOT: u32 = 1;

fn plaintext(records: Vec<DataRecord>) -> ConfidentialOutputPlaintext {
    ConfidentialOutputPlaintext {
        asset_id: SOL_ASSET_ID,
        amount: 42,
        blinding: [7; 32],
        ring_program_id: None,
        data: Data::new(records),
    }
}

#[test]
fn a_recipient_accepts_the_exchange_and_opens_the_outputs_of_the_sender_it_names() {
    let sender_root = ViewRoot::from_derivation_seed(&[5; 64]).unwrap();
    let recipient_root = ViewRoot::from_derivation_seed(&[6; 64]).unwrap();
    for (scheme, message_len, data_len) in [
        (ViewingScheme::MlKem512, 817, 824),
        (ViewingScheme::MlKem768, 1_137, 1_144),
        (ViewingScheme::MlKem1024, 1_617, 1_624),
    ] {
        let recipient = recipient_root.ml_kem_keypair(scheme).unwrap();

        // The sender hands over the pair secret once.
        let pair_secret = sender_root.pair_secret(&RECIPIENT_TAG).unwrap();
        let exchange =
            KeyExchangeMessage::new(&recipient.pubkey(), &pair_secret, &SENDER, &RECIPIENT_TAG)
                .unwrap();
        let published = exchange.encode(SENDER_INDEX, RECIPIENT_TAG).unwrap();
        let (exchange_sender_index, received) = KeyExchangeMessage::decode(&published).unwrap();
        let accepted = received
            .accept(&recipient, &SENDER, &published.view_tag)
            .unwrap();

        // Every later output is AES alone under the transaction key.
        let output = plaintext(vec![DataRecord::Memo(vec![9; 40])]);
        let encoded = ConfidentialAes::encode_plaintext(
            &output,
            RECIPIENT_TAG,
            &ConfidentialAesEncode {
                sender_index: SENDER_INDEX,
                tx_key: &pair_secret
                    .tx_key(&FIRST_NULLIFIER, &RECIPIENT_TAG)
                    .unwrap(),
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        let decoded = ConfidentialAes::decode(&encoded).unwrap();
        let tx_key = accepted
            .tx_key(&FIRST_NULLIFIER, &encoded.view_tag)
            .unwrap();

        assert_eq!(
            (
                exchange.serialize().unwrap().len(),
                exchange.serialize().unwrap().first().copied(),
                published.data.len(),
                received.clone(),
                received.scheme(),
                published.view_tag,
                *accepted.secret_bytes(),
                exchange_sender_index,
                decoded.sender_index,
                decoded.decrypt(&tx_key, SALT, SLOT).unwrap(),
            ),
            (
                message_len,
                Some(scheme.tag()),
                data_len,
                exchange,
                scheme,
                RECIPIENT_TAG,
                *pair_secret.secret_bytes(),
                SENDER_INDEX,
                SENDER_INDEX,
                output,
            ),
        );
    }
}

#[test]
fn a_confidential_aes_body_is_the_sender_index_and_a_plaintext_length_ciphertext() {
    let tx_key = PairSecret::from_bytes(&[1; 32])
        .tx_key(&FIRST_NULLIFIER, &RECIPIENT_TAG)
        .unwrap();
    for records in [vec![], vec![DataRecord::Memo(vec![1; 300])]] {
        let output = plaintext(records);
        let encoded = ConfidentialAes::encode_plaintext(
            &output,
            RECIPIENT_TAG,
            &ConfidentialAesEncode {
                sender_index: SENDER_INDEX,
                tx_key: &tx_key,
                salt: SALT,
                slot_index: SLOT,
            },
        )
        .unwrap();
        // borsh tag (1) || blob length (4) || scheme (1) || sender_index (1) || ciphertext.
        assert_eq!(
            encoded.data.len(),
            1 + 4 + 1 + 1 + output.serialize().unwrap().len(),
        );
        assert_ne!(
            ConfidentialAes::decode(&encoded)
                .unwrap()
                .decrypt(&tx_key, SALT, SLOT + 1)
                .ok(),
            Some(output),
        );
    }
}

#[test]
fn a_message_of_another_scheme_or_with_a_ciphertext_its_scheme_does_not_fix_is_rejected() {
    let recipient = ViewRoot::from_derivation_seed(&[6; 64])
        .unwrap()
        .ml_kem_keypair(ViewingScheme::MlKem768)
        .unwrap();
    let pair_secret = PairSecret::from_bytes(&[1; 32]);
    let exchange =
        KeyExchangeMessage::new(&recipient.pubkey(), &pair_secret, &SENDER, &RECIPIENT_TAG)
            .unwrap();
    let bytes = exchange.serialize().unwrap();
    let mut unknown_scheme = bytes.clone();
    *unknown_scheme.first_mut().unwrap() = 2;
    // The X25519 tag names a viewing scheme but no key exchange.
    let mut x25519_scheme = bytes.clone();
    *x25519_scheme.first_mut().unwrap() = ViewingScheme::X25519.tag();
    let mut trailing = bytes.clone();
    trailing.push(0);
    // A 1024 scheme byte over a 768 ciphertext: the body is too short.
    let mut mismatched = bytes.clone();
    *mismatched.first_mut().unwrap() = ViewingScheme::MlKem1024.tag();
    let output = ConfidentialAes::encode_plaintext(
        &plaintext(vec![]),
        RECIPIENT_TAG,
        &ConfidentialAesEncode {
            sender_index: SENDER_INDEX,
            tx_key: &pair_secret
                .tx_key(&FIRST_NULLIFIER, &RECIPIENT_TAG)
                .unwrap(),
            salt: SALT,
            slot_index: SLOT,
        },
    )
    .unwrap();

    assert_eq!(
        (
            KeyExchangeMessage::deserialize(&unknown_scheme).err(),
            KeyExchangeMessage::deserialize(&x25519_scheme).err(),
            matches!(
                KeyExchangeMessage::deserialize(&mismatched),
                Err(TransactionError::Deserialize(_))
            ),
            matches!(
                KeyExchangeMessage::deserialize(&trailing),
                Err(TransactionError::Deserialize(_))
            ),
            KeyExchangeMessage::decode(&output).err(),
            ConfidentialAes::decode(&exchange.encode(SENDER_INDEX, RECIPIENT_TAG).unwrap()).err(),
            exchange.accept(&recipient, &[9; 32], &RECIPIENT_TAG).err(),
        ),
        (
            Some(TransactionError::BadDiscriminator(2)),
            Some(TransactionError::BadDiscriminator(
                ViewingScheme::X25519.tag()
            )),
            true,
            true,
            Some(TransactionError::BadDiscriminator(
                EncryptedScheme::ConfidentialAes.as_byte()
            )),
            Some(TransactionError::BadDiscriminator(
                EncryptedScheme::KeyExchange.as_byte()
            )),
            Some(TransactionError::Keypair(
                KeypairError::AuthenticationFailed
            )),
        ),
    );
}

#[test]
fn a_decryption_service_output_opens_with_the_utxo_key_or_the_sender_key_that_wraps_it() {
    let sender_key = PairSecret::from_bytes(&[1; 32])
        .tx_key(&FIRST_NULLIFIER, &SENDER)
        .unwrap();
    let utxo_key = TxKey::from_bytes(&[8; 32]);
    let output = plaintext(vec![DataRecord::Memo(vec![9; 40])]);
    let encoded = DecryptionServiceAes::encode_plaintext(
        &output,
        RECIPIENT_TAG,
        &DecryptionServiceAesEncode {
            sender_index: SENDER_INDEX,
            utxo_key: &utxo_key,
            sender_key: &sender_key,
            salt: SALT,
            slot_index: SLOT,
        },
    )
    .unwrap();
    let decoded = DecryptionServiceAes::decode(&encoded).unwrap();
    let unwrapped = decoded.utxo_key(&sender_key, SALT, SLOT).unwrap();
    let paired = ConfidentialAes::encode_plaintext(
        &output,
        RECIPIENT_TAG,
        &ConfidentialAesEncode {
            sender_index: SENDER_INDEX,
            tx_key: &utxo_key,
            salt: SALT,
            slot_index: SLOT,
        },
    )
    .unwrap();

    // borsh tag (1) || blob length (4) || scheme (1) || sender_index (1) ||
    // encrypted_utxo_key (32) || ciphertext.
    assert_eq!(
        (
            encoded.data.len(),
            decoded.sender_index,
            *unwrapped.secret_bytes(),
            decoded.decrypt(&utxo_key, SALT, SLOT).unwrap(),
            utxo_key
                .decrypt_slot(decoded.ciphertext(), SALT, SLOT)
                .unwrap(),
            ConfidentialAes::decode(&encoded).err(),
            DecryptionServiceAes::decode(&paired).err(),
        ),
        (
            1 + 4 + 1 + 1 + 32 + output.serialize().unwrap().len(),
            SENDER_INDEX,
            *utxo_key.secret_bytes(),
            output.clone(),
            output.serialize().unwrap(),
            Some(TransactionError::BadDiscriminator(
                EncryptedScheme::DecryptionServiceAes.as_byte()
            )),
            Some(TransactionError::BadDiscriminator(
                EncryptedScheme::ConfidentialAes.as_byte()
            )),
        ),
    );
}

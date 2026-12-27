//! Shared cross-language vectors for the post-quantum encryption of
//! `docs/pq-encryption.md`: V2 key derivation, ML-KEM keys, the key exchange,
//! the transaction key and the ConfidentialAes and DecryptionServiceAes
//! outputs. `test-vectors/pq_encryption.json` is read here and by the
//! TypeScript SDK.
//!
//! ML-KEM encapsulation is randomized, so a key exchange vector pins the
//! recipient side: decoding the message and decapsulating its ciphertext with
//! the derived key must return the pair secret. An encapsulation for an
//! application is pinned the same way by its key. Every other value is
//! recomputed and compared. Regenerate after a format change with
//!
//! ```bash
//! cargo test -p spr-transaction --test pq_encryption_vectors print_pq_encryption_vectors -- --ignored --nocapture
//! ```

use serde::{Deserialize, Serialize};
use spr_event::MessageData;
use spr_keypair::{
    derivation::{derivation_message, DerivationVersion},
    v2::{self, PairSecret, TxKey},
    KeyVersion, ShieldedKeypair, SigningKey, ViewingScheme,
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
    Data, DataRecord, SOL_ASSET_ID,
};

const VECTORS_JSON: &str = include_str!("../../../test-vectors/pq_encryption.json");

const SIGNING_SECRET: [u8; 32] = [7; 32];
const SENDER: [u8; 32] = [1; 32];
const SENDER_INDEX: u8 = 3;
const RECIPIENT_OWNER_TAG: [u8; 32] = [2; 32];
const FIRST_NULLIFIER: [u8; 32] = [3; 32];
const SALT: [u8; 16] = [4; 16];
const SLOT_INDEX: u32 = 1;
const PAIR_SECRET: [u8; 32] = [5; 32];
const UTXO_KEY: [u8; 32] = [6; 32];
const SENDER_KEY: [u8; 32] = [8; 32];
const CONTEXT: &[u8] = b"example/v1";

const SCHEMES: [ViewingScheme; 4] = [
    ViewingScheme::X25519,
    ViewingScheme::MlKem512,
    ViewingScheme::MlKem768,
    ViewingScheme::MlKem1024,
];

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Vectors {
    description: String,
    viewing_schemes: Vec<SchemeCase>,
    derivation: Derivation,
    pair_secret: PairSecretCase,
    key_exchange: Vec<KeyExchangeCase>,
    encapsulation: Vec<EncapsulationCase>,
    tx_key: TxKeyCase,
    confidential_aes: ConfidentialAesCase,
    decryption_service_aes: DecryptionServiceAesCase,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct SchemeCase {
    name: String,
    tag: u8,
    key_version: u8,
}

/// The V2 keys of one ed25519 signing key. The derivation seed is the
/// signature over the `OffchainV1` derivation message.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Derivation {
    signing_secret: String,
    signer_pubkey: String,
    derivation_message: String,
    derivation_seed: String,
    nullifier_secret: String,
    nullifier_pubkey: String,
    owner_hash: String,
    ml_kem_pubkeys: Vec<MlKemPubkeyCase>,
}

/// `pubkey` is the encoded viewing pubkey, `tag || encapsulation key`.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct MlKemPubkeyCase {
    scheme: u8,
    pubkey: String,
}

/// The pair secret the derived view root sends to `recipient_owner_tag` under.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct PairSecretCase {
    recipient_owner_tag: String,
    pair_secret: String,
}

/// A key exchange to the derived key of `scheme`. `body` is the
/// `KeyExchangeMessage` (`scheme || kem_ciphertext || encrypted_pair_secret`),
/// `message_data` the `MessageData.data` it is published under
/// `recipient_owner_tag` as its view tag.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct KeyExchangeCase {
    scheme: u8,
    sender: String,
    sender_index: u8,
    recipient_owner_tag: String,
    pair_secret: String,
    kem_ciphertext: String,
    encrypted_pair_secret: String,
    body: String,
    message_data: String,
}

/// A key encapsulated to the derived key of `scheme` under `context`.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct EncapsulationCase {
    scheme: u8,
    context: String,
    kem_ciphertext: String,
    key: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct TxKeyCase {
    pair_secret: String,
    first_nullifier: String,
    owner_tag: String,
    tx_key: String,
}

/// `plaintext` is the serialized `ConfidentialOutputPlaintext`.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ConfidentialAesCase {
    tx_key: String,
    salt: String,
    slot_index: u32,
    sender_index: u8,
    view_tag: String,
    plaintext: String,
    ciphertext: String,
    message_data: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct DecryptionServiceAesCase {
    sender_key: String,
    utxo_key: String,
    salt: String,
    slot_index: u32,
    sender_index: u8,
    view_tag: String,
    plaintext: String,
    encrypted_utxo_key: String,
    ciphertext: String,
    message_data: String,
}

fn plaintext() -> ConfidentialOutputPlaintext {
    ConfidentialOutputPlaintext {
        asset_id: SOL_ASSET_ID,
        amount: 42,
        blinding: [9; 32],
        ring_program_id: None,
        data: Data::new(vec![DataRecord::Memo(b"pq".to_vec())]),
    }
}

fn ml_kem_schemes() -> impl Iterator<Item = ViewingScheme> {
    SCHEMES
        .into_iter()
        .filter(|scheme| *scheme != ViewingScheme::X25519)
}

fn keypair() -> ShieldedKeypair {
    ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&SIGNING_SECRET)).unwrap()
}

fn compute_derivation() -> Derivation {
    let signing_key = SigningKey::from_ed25519_bytes(&SIGNING_SECRET);
    let signer_pubkey = signing_key.pubkey().as_ed25519().unwrap();
    let derivation_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV1)
        .unwrap();
    let (nullifier_key, _) = v2::expand_roles(&derivation_seed).unwrap();
    let keypair = keypair();
    let v2_keys = keypair.v2().unwrap();
    Derivation {
        signing_secret: hex::encode(SIGNING_SECRET),
        signer_pubkey: hex::encode(signer_pubkey),
        derivation_message: hex::encode(derivation_message(
            DerivationVersion::OffchainV1,
            &signer_pubkey,
        )),
        derivation_seed: hex::encode(derivation_seed.as_slice()),
        nullifier_secret: hex::encode(nullifier_key.secret().as_slice()),
        nullifier_pubkey: hex::encode(nullifier_key.pubkey().unwrap().as_bytes()),
        owner_hash: hex::encode(v2_keys.owner_hash().unwrap()),
        ml_kem_pubkeys: ml_kem_schemes()
            .map(|scheme| MlKemPubkeyCase {
                scheme: scheme.tag(),
                pubkey: hex::encode(
                    keypair
                        .clone()
                        .with_scheme(scheme)
                        .unwrap()
                        .shielded_address()
                        .unwrap()
                        .viewing_pubkey
                        .to_bytes(),
                ),
            })
            .collect(),
    }
}

fn derived_ml_kem(scheme: ViewingScheme) -> v2::MlKemKeypair {
    let keypair = keypair();
    let v2 = keypair.v2().unwrap();
    v2.view_root().ml_kem_keypair(scheme).unwrap()
}

fn compute_key_exchange(scheme: ViewingScheme) -> KeyExchangeCase {
    let recipient = derived_ml_kem(scheme);
    let exchange = KeyExchangeMessage::new(
        &recipient.pubkey(),
        &PairSecret::from_bytes(&PAIR_SECRET),
        &SENDER,
        &RECIPIENT_OWNER_TAG,
    )
    .unwrap();
    let body = exchange.serialize().unwrap();
    let (kem_ciphertext, encrypted_pair_secret) = body
        .get(1..)
        .unwrap()
        .split_at(body.len() - 1 - v2::ENCRYPTED_PAIR_SECRET_LEN);
    KeyExchangeCase {
        scheme: scheme.tag(),
        sender: hex::encode(SENDER),
        sender_index: SENDER_INDEX,
        recipient_owner_tag: hex::encode(RECIPIENT_OWNER_TAG),
        pair_secret: hex::encode(PAIR_SECRET),
        kem_ciphertext: hex::encode(kem_ciphertext),
        encrypted_pair_secret: hex::encode(encrypted_pair_secret),
        body: hex::encode(&body),
        message_data: hex::encode(
            exchange
                .encode(SENDER_INDEX, RECIPIENT_OWNER_TAG)
                .unwrap()
                .data,
        ),
    }
}

fn compute_encapsulation(scheme: ViewingScheme) -> EncapsulationCase {
    let recipient = derived_ml_kem(scheme);
    let (kem_ciphertext, key) = recipient.pubkey().encapsulate(CONTEXT).unwrap();
    EncapsulationCase {
        scheme: scheme.tag(),
        context: hex::encode(CONTEXT),
        kem_ciphertext: hex::encode(kem_ciphertext),
        key: hex::encode(key.as_slice()),
    }
}

fn compute_deterministic(
    key_exchange: Vec<KeyExchangeCase>,
    encapsulation: Vec<EncapsulationCase>,
) -> Vectors {
    let plaintext = plaintext();
    let tx_key = PairSecret::from_bytes(&PAIR_SECRET)
        .tx_key(&FIRST_NULLIFIER, &RECIPIENT_OWNER_TAG)
        .unwrap();
    let utxo_key = TxKey::from_bytes(&UTXO_KEY);
    let sender_key = TxKey::from_bytes(&SENDER_KEY);
    let confidential = ConfidentialAes::encode_plaintext(
        &plaintext,
        RECIPIENT_OWNER_TAG,
        &ConfidentialAesEncode {
            sender_index: SENDER_INDEX,
            tx_key: &tx_key,
            salt: SALT,
            slot_index: SLOT_INDEX,
        },
    )
    .unwrap();
    let decryption_service = DecryptionServiceAes::encode_plaintext(
        &plaintext,
        RECIPIENT_OWNER_TAG,
        &DecryptionServiceAesEncode {
            sender_index: SENDER_INDEX,
            utxo_key: &utxo_key,
            sender_key: &sender_key,
            salt: SALT,
            slot_index: SLOT_INDEX,
        },
    )
    .unwrap();
    Vectors {
        description: "Cross-language vectors for docs/pq-encryption.md. Rust reads them in \
                      sdk-libs/transaction/tests/pq_encryption_vectors.rs. A key exchange is \
                      randomized: decapsulate kem_ciphertext with the derived key of its scheme \
                      and expect pair_secret. An encapsulation is randomized too: decapsulate \
                      kem_ciphertext under context and expect key. message_data is the borsh OutputDataEncoding \
                      published as MessageData.data. Hex strings are bytes in order."
            .to_string(),
        viewing_schemes: SCHEMES
            .into_iter()
            .map(|scheme| SchemeCase {
                name: format!("{scheme:?}"),
                tag: scheme.tag(),
                key_version: match scheme.version() {
                    KeyVersion::V1 => 1,
                    KeyVersion::V2 => 2,
                },
            })
            .collect(),
        derivation: compute_derivation(),
        pair_secret: PairSecretCase {
            recipient_owner_tag: hex::encode(RECIPIENT_OWNER_TAG),
            pair_secret: hex::encode(
                keypair()
                    .v2()
                    .unwrap()
                    .view_root()
                    .pair_secret(&RECIPIENT_OWNER_TAG)
                    .unwrap()
                    .secret_bytes()
                    .as_slice(),
            ),
        },
        key_exchange,
        encapsulation,
        tx_key: TxKeyCase {
            pair_secret: hex::encode(PAIR_SECRET),
            first_nullifier: hex::encode(FIRST_NULLIFIER),
            owner_tag: hex::encode(RECIPIENT_OWNER_TAG),
            tx_key: hex::encode(tx_key.secret_bytes().as_slice()),
        },
        confidential_aes: ConfidentialAesCase {
            tx_key: hex::encode(tx_key.secret_bytes().as_slice()),
            salt: hex::encode(SALT),
            slot_index: SLOT_INDEX,
            sender_index: SENDER_INDEX,
            view_tag: hex::encode(RECIPIENT_OWNER_TAG),
            plaintext: hex::encode(plaintext.serialize().unwrap()),
            ciphertext: hex::encode(
                tx_key
                    .encrypt_slot(&plaintext.serialize().unwrap(), SALT, SLOT_INDEX)
                    .unwrap(),
            ),
            message_data: hex::encode(confidential.data),
        },
        decryption_service_aes: DecryptionServiceAesCase {
            sender_key: hex::encode(SENDER_KEY),
            utxo_key: hex::encode(UTXO_KEY),
            salt: hex::encode(SALT),
            slot_index: SLOT_INDEX,
            sender_index: SENDER_INDEX,
            view_tag: hex::encode(RECIPIENT_OWNER_TAG),
            plaintext: hex::encode(plaintext.serialize().unwrap()),
            encrypted_utxo_key: hex::encode(
                sender_key
                    .wrap_utxo_key(&utxo_key, SALT, SLOT_INDEX)
                    .unwrap(),
            ),
            ciphertext: hex::encode(
                utxo_key
                    .encrypt_slot(&plaintext.serialize().unwrap(), SALT, SLOT_INDEX)
                    .unwrap(),
            ),
            message_data: hex::encode(decryption_service.data),
        },
    }
}

/// The committed exchange must open with the derived key, and its fields must
/// be the parts of its body and message.
fn check_key_exchange(case: &KeyExchangeCase) {
    let scheme = ViewingScheme::from_tag(case.scheme).unwrap();
    let recipient = derived_ml_kem(scheme);
    let message = MessageData {
        view_tag: hex::decode(&case.recipient_owner_tag)
            .unwrap()
            .try_into()
            .unwrap(),
        data: hex::decode(&case.message_data).unwrap(),
    };
    let (sender_index, exchange) = KeyExchangeMessage::decode(&message).unwrap();
    let sender: [u8; 32] = hex::decode(&case.sender).unwrap().try_into().unwrap();
    let pair_secret = exchange
        .accept(&recipient, &sender, &message.view_tag)
        .unwrap();
    assert_eq!(
        (
            sender_index,
            exchange.scheme(),
            hex::encode(exchange.serialize().unwrap()),
            format!(
                "{:02x}{}{}",
                case.scheme, case.kem_ciphertext, case.encrypted_pair_secret
            ),
            hex::encode(pair_secret.secret_bytes().as_slice()),
        ),
        (
            case.sender_index,
            scheme,
            case.body.clone(),
            case.body.clone(),
            case.pair_secret.clone(),
        ),
    );
}

fn check_encapsulation(case: &EncapsulationCase) {
    let key = derived_ml_kem(ViewingScheme::from_tag(case.scheme).unwrap())
        .decapsulate(
            &hex::decode(&case.kem_ciphertext).unwrap(),
            &hex::decode(&case.context).unwrap(),
        )
        .unwrap();
    assert_eq!(hex::encode(key.as_slice()), case.key);
}

fn committed() -> Vectors {
    serde_json::from_str(VECTORS_JSON).unwrap()
}

#[test]
fn deterministic_values_match_the_committed_vectors() {
    let randomized = committed();
    let recomputed = compute_deterministic(randomized.key_exchange, randomized.encapsulation);
    assert_eq!(recomputed, committed());
}

#[test]
fn every_committed_key_exchange_opens_with_the_derived_key() {
    let committed = committed();
    assert_eq!(
        committed
            .key_exchange
            .iter()
            .map(|case| case.scheme)
            .collect::<Vec<_>>(),
        ml_kem_schemes().map(ViewingScheme::tag).collect::<Vec<_>>(),
    );
    committed.key_exchange.iter().for_each(check_key_exchange);
}

#[test]
fn every_committed_encapsulation_returns_its_key() {
    let committed = committed();
    assert_eq!(
        committed
            .encapsulation
            .iter()
            .map(|case| case.scheme)
            .collect::<Vec<_>>(),
        ml_kem_schemes().map(ViewingScheme::tag).collect::<Vec<_>>(),
    );
    committed.encapsulation.iter().for_each(check_encapsulation);
}

#[test]
fn committed_outputs_decode_to_the_plaintext() {
    let committed = committed();
    let decode = |hex_data: &str| MessageData {
        view_tag: RECIPIENT_OWNER_TAG,
        data: hex::decode(hex_data).unwrap(),
    };
    let tx_key = PairSecret::from_bytes(&PAIR_SECRET)
        .tx_key(&FIRST_NULLIFIER, &RECIPIENT_OWNER_TAG)
        .unwrap();
    let confidential =
        ConfidentialAes::decode(&decode(&committed.confidential_aes.message_data)).unwrap();
    let decryption_service =
        DecryptionServiceAes::decode(&decode(&committed.decryption_service_aes.message_data))
            .unwrap();
    let utxo_key = decryption_service
        .utxo_key(&TxKey::from_bytes(&SENDER_KEY), SALT, SLOT_INDEX)
        .unwrap();
    assert_eq!(
        (
            confidential.sender_index,
            confidential.decrypt(&tx_key, SALT, SLOT_INDEX).unwrap(),
            decryption_service.sender_index,
            *utxo_key.secret_bytes(),
            decryption_service
                .decrypt(&utxo_key, SALT, SLOT_INDEX)
                .unwrap(),
        ),
        (
            SENDER_INDEX,
            plaintext(),
            SENDER_INDEX,
            UTXO_KEY,
            plaintext(),
        ),
    );
}

#[test]
#[ignore = "regenerates test-vectors/pq_encryption.json; run with --nocapture and commit the output"]
fn print_pq_encryption_vectors() {
    let vectors = compute_deterministic(
        ml_kem_schemes().map(compute_key_exchange).collect(),
        ml_kem_schemes().map(compute_encapsulation).collect(),
    );
    vectors.encapsulation.iter().for_each(check_encapsulation);
    vectors.key_exchange.iter().for_each(check_key_exchange);
    println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
}

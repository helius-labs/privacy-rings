use spr_keypair::v1::ViewingKey;
use spr_keypair::{
    hash::owner_hash, random_salt, CompressedShieldedAddress, Curve, KeypairError, ShieldedAddress,
    ShieldedKeypair, SigningKey, ViewingScheme,
};

use crate::{
    cases::nullifier::{expand_nullifier_secret, expand_viewing_pubkey},
    KeypairWorld,
};

pub(crate) fn address_consistent(world: &mut KeypairWorld, name: String) {
    let kp = world.keypair(&name);
    let expected = ShieldedAddress {
        signing_pubkey: kp.signing_pubkey(),
        nullifier_pubkey: kp.v1().nullifier_key().pubkey().unwrap(),
        viewing_pubkey: kp.v1().viewing_pubkey().into(),
    };
    assert_eq!(kp.v1().shielded_address().unwrap(), expected);

    let expected_owner_hash = owner_hash(
        &kp.signing_pubkey(),
        &kp.v1().nullifier_key().pubkey().unwrap(),
    )
    .unwrap();
    assert_eq!(
        kp.v1().compressed_address().unwrap(),
        CompressedShieldedAddress {
            owner_hash: expected_owner_hash,
            viewing_pubkey: kp.v1().viewing_pubkey().into(),
        }
    );
}

pub(crate) fn from_parts_keeps_detached_viewing_key(
    world: &mut KeypairWorld,
    signing: String,
    viewing: String,
) {
    let signing_clone = SigningKey::from_ed25519_bytes(&world.sig_key(&signing).secret_bytes());
    let viewing_clone = ViewingKey::from_bytes(&world.vk(&viewing).secret_bytes());
    let derived = ShieldedKeypair::from_keypair(signing_clone.clone()).unwrap();
    let kp = ShieldedKeypair::with_v1_viewing_key(signing_clone, viewing_clone).unwrap();
    assert_eq!(
        *kp.v1().nullifier_key().secret(),
        *derived.v1().nullifier_key().secret()
    );
    assert_eq!(kp.v1().viewing_key().pubkey(), world.vk(&viewing).pubkey());
    assert_ne!(
        kp.v1().viewing_key().pubkey(),
        derived.v1().viewing_key().pubkey()
    );
}

pub(crate) fn from_keypair_roots_both_keys_in_one_seed(world: &mut KeypairWorld, signing: String) {
    let sk = world.sig_key(&signing);
    let seed = sk.derivation_seed().unwrap();
    let kp = ShieldedKeypair::from_keypair(sk.clone()).unwrap();
    assert_eq!(
        *kp.v1().nullifier_key().secret(),
        expand_nullifier_secret(&seed, b"TSPP/nf_key/ed25519/v1")
    );
    assert_eq!(
        kp.v1().viewing_key().pubkey(),
        expand_viewing_pubkey(&seed, b"TSPP/view_key/ed25519/x25519/v1")
    );
}

pub(crate) fn new_derives_viewing_key_from_signing_key(world: &mut KeypairWorld, name: String) {
    let kp = world.keypair(&name);
    let rederived = ShieldedKeypair::from_keypair(kp.signing_key().clone()).unwrap();
    assert_eq!(
        kp.v1().viewing_key().pubkey(),
        rederived.v1().viewing_key().pubkey()
    );
    assert_eq!(
        *kp.v1().nullifier_key().secret(),
        *rederived.v1().nullifier_key().secret()
    );
}

pub(crate) fn random_constructors_pick_their_rail() {
    use solana_signer::Signer;

    let ed = ShieldedKeypair::new_ed25519().unwrap();
    assert_eq!(ed.curve(), Curve::Ed25519);
    assert_eq!(
        ed.try_pubkey().unwrap().to_bytes(),
        ed.signing_pubkey().as_ed25519().unwrap()
    );
    let rederived = ShieldedKeypair::from_keypair(ed.signing_key().clone()).unwrap();
    assert_eq!(
        *ed.v1().nullifier_key().secret(),
        *rederived.v1().nullifier_key().secret()
    );
    assert_eq!(
        ed.v1().viewing_key().pubkey(),
        rederived.v1().viewing_key().pubkey()
    );

    assert_ne!(
        ShieldedKeypair::new_ed25519()
            .unwrap()
            .owner_hash()
            .unwrap(),
        ed.v1().owner_hash().unwrap()
    );
}

pub(crate) fn solana_signer_matches_solana_keypair() {
    use solana_signer::Signer;

    let secret = [7u8; 32];
    let shielded = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&secret)).unwrap();
    let solana = solana_keypair::Keypair::new_from_array(secret);
    assert_eq!(shielded.try_pubkey().unwrap(), solana.pubkey());
    let msg = b"tx message";
    assert_eq!(
        shielded.try_sign_message(msg).unwrap(),
        solana.sign_message(msg)
    );

    assert!(shielded
        .try_sign_message(spr_keypair::derivation::ED25519_DERIVATION_MSG)
        .is_err());
}

pub(crate) fn facade_sign_nullifier(world: &mut KeypairWorld, name: String) {
    let kp = world.keypair(&name);
    let msg = [7u8; 32];
    assert!(kp
        .signing_pubkey()
        .verify_message(&msg, &kp.sign_message(&msg).unwrap()));
    let utxo_hash = [5u8; 32];
    let blinding = [6u8; 32];
    assert_eq!(
        kp.v1().nullifier(&utxo_hash, &blinding).unwrap(),
        kp.v1()
            .nullifier_key()
            .nullifier(&utxo_hash, &blinding)
            .unwrap()
    );
}

pub(crate) fn facade_shared_tags(world: &mut KeypairWorld, sender: String, recipient: String) {
    let send = world
        .keypair(&sender)
        .v1()
        .viewing_key()
        .get_send_shared_view_tag(&world.keypair(&recipient).v1().viewing_pubkey(), 0)
        .unwrap();
    let recv = world
        .keypair(&recipient)
        .v1()
        .viewing_key()
        .get_recipient_shared_view_tag(&world.keypair(&sender).v1().viewing_pubkey(), 0)
        .unwrap();
    assert_eq!(send, recv);
}

pub(crate) fn facade_transfer(world: &mut KeypairWorld, sender: String, recipient: String) {
    let first_nullifier = world
        .keypair(&sender)
        .v1()
        .nullifier(&[1u8; 32], &[2u8; 32])
        .unwrap();
    let recipient_pubkey = world.keypair(&recipient).v1().viewing_pubkey();
    let payload = b"owner || asset || amount || blinding".to_vec();

    let tx = world
        .keypair(&sender)
        .v1()
        .viewing_key()
        .get_transaction_viewing_key(&first_nullifier)
        .unwrap();
    let salt = random_salt();
    let ct = tx
        .encrypt_slot(&recipient_pubkey, &payload, salt, 1)
        .unwrap();

    let decrypted = world
        .keypair(&recipient)
        .v1()
        .viewing_key()
        .decrypt_utxo(&ct, &tx.pubkey(), salt, 1)
        .unwrap();
    assert_eq!(decrypted, payload);
}

pub(crate) fn text_address_round_trips(world: &mut KeypairWorld, name: String) {
    let keypair = world.keypair(&name);
    let v1 = keypair.v1().shielded_address().unwrap();
    let v2 = keypair.v2().unwrap().shielded_address().unwrap();
    let largest = ml_kem_1024_address(keypair);
    let round_trip = |address: &ShieldedAddress| {
        let text = address.to_string();
        (
            bs58::decode(&text).into_vec().unwrap().len(),
            text.parse::<ShieldedAddress>(),
        )
    };
    assert_eq!(
        (round_trip(&v1), round_trip(&v2), round_trip(&largest)),
        (
            (99, Ok(v1.clone())),
            (1251, Ok(v2.clone())),
            (1635, Ok(largest.clone()))
        )
    );
}

fn ml_kem_1024_address(keypair: &ShieldedKeypair) -> ShieldedAddress {
    keypair
        .clone()
        .with_scheme(ViewingScheme::MlKem1024)
        .unwrap()
        .shielded_address()
        .unwrap()
}

pub(crate) fn text_address_rejects_malformed(world: &mut KeypairWorld, name: String) {
    let keypair = world.keypair(&name);
    let v1 = keypair.v1().shielded_address().unwrap().to_bytes();
    let v2 = keypair.v2().unwrap().shielded_address().unwrap().to_bytes();
    let largest = ml_kem_1024_address(keypair).to_bytes();
    let parse = |bytes: &[u8]| {
        bs58::encode(bytes)
            .into_string()
            .parse::<ShieldedAddress>()
            .unwrap_err()
    };
    let with_byte = |bytes: &[u8], index: usize, value: u8| {
        let mut bytes = bytes.to_vec();
        if let Some(byte) = bytes.get_mut(index) {
            *byte = value;
        }
        bytes
    };
    let viewing_start = 34 + 32;

    assert_eq!(
        (
            parse(&v1[..viewing_start - 1]),
            parse(&v1[..v1.len() - 1]),
            parse(&[v1.as_slice(), &[0]].concat()),
            parse(&v2[..v2.len() - 1]),
            // Longer than any address, so the text decoder itself refuses it.
            parse(&[largest.as_slice(), &[1]].concat()),
            parse(&with_byte(&v2, viewing_start, 1)),
            parse(&with_byte(&v1, viewing_start, 2)),
            parse(&with_byte(&v1, 0, 9)),
            "not base58 0OIl".parse::<ShieldedAddress>().unwrap_err(),
        ),
        (
            KeypairError::InvalidShieldedAddress,
            KeypairError::InvalidPublicKey,
            KeypairError::InvalidPublicKey,
            KeypairError::InvalidPublicKey,
            KeypairError::InvalidShieldedAddress,
            KeypairError::InvalidPublicKey,
            KeypairError::InvalidPublicKey,
            KeypairError::InvalidSignatureType(9),
            KeypairError::InvalidShieldedAddress,
        ),
    );
}

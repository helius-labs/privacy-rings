use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport};
use sha3::Sha3_512;
use spr_keypair::{
    derivation::{
        derivation_message, ed25519_derivation_message, is_derivation_input, DerivationVersion,
        OFFCHAIN_MESSAGE_MAGIC,
    },
    v2::{PairSecret, ViewRoot, ENCRYPTED_PAIR_SECRET_LEN, ML_KEM_768_CIPHERTEXT_LEN},
    KeypairError, SigningKey, ViewingScheme,
};

const ML_KEM_SCHEMES: [ViewingScheme; 3] = [
    ViewingScheme::MlKem512,
    ViewingScheme::MlKem768,
    ViewingScheme::MlKem1024,
];
const SEED: [u8; 64] = [7; 64];
const SENDER: [u8; 32] = [1; 32];
const RECIPIENT_TAG: [u8; 32] = [2; 32];

fn outcome(result: Result<PairSecret, KeypairError>) -> Result<(), KeypairError> {
    result.map(|_| ())
}

#[test]
fn view_root_v2_derives_the_ml_kem_seed_and_pair_secret_with_hkdf_sha3_512() {
    let (root, _) = Hkdf::<Sha3_512>::extract(Some(b"TSPP/view_root/ml-kem/v2"), &SEED);
    let expand = |info: &[&[u8]], out: &mut [u8]| {
        Hkdf::<Sha3_512>::from_prk(&root)
            .unwrap()
            .expand_multi_info(info, out)
            .unwrap();
    };
    let mut ml_kem_seed = [0u8; 64];
    expand(&[b"TSPP/ml-kem/seed/v1"], &mut ml_kem_seed);
    let mut pair_secret = [0u8; 32];
    expand(
        &[b"TSPP/ml-kem/pair/send/v1", &RECIPIENT_TAG],
        &mut pair_secret,
    );

    let view_root = ViewRoot::from_derivation_seed(&SEED).unwrap();
    assert_eq!(
        (
            *view_root
                .pair_secret(&RECIPIENT_TAG)
                .unwrap()
                .secret_bytes(),
            view_root
                .ml_kem_keypair(ViewingScheme::MlKem512)
                .unwrap()
                .pubkey()
                .to_bytes(),
            view_root
                .ml_kem_keypair(ViewingScheme::MlKem768)
                .unwrap()
                .pubkey()
                .to_bytes(),
            view_root
                .ml_kem_keypair(ViewingScheme::MlKem1024)
                .unwrap()
                .pubkey()
                .to_bytes(),
        ),
        (
            pair_secret,
            [
                &[5][..],
                &ml_kem::DecapsulationKey512::from_seed(ml_kem_seed.into())
                    .encapsulation_key()
                    .to_bytes(),
            ]
            .concat(),
            [
                &[6][..],
                &ml_kem::DecapsulationKey768::from_seed(ml_kem_seed.into())
                    .encapsulation_key()
                    .to_bytes(),
            ]
            .concat(),
            [
                &[7][..],
                &ml_kem::DecapsulationKey1024::from_seed(ml_kem_seed.into())
                    .encapsulation_key()
                    .to_bytes(),
            ]
            .concat(),
        ),
    );
    assert_eq!(
        ViewRoot::from_derivation_seed(&SEED[..63]).map(|_| ()),
        Err(KeypairError::InvalidDerivationSeed {
            got: 63,
            expected: 64
        }),
    );
}

#[test]
fn the_offchain_v1_derivation_message_is_signed_only_through_the_derivation_seed() {
    let signing_key = SigningKey::from_ed25519_bytes(&[9; 32]);
    let signer = signing_key.pubkey().as_ed25519().unwrap();
    let message = derivation_message(DerivationVersion::OffchainV1, &signer);
    let expected = [
        OFFCHAIN_MESSAGE_MAGIC.as_slice(),
        &[1, 1],
        &signer,
        b"TSPP/derive/v1",
    ]
    .concat();
    let seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV1)
        .unwrap();
    assert_eq!(
        (
            message.clone(),
            derivation_message(DerivationVersion::OffchainV0, &signer),
            is_derivation_input(&message),
            signing_key.sign_message(&message),
            *seed != *signing_key.derivation_seed().unwrap(),
        ),
        (
            expected,
            ed25519_derivation_message(&signer),
            true,
            Err(KeypairError::DerivationInput),
            true,
        ),
    );
}

#[test]
fn a_key_exchange_hands_the_recipient_the_pair_secret_under_hkdf_sha3_512_and_aes_gcm() {
    let recipient = ViewRoot::from_derivation_seed(&[3; 64])
        .unwrap()
        .ml_kem_keypair(ViewingScheme::MlKem768)
        .unwrap();
    let pair_secret = ViewRoot::from_derivation_seed(&SEED)
        .unwrap()
        .pair_secret(&RECIPIENT_TAG)
        .unwrap();
    let (kem_ciphertext, encrypted_pair_secret) = recipient
        .pubkey()
        .wrap_pair_secret(&pair_secret, &SENDER, &RECIPIENT_TAG)
        .unwrap();

    // Open the exchange from the formula alone.
    let mut ml_kem_seed = [0u8; 64];
    let (root, _) = Hkdf::<Sha3_512>::extract(Some(b"TSPP/view_root/ml-kem/v2"), &[3; 64]);
    Hkdf::<Sha3_512>::from_prk(&root)
        .unwrap()
        .expand(b"TSPP/ml-kem/seed/v1", &mut ml_kem_seed)
        .unwrap();
    let shared_secret = ml_kem::DecapsulationKey768::from_seed(ml_kem_seed.into())
        .decapsulate(kem_ciphertext.as_slice().try_into().unwrap());
    let mut okm = [0u8; 44];
    Hkdf::<Sha3_512>::new(Some(&kem_ciphertext), &shared_secret)
        .expand_multi_info(
            &[b"TSPP/ml-kem/pair/wrap/v1", &[6], &SENDER, &RECIPIENT_TAG],
            &mut okm,
        )
        .unwrap();
    let (key, nonce) = okm.split_at(32);
    let opened = Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), encrypted_pair_secret.as_slice())
        .unwrap();

    assert_eq!(
        (
            kem_ciphertext.len(),
            opened,
            *recipient
                .unwrap_pair_secret(
                    &kem_ciphertext,
                    &encrypted_pair_secret,
                    &SENDER,
                    &RECIPIENT_TAG
                )
                .unwrap()
                .secret_bytes(),
        ),
        (
            ML_KEM_768_CIPHERTEXT_LEN,
            pair_secret.secret_bytes().to_vec(),
            *pair_secret.secret_bytes(),
        ),
    );
}

#[test]
fn a_key_exchange_for_another_key_sender_or_owner_tag_or_with_a_modified_body_is_rejected() {
    for scheme in ML_KEM_SCHEMES {
        let recipient = ViewRoot::from_derivation_seed(&[3; 64])
            .unwrap()
            .ml_kem_keypair(scheme)
            .unwrap();
        let other_recipient = ViewRoot::from_derivation_seed(&[4; 64])
            .unwrap()
            .ml_kem_keypair(scheme)
            .unwrap();
        let pair_secret = PairSecret::from_bytes(&[5; 32]);
        let (kem_ciphertext, encrypted) = recipient
            .pubkey()
            .wrap_pair_secret(&pair_secret, &SENDER, &RECIPIENT_TAG)
            .unwrap();
        let unwrap = |kem_ciphertext: &[u8],
                      encrypted: &[u8; ENCRYPTED_PAIR_SECRET_LEN],
                      sender: &[u8; 32],
                      tag: &[u8; 32]| {
            outcome(recipient.unwrap_pair_secret(kem_ciphertext, encrypted, sender, tag))
        };
        let mut modified_kem_ciphertext = kem_ciphertext.clone();
        *modified_kem_ciphertext.first_mut().unwrap() ^= 1;
        let mut modified_encrypted = encrypted;
        *modified_encrypted.last_mut().unwrap() ^= 1;
        assert_eq!(
            [
                unwrap(&kem_ciphertext, &encrypted, &SENDER, &RECIPIENT_TAG),
                outcome(other_recipient.unwrap_pair_secret(
                    &kem_ciphertext,
                    &encrypted,
                    &SENDER,
                    &RECIPIENT_TAG
                )),
                unwrap(&kem_ciphertext, &encrypted, &[9; 32], &RECIPIENT_TAG),
                unwrap(&kem_ciphertext, &encrypted, &SENDER, &[9; 32]),
                unwrap(
                    &modified_kem_ciphertext,
                    &encrypted,
                    &SENDER,
                    &RECIPIENT_TAG
                ),
                unwrap(
                    &kem_ciphertext,
                    &modified_encrypted,
                    &SENDER,
                    &RECIPIENT_TAG
                ),
                unwrap(&kem_ciphertext[1..], &encrypted, &SENDER, &RECIPIENT_TAG),
            ],
            [
                Ok(()),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::InvalidCiphertext),
            ],
            "{scheme:?}",
        );
    }
}

#[test]
fn a_key_exchange_of_one_ml_kem_scheme_is_rejected_by_a_keypair_of_another() {
    let view_root = ViewRoot::from_derivation_seed(&[3; 64]).unwrap();
    let pair_secret = PairSecret::from_bytes(&[5; 32]);
    for sent in ML_KEM_SCHEMES {
        let (kem_ciphertext, encrypted) = view_root
            .ml_kem_keypair(sent)
            .unwrap()
            .pubkey()
            .wrap_pair_secret(&pair_secret, &SENDER, &RECIPIENT_TAG)
            .unwrap();
        for held in ML_KEM_SCHEMES {
            let expected = if held == sent {
                Ok(())
            } else {
                Err(KeypairError::InvalidCiphertext)
            };
            assert_eq!(
                outcome(view_root.ml_kem_keypair(held).unwrap().unwrap_pair_secret(
                    &kem_ciphertext,
                    &encrypted,
                    &SENDER,
                    &RECIPIENT_TAG
                )),
                expected,
                "{sent:?} opened with {held:?}",
            );
        }
    }
}

#[test]
fn a_view_root_restores_from_its_bytes() {
    let root = ViewRoot::from_derivation_seed(&SEED).unwrap();
    let restored = ViewRoot::from_bytes(&root.secret_bytes());
    let keys = |root: &ViewRoot| {
        (
            *root.pair_secret(&RECIPIENT_TAG).unwrap().secret_bytes(),
            root.ml_kem_keypair(ViewingScheme::MlKem1024)
                .unwrap()
                .pubkey(),
        )
    };
    assert_eq!(keys(&restored), keys(&root));
}

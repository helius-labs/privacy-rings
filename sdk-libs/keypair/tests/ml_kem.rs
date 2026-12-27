use hkdf::Hkdf;
use ml_kem::Decapsulate;
use sha3::Sha3_512;
use spr_keypair::{
    v2::{MlKemKeypair, MlKemPubkey},
    KeypairError, ViewingScheme,
};

const ML_KEM_SCHEMES: [ViewingScheme; 3] = [
    ViewingScheme::MlKem512,
    ViewingScheme::MlKem768,
    ViewingScheme::MlKem1024,
];

#[test]
fn public_keys_import_their_encoding_and_reject_malformed_bytes() {
    for (viewing_scheme, pubkey_len) in ML_KEM_SCHEMES.into_iter().zip([800, 1184, 1568]) {
        let pubkey = MlKemKeypair::from_seed(viewing_scheme, &[7; 64])
            .unwrap()
            .pubkey();
        let bytes = pubkey.to_bytes();
        let scheme = viewing_scheme.tag();
        assert_eq!(
            (bytes.len(), bytes.first().copied()),
            (1 + pubkey_len, Some(scheme))
        );
        assert_eq!(MlKemPubkey::from_bytes(&bytes), Ok(pubkey));
        let other_scheme = if scheme == 7 { 6 } else { scheme + 1 };
        let key = &bytes[1..];
        let with_scheme = |scheme: u8, key: &[u8]| [&[scheme][..], key].concat();
        for bytes in [
            vec![],
            vec![scheme],
            with_scheme(scheme, &vec![0; pubkey_len - 1]),
            with_scheme(scheme, &vec![255; pubkey_len]),
            with_scheme(other_scheme, key),
            with_scheme(2, key),
            with_scheme(ViewingScheme::X25519.tag(), key),
        ] {
            assert_eq!(
                MlKemPubkey::from_bytes(&bytes),
                Err(KeypairError::InvalidPublicKey)
            );
        }
    }
}

#[test]
fn an_x25519_scheme_derives_no_ml_kem_keypair() {
    assert_eq!(
        MlKemKeypair::from_seed(ViewingScheme::X25519, &[7; 64]).err(),
        Some(KeypairError::UnsupportedViewingScheme)
    );
}

#[test]
fn an_encapsulated_key_is_hkdf_sha3_512_of_the_shared_secret_under_the_context() {
    let recipient = MlKemKeypair::from_seed(ViewingScheme::MlKem768, &[7; 64]).unwrap();
    let (kem_ciphertext, key) = recipient.pubkey().encapsulate(b"app/v1").unwrap();

    let shared_secret = ml_kem::DecapsulationKey768::from_seed([7; 64].into())
        .decapsulate(kem_ciphertext.as_slice().try_into().unwrap());
    let mut expected = [0u8; 32];
    Hkdf::<Sha3_512>::new(Some(&kem_ciphertext), &shared_secret)
        .expand(b"TSPP/ml-kem/encapsulate/v1\x06app/v1", &mut expected)
        .unwrap();

    assert_eq!(
        (
            *key,
            *recipient.decapsulate(&kem_ciphertext, b"app/v1").unwrap(),
        ),
        (expected, expected),
    );
}

#[test]
fn an_encapsulated_key_is_separated_by_context_recipient_and_ciphertext() {
    for scheme in ML_KEM_SCHEMES {
        let recipient = MlKemKeypair::from_seed(scheme, &[7; 64]).unwrap();
        let other = MlKemKeypair::from_seed(scheme, &[8; 64]).unwrap();
        let (kem_ciphertext, key) = recipient.pubkey().encapsulate(b"app/v1").unwrap();
        let mut modified = kem_ciphertext.clone();
        *modified.first_mut().unwrap() ^= 1;
        assert_eq!(
            recipient.decapsulate(&kem_ciphertext, b"app/v1").unwrap(),
            key
        );
        for unrelated in [
            recipient.decapsulate(&kem_ciphertext, b"app/v2").unwrap(),
            recipient.decapsulate(&kem_ciphertext, b"").unwrap(),
            other.decapsulate(&kem_ciphertext, b"app/v1").unwrap(),
            recipient.decapsulate(&modified, b"app/v1").unwrap(),
            recipient.pubkey().encapsulate(b"app/v1").unwrap().1,
        ] {
            assert_ne!(unrelated, key, "{scheme:?}");
        }
        for foreign in ML_KEM_SCHEMES.into_iter().filter(|held| *held != scheme) {
            assert_eq!(
                MlKemKeypair::from_seed(foreign, &[7; 64])
                    .unwrap()
                    .decapsulate(&kem_ciphertext, b"app/v1"),
                Err(KeypairError::InvalidCiphertext),
                "{scheme:?} opened with {foreign:?}",
            );
        }
    }
}

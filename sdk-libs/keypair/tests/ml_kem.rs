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

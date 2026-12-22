use spr_keypair::{
    v2::{MlKemKeypair, MlKemParameterSet, MlKemPubkey},
    KeypairError,
};

const PARAMETER_SETS: [MlKemParameterSet; 2] =
    [MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024];

#[test]
fn public_keys_import_their_encoding_and_reject_malformed_bytes() {
    for (parameter_set, pubkey_len) in PARAMETER_SETS.into_iter().zip([1184, 1568]) {
        let pubkey = MlKemKeypair::from_seed(parameter_set, &[7; 64]).pubkey();
        let bytes = pubkey.to_bytes();
        let scheme = parameter_set.kem_scheme();
        assert_eq!(
            (bytes.len(), bytes.first().copied()),
            (1 + pubkey_len, Some(scheme))
        );
        assert_eq!(MlKemPubkey::from_bytes(&bytes), Ok(pubkey));
        let other_scheme = 1 - scheme;
        let key = &bytes[1..];
        let with_scheme = |scheme: u8, key: &[u8]| [&[scheme][..], key].concat();
        for bytes in [
            vec![],
            vec![scheme],
            with_scheme(scheme, &vec![0; pubkey_len - 1]),
            with_scheme(scheme, &vec![255; pubkey_len]),
            with_scheme(other_scheme, key),
            with_scheme(2, key),
        ] {
            assert_eq!(
                MlKemPubkey::from_bytes(&bytes),
                Err(KeypairError::InvalidPublicKey)
            );
        }
    }
}

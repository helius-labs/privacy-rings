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
        assert_eq!(bytes.len(), pubkey_len);
        assert_eq!(MlKemPubkey::from_bytes(parameter_set, &bytes), Ok(pubkey));
        for bytes in [vec![], vec![0; pubkey_len - 1], vec![255; pubkey_len]] {
            assert_eq!(
                MlKemPubkey::from_bytes(parameter_set, &bytes),
                Err(KeypairError::InvalidPublicKey)
            );
        }
    }
}

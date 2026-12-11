//! The attester key against `test-vectors/attester.json`.

mod common;

use spr_prover_server::proving::attester::AttesterKey;
use zeroize::Zeroizing;

#[test]
fn attester_public_key_matches_the_vector() {
    let vector = common::attester_vector();
    assert_eq!(
        hex::encode(common::attester_key().public_key()),
        vector["publicKey"].as_str().expect("publicKey")
    );
}

#[test]
fn an_attester_key_outside_one_to_n_is_refused() {
    let order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    let mut n = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(order, n.as_mut()).expect("hex");
    for secret in [Zeroizing::new([0u8; 32]), n] {
        assert!(AttesterKey::from_bytes(&secret).is_err());
    }
}

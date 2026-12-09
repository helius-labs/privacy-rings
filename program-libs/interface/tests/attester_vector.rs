use spr_hasher::secp256k1::secp256k1_recover;
use spr_interface::{
    attester::{attester_digest, attester_id, is_low_s, AttestedProof},
    verifying_keys::transfer_confidential_1_2,
};

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2, "unexpected hex length for {s}");
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex");
    }
    out
}

#[test]
fn shared_attester_vector_matches_rust() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/attester.json")).unwrap();
    assert_eq!(vector["circuit"], "transfer_confidential_1_2");

    let vk_delta_g2: [u8; 128] = decode_hex(vector["vkDeltaG2"].as_str().unwrap());
    assert_eq!(
        vk_delta_g2,
        transfer_confidential_1_2::VERIFYINGKEY.vk_delta_g2
    );

    let public_input_hash: [u8; 32] = decode_hex(vector["publicInputHash"].as_str().unwrap());
    let expected_digest: [u8; 32] = decode_hex(vector["digest"].as_str().unwrap());
    let proof: [u8; 192] = decode_hex(vector["proof"].as_str().unwrap());
    let proof = AttestedProof {
        a: proof[..32].try_into().unwrap(),
        b: proof[32..160].try_into().unwrap(),
        c: proof[160..].try_into().unwrap(),
        commitment: None,
    };
    let digest = attester_digest(&vk_delta_g2, &public_input_hash, &proof).unwrap();
    assert_eq!(digest, expected_digest);

    let sig_65: [u8; 65] = decode_hex(vector["signature"].as_str().unwrap());
    let sig_64: [u8; 64] = sig_65[..64].try_into().unwrap();
    let recovery_id = sig_65[64];
    assert!(recovery_id <= 1);
    assert!(is_low_s(&sig_64));

    let recovered_pubkey = secp256k1_recover(&digest, recovery_id, &sig_64).unwrap();
    let expected_pubkey: [u8; 64] = decode_hex(vector["publicKey"].as_str().unwrap());
    assert_eq!(recovered_pubkey, expected_pubkey);

    let recovered_id = attester_id(&recovered_pubkey).unwrap();
    let expected_id: [u8; 20] = decode_hex(vector["attesterId"].as_str().unwrap());
    assert_eq!(recovered_id, expected_id);
    // Test builds of the program name this key as their attester.
    #[cfg(feature = "insecure-test-attester")]
    assert_eq!(expected_id, spr_interface::attester::ATTESTER);
}

use solana_secp256k1_recover::secp256k1_recover;
use spr_interface::{
    attester::{attester_digest, is_low_s, Groth16Proof},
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
    let proof = Groth16Proof {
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
    assert!(is_low_s(&sig_64));

    let recovered_pubkey = secp256k1_recover(&digest, recovery_id, &sig_64).unwrap();
    let expected_pubkey: [u8; 64] = decode_hex(vector["publicKey"].as_str().unwrap());
    assert_eq!(recovered_pubkey.to_bytes(), expected_pubkey);
    // Test builds of the program name this key as their attester.
    #[cfg(feature = "insecure-test-attester")]
    assert_eq!(expected_pubkey, spr_interface::attester::ATTESTER);
}

/// The program compares a recovered key with `ATTESTER`, and recovery only
/// returns points of the curve: a mistyped key would reject every proof, the
/// way the unset key of a default build does on purpose.
#[test]
fn the_attester_is_a_curve_point_unless_unset() {
    let mut sec1 = [0x04u8; 65];
    sec1[1..].copy_from_slice(&spr_interface::attester::ATTESTER);
    let is_point = k256::PublicKey::from_sec1_bytes(&sec1).is_ok();
    let names_an_attester = cfg!(any(
        feature = "insecure-test-attester",
        feature = "devnet-attester"
    ));
    assert_eq!(is_point, names_an_attester);
}

//! Final ceremony proofs generated from the R1CS compiled at the integration base.
//! Source, checkpoint and export pins are recorded in docs/eddsa-rings-ceremony.md.
use groth16_solana::groth16::{negate_g1_be, Groth16Verifier, Groth16Verifyingkey};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    id: String,
    a: Vec<u8>,
    b: Vec<u8>,
    c: Vec<u8>,
    public: [[u8; 32]; 1],
    commitment: Option<Vec<u8>>,
    pok: Option<Vec<u8>>,
}

fn verify(v: &Vector, public: &[[u8; 32]; 1], vk: &Groth16Verifyingkey) -> bool {
    let a = negate_g1_be(&v.a.as_slice().try_into().unwrap());
    let b = v.b.as_slice().try_into().unwrap();
    let c = v.c.as_slice().try_into().unwrap();
    if let (Some(commitment), Some(pok)) = (&v.commitment, &v.pok) {
        let commitment = commitment.as_slice().try_into().unwrap();
        let pok = pok.as_slice().try_into().unwrap();
        Groth16Verifier::new_with_commitment(&a, &b, &c, &commitment, &pok, public, vk)
            .unwrap()
            .verify()
            .is_ok()
    } else {
        Groth16Verifier::new(&a, &b, &c, public, vk)
            .unwrap()
            .verify()
            .is_ok()
    }
}

#[test]
fn final_eddsa_rings_keys_accept_real_proofs_and_reject_changed_public_inputs() {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!(
        "fixtures/eddsa-rings-ceremony-2026-12-22.json"
    ))
    .unwrap();
    assert_eq!(vectors.len(), 93);
    let mut ids = std::collections::BTreeSet::new();
    for v in vectors {
        assert!(ids.insert(v.id.clone()), "duplicate fixture");
        let vk = match v.id.as_str() {
            "merge_ring_24_1" => &spr_interface::verifying_keys::merge_ring_24_1::VERIFYINGKEY,
            "merge_ring_52_1" => &spr_interface::verifying_keys::merge_ring_52_1::VERIFYINGKEY,
            "merge_ring_8_1" => &spr_interface::verifying_keys::merge_ring_8_1::VERIFYINGKEY,
            "transfer_confidential_eddsa_16_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_16_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_16_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_16_8::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_24_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_24_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_24_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_24_8::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_2_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_2_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_2_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_2_8::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_48_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_48_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_48_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_48_8::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_4_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_4_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_4_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_4_8::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_8_16" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_8_16::VERIFYINGKEY
            }
            "transfer_confidential_eddsa_8_8" => {
                &spr_interface::verifying_keys::transfer_confidential_eddsa_8_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_12_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_12_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_12_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_12_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_12_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_12_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_16_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_16_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_16_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_16_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_16_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_16_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_1_16" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_1_16::VERIFYINGKEY
            }
            "transfer_eddsa_ring_1_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_1_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_1_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_1_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_1_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_1_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_24_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_24_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_24_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_24_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_2_16" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_2_16::VERIFYINGKEY
            }
            "transfer_eddsa_ring_2_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_2_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_2_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_2_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_2_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_2_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_32_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_32_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_3_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_3_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_3_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_3_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_3_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_3_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_40_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_40_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_48_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_48_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_49_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_49_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_4_16" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_4_16::VERIFYINGKEY
            }
            "transfer_eddsa_ring_4_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_4_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_4_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_4_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_4_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_4_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_5_16" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_5_16::VERIFYINGKEY
            }
            "transfer_eddsa_ring_5_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_5_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_5_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_5_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_5_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_5_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_6_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_6_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_6_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_6_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_6_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_6_8::VERIFYINGKEY
            }
            "transfer_eddsa_ring_8_16" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_8_16::VERIFYINGKEY
            }
            "transfer_eddsa_ring_8_2" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_8_2::VERIFYINGKEY
            }
            "transfer_eddsa_ring_8_4" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_8_4::VERIFYINGKEY
            }
            "transfer_eddsa_ring_8_8" => {
                &spr_interface::verifying_keys::transfer_eddsa_ring_8_8::VERIFYINGKEY
            }
            "transfer_ring_12_2" => {
                &spr_interface::verifying_keys::transfer_ring_12_2::VERIFYINGKEY
            }
            "transfer_ring_12_4" => {
                &spr_interface::verifying_keys::transfer_ring_12_4::VERIFYINGKEY
            }
            "transfer_ring_12_8" => {
                &spr_interface::verifying_keys::transfer_ring_12_8::VERIFYINGKEY
            }
            "transfer_ring_16_2" => {
                &spr_interface::verifying_keys::transfer_ring_16_2::VERIFYINGKEY
            }
            "transfer_ring_16_4" => {
                &spr_interface::verifying_keys::transfer_ring_16_4::VERIFYINGKEY
            }
            "transfer_ring_16_8" => {
                &spr_interface::verifying_keys::transfer_ring_16_8::VERIFYINGKEY
            }
            "transfer_ring_1_16" => {
                &spr_interface::verifying_keys::transfer_ring_1_16::VERIFYINGKEY
            }
            "transfer_ring_1_2" => &spr_interface::verifying_keys::transfer_ring_1_2::VERIFYINGKEY,
            "transfer_ring_1_4" => &spr_interface::verifying_keys::transfer_ring_1_4::VERIFYINGKEY,
            "transfer_ring_1_8" => &spr_interface::verifying_keys::transfer_ring_1_8::VERIFYINGKEY,
            "transfer_ring_24_2" => {
                &spr_interface::verifying_keys::transfer_ring_24_2::VERIFYINGKEY
            }
            "transfer_ring_24_4" => {
                &spr_interface::verifying_keys::transfer_ring_24_4::VERIFYINGKEY
            }
            "transfer_ring_2_16" => {
                &spr_interface::verifying_keys::transfer_ring_2_16::VERIFYINGKEY
            }
            "transfer_ring_2_2" => &spr_interface::verifying_keys::transfer_ring_2_2::VERIFYINGKEY,
            "transfer_ring_2_4" => &spr_interface::verifying_keys::transfer_ring_2_4::VERIFYINGKEY,
            "transfer_ring_2_8" => &spr_interface::verifying_keys::transfer_ring_2_8::VERIFYINGKEY,
            "transfer_ring_32_2" => {
                &spr_interface::verifying_keys::transfer_ring_32_2::VERIFYINGKEY
            }
            "transfer_ring_3_2" => &spr_interface::verifying_keys::transfer_ring_3_2::VERIFYINGKEY,
            "transfer_ring_3_4" => &spr_interface::verifying_keys::transfer_ring_3_4::VERIFYINGKEY,
            "transfer_ring_3_8" => &spr_interface::verifying_keys::transfer_ring_3_8::VERIFYINGKEY,
            "transfer_ring_40_2" => {
                &spr_interface::verifying_keys::transfer_ring_40_2::VERIFYINGKEY
            }
            "transfer_ring_48_2" => {
                &spr_interface::verifying_keys::transfer_ring_48_2::VERIFYINGKEY
            }
            "transfer_ring_49_2" => {
                &spr_interface::verifying_keys::transfer_ring_49_2::VERIFYINGKEY
            }
            "transfer_ring_4_16" => {
                &spr_interface::verifying_keys::transfer_ring_4_16::VERIFYINGKEY
            }
            "transfer_ring_4_2" => &spr_interface::verifying_keys::transfer_ring_4_2::VERIFYINGKEY,
            "transfer_ring_4_4" => &spr_interface::verifying_keys::transfer_ring_4_4::VERIFYINGKEY,
            "transfer_ring_4_8" => &spr_interface::verifying_keys::transfer_ring_4_8::VERIFYINGKEY,
            "transfer_ring_5_16" => {
                &spr_interface::verifying_keys::transfer_ring_5_16::VERIFYINGKEY
            }
            "transfer_ring_5_2" => &spr_interface::verifying_keys::transfer_ring_5_2::VERIFYINGKEY,
            "transfer_ring_5_4" => &spr_interface::verifying_keys::transfer_ring_5_4::VERIFYINGKEY,
            "transfer_ring_5_8" => &spr_interface::verifying_keys::transfer_ring_5_8::VERIFYINGKEY,
            "transfer_ring_6_2" => &spr_interface::verifying_keys::transfer_ring_6_2::VERIFYINGKEY,
            "transfer_ring_6_4" => &spr_interface::verifying_keys::transfer_ring_6_4::VERIFYINGKEY,
            "transfer_ring_6_8" => &spr_interface::verifying_keys::transfer_ring_6_8::VERIFYINGKEY,
            "transfer_ring_8_16" => {
                &spr_interface::verifying_keys::transfer_ring_8_16::VERIFYINGKEY
            }
            "transfer_ring_8_2" => &spr_interface::verifying_keys::transfer_ring_8_2::VERIFYINGKEY,
            "transfer_ring_8_4" => &spr_interface::verifying_keys::transfer_ring_8_4::VERIFYINGKEY,
            "transfer_ring_8_8" => &spr_interface::verifying_keys::transfer_ring_8_8::VERIFYINGKEY,
            "transfer_ring_authority_2_2" => {
                &spr_interface::verifying_keys::transfer_ring_authority_2_2::VERIFYINGKEY
            }
            "transfer_ring_authority_4_4" => {
                &spr_interface::verifying_keys::transfer_ring_authority_4_4::VERIFYINGKEY
            }
            _ => panic!("unexpected eddsa-rings fixture"),
        };
        let expects_commitment = v.id.starts_with("transfer_confidential_eddsa_")
            || v.id.starts_with("transfer_eddsa_ring_");
        assert_eq!(
            v.commitment.is_some(),
            expects_commitment,
            "commitment mismatch: {}",
            v.id
        );
        assert!(verify(&v, &v.public, vk), "valid proof rejected: {}", v.id);
        let mut changed = v.public;
        changed[0][31] ^= 1;
        assert!(
            !verify(&v, &changed, vk),
            "changed public input accepted: {}",
            v.id
        );
    }
}

//! Shared Groth16 proof verification, reused by every proof-bearing instruction
//! (`transact`, `merge_transact`). `verify_groth16` decompresses the G1 proof
//! points, runs the pairing check and then checks the attester's signature
//! over the proof.

use crate::instructions::shared::caused_by;
use groth16_solana::{
    decompression::decompress_g1,
    groth16::{Groth16Verifier, Groth16Verifyingkey},
};
use light_program_profiler::profile;
use pinocchio::ProgramResult;
use spr_hasher::secp256k1::secp256k1_recover;
use spr_interface::{
    attester::{attester_digest, attester_id, is_low_s, AttestedProof, ATTESTER},
    error::ShieldedPoolError,
};

/// The Groth16 proof points handed to [`verify_groth16`]: the G1 points (`a`,
/// `c`, and the BSB22 pair) are compressed, `b` is the raw big-endian G2 point.
/// The pairing syscall validates `b` (curve and subgroup membership) when it
/// converts the point, so no separate decompression or check is needed.
pub struct Groth16Proof<'a> {
    pub a: &'a [u8; 32],
    pub b: &'a [u8; 128],
    pub c: &'a [u8; 32],
    pub commitment: Option<(&'a [u8; 32], &'a [u8; 32])>,
}

/// Check that [`ATTESTER`] signed this verifying key, public input hash and
/// proof.
#[inline(never)]
#[profile]
fn verify_attestation(
    attestation: &[u8; 65],
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
    proof: &Groth16Proof,
) -> ProgramResult {
    let [signature @ .., recovery_id] = attestation;
    if *recovery_id > 1 || !is_low_s(signature) {
        return Err(ShieldedPoolError::InvalidAttestation.into());
    }
    let proof = AttestedProof {
        a: proof.a,
        b: proof.b,
        c: proof.c,
        commitment: proof.commitment,
    };
    let digest = attester_digest(vk_delta_g2, public_input_hash, &proof)
        .map_err(caused_by(ShieldedPoolError::InvalidAttestation))?;
    let pubkey = secp256k1_recover(&digest, *recovery_id, signature)
        .map_err(caused_by(ShieldedPoolError::InvalidAttestation))?;
    let recovered =
        attester_id(&pubkey).map_err(caused_by(ShieldedPoolError::InvalidAttestation))?;
    if recovered != ATTESTER {
        return Err(ShieldedPoolError::InvalidAttestation.into());
    }
    Ok(())
}

/// Decompress the G1 proof points, verify the proof against `verifying_key`
/// for the single `public_input_hash`, and verify the attester's signature
/// over it. The pairing runs first, so a proof that fails it reports
/// `verify_err` whatever its attestation.
#[inline(never)]
#[profile]
pub fn verify_groth16(
    proof: Groth16Proof,
    attestation: &[u8; 65],
    public_input_hash: [u8; 32],
    verifying_key: &Groth16Verifyingkey,
    encoding_err: ShieldedPoolError,
    verify_err: ShieldedPoolError,
) -> ProgramResult {
    let proof_a = decompress_g1(proof.a).map_err(caused_by(encoding_err))?;
    let proof_b = proof.b;
    let proof_c = decompress_g1(proof.c).map_err(caused_by(encoding_err))?;
    let public_inputs = [public_input_hash];

    match (proof.commitment, verifying_key.vk_commitment.is_some()) {
        (Some((commitment, commitment_pok)), true) => {
            let commitment = decompress_g1(commitment).map_err(caused_by(encoding_err))?;
            let commitment_pok = decompress_g1(commitment_pok).map_err(caused_by(encoding_err))?;
            let mut verifier = Groth16Verifier::new_with_commitment(
                &proof_a,
                proof_b,
                &proof_c,
                &commitment,
                &commitment_pok,
                &public_inputs,
                verifying_key,
            )
            .map_err(caused_by(verify_err))?;
            verifier.verify().map_err(caused_by(verify_err))?;
        }
        (None, false) => {
            let mut verifier =
                Groth16Verifier::new(&proof_a, proof_b, &proof_c, &public_inputs, verifying_key)
                    .map_err(caused_by(verify_err))?;
            verifier.verify().map_err(caused_by(verify_err))?;
        }
        _ => return Err(verify_err.into()),
    }
    verify_attestation(
        attestation,
        &verifying_key.vk_delta_g2,
        &public_input_hash,
        &proof,
    )
}

//! Shared Groth16 proof verification, reused by every proof-bearing instruction
//! (`transact`, `merge_transact`). `verify_groth16` decompresses the G1 proof
//! points, runs the pairing check and then checks the attester's signature
//! over the proof.

use crate::{circuit_features::UNATTESTED_PROOFS, instructions::shared::caused_by};
use groth16_solana::{
    decompression::decompress_g1,
    groth16::{Groth16Verifier, Groth16Verifyingkey},
};
use light_program_profiler::profile;
use pinocchio::ProgramResult;
use solana_secp256k1_recover::secp256k1_recover;
/// The proof points handed to [`verify_groth16`]. The pairing syscall
/// validates `b` (curve and subgroup membership) when it converts the point,
/// so no separate decompression or check is needed.
pub use spr_interface::attester::Groth16Proof;
use spr_interface::{
    attester::{attester_digest, is_low_s, ProofAttestation, ATTESTER},
    error::ShieldedPoolError,
};

/// Check that [`ATTESTER`] signed this verifying key, public input hash and
/// proof. An instruction without an attestation passes only in a build with
/// [`UNATTESTED_PROOFS`]; one that carries an attestation is always checked.
#[inline(never)]
#[profile]
pub fn verify_attestation(
    attestation: Option<&ProofAttestation>,
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
    proof: &Groth16Proof,
) -> ProgramResult {
    let Some(attestation) = attestation else {
        return if UNATTESTED_PROOFS.enabled {
            Ok(())
        } else {
            Err(ShieldedPoolError::MissingAttestation.into())
        };
    };
    match attestation {
        ProofAttestation::Secp256k1 {
            signature,
            recovery_id,
        } => {
            // A high s is the one other signature that recovers the same key.
            // Another recovery id recovers another key, so it needs no check
            // of its own.
            if !is_low_s(signature) {
                return Err(ShieldedPoolError::InvalidAttestation.into());
            }
            let digest = attester_digest(vk_delta_g2, public_input_hash, proof)
                .map_err(caused_by(ShieldedPoolError::InvalidAttestation))?;
            let recovered = secp256k1_recover(&digest, *recovery_id, signature)
                .map_err(caused_by(ShieldedPoolError::InvalidAttestation))?;
            if recovered.0 != ATTESTER {
                return Err(ShieldedPoolError::InvalidAttestation.into());
            }
            solana_msg::msg!("Verified attestation");
            Ok(())
        }
    }
}

/// Decompress the G1 proof points, verify the proof against `verifying_key`
/// for the single `public_input_hash`, and verify the attester's signature
/// over it. The pairing runs first, so a proof that fails it reports
/// `verify_err` whatever its attestation. A ring instruction (`ring`) is
/// signed by its `ring_config` instead and must have no attestation.
#[inline(never)]
#[profile]
pub fn verify_groth16(
    proof: Groth16Proof,
    ring: bool,
    attestation: Option<&ProofAttestation>,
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
    if ring {
        return match attestation {
            None => Ok(()),
            Some(_) => Err(ShieldedPoolError::UnexpectedAttestation.into()),
        };
    }
    verify_attestation(
        attestation,
        &verifying_key.vk_delta_g2,
        &public_input_hash,
        &proof,
    )
}

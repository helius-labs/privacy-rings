use shielded_pool_program::testing::verify_attestation;
use spr_interface::{
    attester::{Groth16Proof, ProofAttestation},
    error::ShieldedPoolError,
};

const PROOF: Groth16Proof = Groth16Proof {
    a: &[1; 32],
    b: &[2; 128],
    c: &[3; 32],
    commitment: None,
};

/// A missing attestation follows the build; a present one is checked in every
/// build, so the migration window opens no downgrade for it.
#[test]
fn a_missing_attestation_passes_only_with_unattested_proofs() {
    let expected = if cfg!(feature = "unattested-proofs") {
        Ok(())
    } else {
        Err(ShieldedPoolError::MissingAttestation.into())
    };
    assert_eq!(
        verify_attestation(None, &[0; 128], &[0; 32], &PROOF),
        expected
    );
    assert_eq!(
        verify_attestation(
            Some(&ProofAttestation::zeroed()),
            &[0; 128],
            &[0; 32],
            &PROOF
        ),
        Err(ShieldedPoolError::InvalidAttestation.into())
    );
}

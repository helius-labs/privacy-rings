//! The attestation's place in a proof instruction's data, checked the same
//! way for every instruction that carries one.

use spr_interface::attester::ProofAttestation;

/// `serialize` gives the instruction data with that attestation, `owned_reads`
/// says whether the owned type reads some bytes, and `view` gives the
/// attestation the borrowed view reads, `None` when it refuses the bytes.
pub fn check(
    serialize: &dyn Fn(ProofAttestation) -> Vec<u8>,
    owned_reads: &dyn Fn(&[u8]) -> bool,
    view: &dyn Fn(&[u8]) -> Option<Option<ProofAttestation>>,
) {
    let mut signature = [4u8; 65];
    signature[64] = 1;
    let attestation = ProofAttestation::secp256k1(signature);
    let bytes = serialize(attestation);

    // Last, a scheme tag and then the signature, so another scheme moves no
    // byte before it.
    let (before, encoded) = bytes.split_at(bytes.len() - 66);
    assert_eq!(encoded[0], 0, "the secp256k1 scheme tag");
    assert_eq!(encoded[1..], signature, "r || s || recovery_id");
    assert_eq!(view(&bytes), Some(Some(attestation)));

    // A tag the program does not know is not read as some other attestation.
    let mut unknown_scheme = bytes.clone();
    unknown_scheme[before.len()] = 1;
    assert!(!owned_reads(&unknown_scheme));
    assert_eq!(view(&unknown_scheme), None);

    // Clients built before the attestation send the same fields without it.
    // The view reads that layout and leaves the decision to the program; a
    // partial attestation or bytes after one are not that layout.
    assert_eq!(view(before), Some(None));
    assert!(!owned_reads(before));
    let extended = [bytes.as_slice(), &[0]].concat();
    for other in [
        &bytes[..before.len() + 1],
        &bytes[..bytes.len() - 1],
        &extended,
    ] {
        assert_eq!(view(other), None);
    }
}

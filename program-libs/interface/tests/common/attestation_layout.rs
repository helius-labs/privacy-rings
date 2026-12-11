//! The attestation's place in a proof instruction's data, checked the same
//! way for every instruction that carries one.

use spr_interface::attester::ProofAttestation;

/// The attestation a decoder reads from instruction data, `None` when it
/// refuses the bytes.
type Reader<'a> = &'a dyn Fn(&[u8]) -> Option<Option<ProofAttestation>>;

/// `serialize` gives the instruction data with that attestation, and
/// `readers` are the owned type and the borrowed view.
pub fn check(serialize: &dyn Fn(Option<ProofAttestation>) -> Vec<u8>, readers: [Reader; 2]) {
    let mut signature = [4u8; 65];
    signature[64] = 1;
    let attestation = ProofAttestation::secp256k1(signature);
    let bytes = serialize(Some(attestation));

    // Last, a scheme tag and then the signature, so another scheme moves no
    // byte before it.
    let (before, encoded) = bytes.split_at(bytes.len() - 66);
    assert_eq!(encoded[0], 0, "the secp256k1 scheme tag");
    assert_eq!(encoded[1..], signature, "r || s || recovery_id");

    // The proof of a prover that signs none is the same fields and nothing
    // after them. Reading that layout leaves the decision to the program.
    assert_eq!(serialize(None), before);

    // A tag the program does not know is not read as some other attestation,
    // and a partial attestation or bytes after one are neither layout.
    let mut unknown_scheme = bytes.clone();
    unknown_scheme[before.len()] = 1;
    let extended = [bytes.as_slice(), &[0]].concat();
    for read in readers {
        assert_eq!(read(&bytes), Some(Some(attestation)));
        assert_eq!(read(before), Some(None));
        for other in [
            &unknown_scheme[..],
            &bytes[..before.len() + 1],
            &bytes[..bytes.len() - 1],
            &extended,
        ] {
            assert_eq!(read(other), None);
        }
    }
}

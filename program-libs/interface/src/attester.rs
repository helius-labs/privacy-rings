//! Canonical attestation digest and secp256k1 attester-id derivation.

use spr_hasher::{keccak::Keccak, sha256::Sha256, Hasher, HasherError};

/// Domain prefix for attestation digests.
pub const ATTESTER_DOMAIN: &[u8] = b"zolana/attester/v1";

/// Attester id every proof instruction requires, rotated by a program upgrade.
/// No signature recovers to the all-zero id, so a build keeps rejecting every
/// proof until the id of its deployment's prover is set here.
#[cfg(not(feature = "insecure-test-attester"))]
pub const ATTESTER: [u8; 20] = [0u8; 20];

/// Attester id of `test-vectors/attester.json`, the key the local prover signs
/// with. Its secret key is public: test builds only.
#[cfg(feature = "insecure-test-attester")]
pub const ATTESTER: [u8; 20] = [
    0x61, 0x3a, 0x9e, 0xc5, 0xd8, 0xa8, 0x7a, 0x5d, 0xbe, 0x2f, 0x4b, 0x4b, 0x8f, 0xcf, 0x04, 0xc9,
    0x18, 0x46, 0xb3, 0xac,
];

/// Half of the secp256k1 curve order `(n - 1) / 2`, big-endian, for low-s checks.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// The proof points the attestation covers, as the instruction carries them:
/// compressed G1 points and the raw G2 point `b`. `commitment` is the BSB22
/// commitment and its proof of knowledge on the in-circuit EdDSA rails.
pub struct AttestedProof<'a> {
    pub a: &'a [u8; 32],
    pub b: &'a [u8; 128],
    pub c: &'a [u8; 32],
    pub commitment: Option<(&'a [u8; 32], &'a [u8; 32])>,
}

/// Digest the prover signs: `SHA-256("zolana/attester/v1" || vk_delta_g2 ||
/// public_input_hash || a || b || c [|| commitment || commitment_pok])`.
pub fn attester_digest(
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
    proof: &AttestedProof,
) -> Result<[u8; 32], HasherError> {
    let (commitment, commitment_pok): (&[u8], &[u8]) = match proof.commitment {
        Some((commitment, commitment_pok)) => (commitment, commitment_pok),
        None => (&[], &[]),
    };
    Sha256::hashv(&[
        ATTESTER_DOMAIN,
        vk_delta_g2,
        public_input_hash,
        proof.a,
        proof.b,
        proof.c,
        commitment,
        commitment_pok,
    ])
}

/// 20-byte attester id derived from the 64-byte uncompressed secp256k1 public
/// key (`x || y`, big-endian): `keccak256(pubkey_64)[12..32]`.
pub fn attester_id(pubkey_64: &[u8; 64]) -> Result<[u8; 20], HasherError> {
    let hash = Keccak::hash(pubkey_64)?;
    let mut id = [0u8; 20];
    id.copy_from_slice(&hash[12..32]);
    Ok(id)
}

/// Reports whether the `s` half of an `r || s` signature is nonzero and at
/// most `(n - 1) / 2` (BIP-62 low-s), so a signature has no accepted twin.
pub fn is_low_s(signature: &[u8; 64]) -> bool {
    let (_, s) = signature.split_at(32);
    s != [0u8; 32] && s <= SECP256K1_HALF_ORDER.as_slice()
}

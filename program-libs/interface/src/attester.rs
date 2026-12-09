//! Canonical attestation digest and secp256k1 attester-id derivation.

use spr_hasher::{keccak::Keccak, sha256::Sha256, Hasher, HasherError};

/// Domain prefix for attestation digests.
pub const ATTESTER_DOMAIN: &[u8] = b"zolana/attester/v1";

/// Unset attester: proof-bearing instructions are rejected.
pub const ATTESTER_UNSET: [u8; 20] = [0u8; 20];

/// Disabled attester: the attestation check is skipped.
pub const ATTESTER_DISABLED: [u8; 20] = [0xFFu8; 20];

/// Half of the secp256k1 curve order `(n - 1) / 2`, big-endian, for low-s checks.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Digest the prover signs:
/// `SHA-256("zolana/attester/v1" || vk_delta_g2 || public_input_hash)`.
pub fn attester_digest(
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
) -> Result<[u8; 32], HasherError> {
    Sha256::hashv(&[ATTESTER_DOMAIN, vk_delta_g2, public_input_hash])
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

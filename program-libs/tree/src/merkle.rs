use spr_hasher::{primitives::is_canonical_bn254_scalar_be, Hasher, Poseidon};

use crate::error::TreeError;

/// Compute a Merkle root from `leaf`, its LSB-first `leaf_index`, and sibling
/// `path` of length `HEIGHT`. Mirrors gnark `MerkleRootGadget`.
///
/// Rejects out-of-range indices (`>= 2^HEIGHT`) and non-canonical BN254 scalars
/// so native verification enforces the exact same domain as the circuits.
fn compute_merkle_root<const HEIGHT: usize>(
    leaf: &[u8; 32],
    leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
) -> Result<[u8; 32], TreeError> {
    if HEIGHT >= 64 || leaf_index >= (1u64 << HEIGHT) {
        return Err(TreeError::InvalidLeafIndex);
    }
    if !is_canonical_bn254_scalar_be(leaf) {
        return Err(TreeError::NonCanonicalFieldElement);
    }
    let mut current = *leaf;
    for (level, sibling) in path.iter().enumerate() {
        if !is_canonical_bn254_scalar_be(sibling) {
            return Err(TreeError::NonCanonicalFieldElement);
        }
        let bit = (leaf_index >> level) & 1;
        current = if bit == 0 {
            Poseidon::hashv(&[&current, sibling])
        } else {
            Poseidon::hashv(&[sibling, &current])
        }
        .map_err(|_| TreeError::Hash)?;
    }
    Ok(current)
}

/// Native Merkle inclusion check against `expected_root`.
pub fn verify_inclusion_proof<const HEIGHT: usize>(
    leaf: &[u8; 32],
    leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
    expected_root: &[u8; 32],
) -> Result<bool, TreeError> {
    let computed = compute_merkle_root(leaf, leaf_index, path)?;
    Ok(computed == *expected_root)
}

/// Native indexed-Merkle-tree non-inclusion check against `expected_root`.
///
/// Enforces the exact circuit rules (`prover/server/circuits/spp_transaction/shared/inputs.go`):
/// 1. `value`, `low_value`, `next_value`, and every path sibling are canonical
///    BN254 scalars (`< p`); `low_leaf_index < 2^HEIGHT`.
/// 2. Strict full-field ordering: `low_value < value < next_value`.
/// 3. Indexed leaf `Poseidon(low_value, next_value)` is included at
///    `low_leaf_index` under `expected_root`.
pub fn verify_non_inclusion_proof<const HEIGHT: usize>(
    value: &[u8; 32],
    low_value: &[u8; 32],
    next_value: &[u8; 32],
    low_leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
    expected_root: &[u8; 32],
) -> Result<bool, TreeError> {
    if !is_canonical_bn254_scalar_be(value)
        || !is_canonical_bn254_scalar_be(low_value)
        || !is_canonical_bn254_scalar_be(next_value)
    {
        return Err(TreeError::NonCanonicalFieldElement);
    }
    if !(low_value < value && value < next_value) {
        return Ok(false);
    }
    let low_leaf_hash = Poseidon::hashv(&[low_value.as_slice(), next_value.as_slice()])
        .map_err(|_| TreeError::Hash)?;
    verify_inclusion_proof(&low_leaf_hash, low_leaf_index, path, expected_root)
}

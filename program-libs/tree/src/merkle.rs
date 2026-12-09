use spr_hasher::{primitives::is_canonical_bn254_scalar_be, Hasher, Poseidon};

use crate::error::TreeError;

/// Compute a Merkle root from `leaf`, its LSB-first `leaf_index`, and sibling
/// `path` of length `HEIGHT`. Mirrors gnark `MerkleRootGadget`.
///
/// Rejects out-of-range indices (`>= 2^HEIGHT`) and non-canonical BN254 scalars
/// so native verification enforces the exact same domain as the circuits.
pub fn compute_merkle_root<const HEIGHT: usize>(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nullifier_tree::constants::NULLIFIER_TREE_INIT_ROOT_40;

    fn sentinel_max_scalar() -> [u8; 32] {
        // BN254 scalar field modulus - 1:
        // p = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
        [
            0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81,
            0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93,
            0xf0, 0x00, 0x00, 0x00,
        ]
    }

    fn zero_path_40() -> [[u8; 32]; 40] {
        let zeros = Poseidon::zero_bytes();
        let mut path = [[0u8; 32]; 40];
        for (level, slot) in path.iter_mut().enumerate() {
            *slot = zeros[level];
        }
        path
    }

    #[test]
    fn non_inclusion_accepts_in_range_and_rejects_boundary_cases() {
        let low = [0u8; 32];
        let next = sentinel_max_scalar();
        let path = zero_path_40();
        let mut valid = [0u8; 32];
        valid[31] = 42;

        assert!(verify_non_inclusion_proof(
            &valid,
            &low,
            &next,
            0,
            &path,
            &NULLIFIER_TREE_INIT_ROOT_40
        )
        .unwrap());

        // Equal to low (0) -> rejected
        assert!(!verify_non_inclusion_proof(
            &low,
            &low,
            &next,
            0,
            &path,
            &NULLIFIER_TREE_INIT_ROOT_40
        )
        .unwrap());

        // Equal to next (p - 1) -> rejected
        assert!(!verify_non_inclusion_proof(
            &next,
            &low,
            &next,
            0,
            &path,
            &NULLIFIER_TREE_INIT_ROOT_40
        )
        .unwrap());

        // Non-canonical scalar -> error
        let non_canonical = [0xFFu8; 32];
        assert_eq!(
            verify_non_inclusion_proof(
                &non_canonical,
                &low,
                &next,
                0,
                &path,
                &NULLIFIER_TREE_INIT_ROOT_40
            ),
            Err(TreeError::NonCanonicalFieldElement)
        );

        // Index >= 2^40 -> error
        assert_eq!(
            verify_non_inclusion_proof(
                &valid,
                &low,
                &next,
                1u64 << 40,
                &path,
                &NULLIFIER_TREE_INIT_ROOT_40
            ),
            Err(TreeError::InvalidLeafIndex)
        );

        // Wrong path -> rejected
        let mut bad_path = path;
        bad_path[0][31] ^= 1;
        assert!(!verify_non_inclusion_proof(
            &valid,
            &low,
            &next,
            0,
            &bad_path,
            &NULLIFIER_TREE_INIT_ROOT_40
        )
        .unwrap());
    }
}

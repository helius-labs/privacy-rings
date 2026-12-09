//! Native Merkle checks for instructions that spend without a proof. They
//! enforce what the transfer circuits enforce in
//! `prover/server/circuits/spp_transaction/shared/inputs.go`.
//!
//! Path elements are not checked for being canonical BN254 scalars: Poseidon
//! refuses an input at or above the modulus, and a second encoding of a
//! sibling could at most reproduce the same root. The upper bound of a
//! non-inclusion range is checked, because it is also compared as bytes.

use spr_hasher::{primitives::is_canonical_bn254_scalar_be, Hasher, Poseidon};

use crate::error::TreeError;

/// Root of the tree that holds `leaf` at `leaf_index` with sibling `path`,
/// lowest level first. Bit `i` of the index picks the side of sibling `i`, so
/// an index outside the tree is refused rather than truncated.
pub fn merkle_root<const HEIGHT: usize>(
    leaf: &[u8; 32],
    leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
) -> Result<[u8; 32], TreeError> {
    if HEIGHT >= 64 || leaf_index >> HEIGHT != 0 {
        return Err(TreeError::InvalidLeafIndex);
    }
    let mut node = *leaf;
    for (level, sibling) in path.iter().enumerate() {
        node = if (leaf_index >> level) & 1 == 0 {
            Poseidon::hashv(&[&node, sibling])
        } else {
            Poseidon::hashv(&[sibling, &node])
        }
        .map_err(|_| TreeError::Hash)?;
    }
    Ok(node)
}

/// Check that `value` is not in the indexed tree with root `root`: the low
/// leaf `Poseidon(low_value, next_value)` is in the tree at `low_leaf_index`,
/// and `low_value < value < next_value`. Both bounds are strict, because a
/// value equal to either one is in the tree.
pub fn verify_non_inclusion<const HEIGHT: usize>(
    value: &[u8; 32],
    low_value: &[u8; 32],
    next_value: &[u8; 32],
    low_leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
    root: &[u8; 32],
) -> Result<(), TreeError> {
    // `next_value + p` hashes to the same low leaf if a hasher reduces its
    // inputs, yet compares larger: it would stretch the range over values the
    // tree already holds. Do not leave that to the hasher.
    if !is_canonical_bn254_scalar_be(next_value) {
        return Err(TreeError::NonInclusionProofInvalid);
    }
    if !(low_value < value && value < next_value) {
        return Err(TreeError::NonInclusionProofInvalid);
    }
    let low_leaf = Poseidon::hashv(&[low_value.as_slice(), next_value.as_slice()])
        .map_err(|_| TreeError::Hash)?;
    if merkle_root(&low_leaf, low_leaf_index, path)? != *root {
        return Err(TreeError::NonInclusionProofInvalid);
    }
    Ok(())
}

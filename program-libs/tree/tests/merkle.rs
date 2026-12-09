use spr_hasher::{primitives::BN254_SCALAR_MODULUS_BE, Hasher, Poseidon};
use spr_tree::{
    merkle_root, nullifier_tree::constants::NULLIFIER_TREE_INIT_ROOT_40, verify_non_inclusion,
    TreeError,
};

const HEIGHT: usize = 40;

/// BN254 scalar modulus minus one: the high sentinel of the indexed tree and
/// the largest canonical value.
const MODULUS_MINUS_ONE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x00,
];
const LOW: [u8; 32] = [0u8; 32];

/// Sibling path of leaf 0 in a tree whose other leaves are all empty.
fn empty_tree_path() -> [[u8; 32]; HEIGHT] {
    let zeros = Poseidon::zero_bytes();
    core::array::from_fn(|level| zeros[level])
}

fn value(low_byte: u8) -> [u8; 32] {
    let mut value = [0u8; 32];
    value[31] = low_byte;
    value
}

/// Non-inclusion of `value` between the two sentinels of a freshly
/// initialized nullifier tree.
fn non_inclusion(
    value: &[u8; 32],
    low_leaf_index: u64,
    path: &[[u8; 32]; HEIGHT],
) -> Result<(), TreeError> {
    verify_non_inclusion(
        value,
        &LOW,
        &MODULUS_MINUS_ONE,
        low_leaf_index,
        path,
        &NULLIFIER_TREE_INIT_ROOT_40,
    )
}

#[test]
fn non_inclusion_accepts_a_value_between_the_sentinels() {
    assert_eq!(non_inclusion(&value(42), 0, &empty_tree_path()), Ok(()));
}

/// The range is open on both ends, as in the circuit: a value equal to either
/// bound is already in the tree.
#[test]
fn non_inclusion_rejects_both_range_bounds() {
    let path = empty_tree_path();
    let invalid = Err(TreeError::NonInclusionProofInvalid);
    assert_eq!(non_inclusion(&LOW, 0, &path), invalid);
    assert_eq!(non_inclusion(&MODULUS_MINUS_ONE, 0, &path), invalid);
}

#[test]
fn non_inclusion_rejects_a_wrong_path() {
    let mut path = empty_tree_path();
    path[0][31] ^= 1;
    assert_eq!(
        non_inclusion(&value(42), 0, &path),
        Err(TreeError::NonInclusionProofInvalid)
    );
}

/// Only the upper bound is checked for being canonical. These pin what covers
/// the rest: Poseidon refuses a sibling at or above the modulus, and a value
/// at or above it is outside every canonical range.
#[test]
fn non_canonical_inputs_never_verify() {
    let path = empty_tree_path();
    let non_canonical = [0xff; 32];

    let mut non_canonical_path = path;
    non_canonical_path[3] = non_canonical;
    assert_eq!(
        non_inclusion(&value(42), 0, &non_canonical_path),
        Err(TreeError::Hash)
    );
    assert_eq!(
        merkle_root(&value(42), 0, &non_canonical_path),
        Err(TreeError::Hash)
    );

    assert_eq!(
        verify_non_inclusion(
            &value(42),
            &LOW,
            &non_canonical,
            0,
            &path,
            &NULLIFIER_TREE_INIT_ROOT_40
        ),
        Err(TreeError::NonInclusionProofInvalid)
    );
    assert_eq!(
        non_inclusion(&non_canonical, 0, &path),
        Err(TreeError::NonInclusionProofInvalid)
    );
}

/// `value + p`: another 32-byte encoding of the same field element.
fn alias(value: &[u8; 32]) -> [u8; 32] {
    let mut alias = [0u8; 32];
    let mut carry = 0u16;
    for index in (0..32).rev() {
        let sum = u16::from(value[index]) + u16::from(BN254_SCALAR_MODULUS_BE[index]) + carry;
        alias[index] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "alias fits in 32 bytes");
    alias
}

/// An alias of the true upper bound names the same low leaf but compares
/// larger, so it would stretch the range past the real bound.
#[test]
fn alias_of_the_upper_bound_is_rejected() {
    assert_eq!(
        verify_non_inclusion(
            &value(42),
            &LOW,
            &alias(&MODULUS_MINUS_ONE),
            0,
            &empty_tree_path(),
            &NULLIFIER_TREE_INIT_ROOT_40
        ),
        Err(TreeError::NonInclusionProofInvalid)
    );
}

#[test]
fn alias_of_a_path_element_is_rejected() {
    let mut path = empty_tree_path();
    path[5] = alias(&path[5]);
    assert_eq!(non_inclusion(&value(42), 0, &path), Err(TreeError::Hash));
}

#[test]
fn leaf_index_beyond_the_tree_is_an_error() {
    assert_eq!(
        non_inclusion(&value(42), 1 << HEIGHT, &empty_tree_path()),
        Err(TreeError::InvalidLeafIndex)
    );
}

/// The index picks the side each sibling is hashed on, so the same leaf and
/// path under another index give another root.
#[test]
fn root_depends_on_the_leaf_index() {
    let leaf = value(7);
    let sibling = value(9);
    let path = [sibling];

    assert_eq!(
        merkle_root(&leaf, 0, &path),
        Ok(Poseidon::hashv(&[&leaf, &sibling]).unwrap())
    );
    assert_eq!(
        merkle_root(&leaf, 1, &path),
        Ok(Poseidon::hashv(&[&sibling, &leaf]).unwrap())
    );
}

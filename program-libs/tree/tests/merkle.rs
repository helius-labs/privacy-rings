use spr_hasher::{Hasher, Poseidon};
use spr_tree::{
    nullifier_tree::constants::NULLIFIER_TREE_INIT_ROOT_40, verify_inclusion_proof,
    verify_non_inclusion_proof, TreeError,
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
) -> Result<bool, TreeError> {
    verify_non_inclusion_proof(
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
    assert!(non_inclusion(&value(42), 0, &empty_tree_path()).unwrap());
}

/// The range is open on both ends, as in the circuit: a value equal to either
/// bound is already in the tree.
#[test]
fn non_inclusion_rejects_both_range_bounds() {
    let path = empty_tree_path();
    assert!(!non_inclusion(&LOW, 0, &path).unwrap());
    assert!(!non_inclusion(&MODULUS_MINUS_ONE, 0, &path).unwrap());
}

#[test]
fn non_inclusion_rejects_a_wrong_path() {
    let mut path = empty_tree_path();
    path[0][31] ^= 1;
    assert!(!non_inclusion(&value(42), 0, &path).unwrap());
}

#[test]
fn non_canonical_values_are_errors() {
    let path = empty_tree_path();
    assert_eq!(
        non_inclusion(&[0xff; 32], 0, &path),
        Err(TreeError::NonCanonicalFieldElement)
    );

    let mut non_canonical_path = path;
    non_canonical_path[3] = [0xff; 32];
    assert_eq!(
        non_inclusion(&value(42), 0, &non_canonical_path),
        Err(TreeError::NonCanonicalFieldElement)
    );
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
fn inclusion_binds_the_leaf_index() {
    let leaf = value(7);
    let sibling = value(9);
    let path = [sibling];
    let root = Poseidon::hashv(&[&leaf, &sibling]).unwrap();

    assert!(verify_inclusion_proof(&leaf, 0, &path, &root).unwrap());
    assert!(!verify_inclusion_proof(&leaf, 1, &path, &root).unwrap());
}

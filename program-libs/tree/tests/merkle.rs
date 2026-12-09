use spr_hasher::{primitives::BN254_SCALAR_MODULUS_BE, Hasher, Poseidon};
use spr_tree::{
    merkle_root_from_path, nullifier_tree::constants::NULLIFIER_TREE_INIT_ROOT_40,
    verify_non_inclusion, TreeError,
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
        merkle_root_from_path(&value(42), 0, &non_canonical_path),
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
        merkle_root_from_path(&leaf, 0, &path),
        Ok(Poseidon::hashv(&[&leaf, &sibling]).unwrap())
    );
    assert_eq!(
        merkle_root_from_path(&leaf, 1, &path),
        Ok(Poseidon::hashv(&[&sibling, &leaf]).unwrap())
    );
}

fn from_hex(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut bytes = [0u8; 32];
    for (byte, digits) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        let digits = core::str::from_utf8(digits).unwrap();
        *byte = u8::from_str_radix(digits, 16).unwrap();
    }
    bytes
}

/// Leaf 6 at index 5 of the height-4 tree holding the leaves 1 to 6. Derived
/// with `spr-merkle-tree`.
#[test]
fn merkle_root_from_path_matches_the_reference_vector() {
    let path = [
        value(5),
        from_hex("2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864"),
        from_hex("075d30e28d48842bd6c1044b68f982d586e2892ae91c77f8f56111d8f55070ed"),
        from_hex("18f43331537ee2af2e3d758d50f72106467c6eea50371dd528d57eb2b856d238"),
    ];
    let root = from_hex("1a2c4af229b0447f3ede5049cdb6a2284ba341eb4dae17871400424d6de286b1");

    assert_eq!(merkle_root_from_path(&value(6), 5, &path), Ok(root));
}

/// Low leaf (30, 100) at index 1 of the height-4 indexed tree that starts as
/// (0, p - 1) and then takes 30 and 100. Derived with `spr-merkle-tree`.
#[test]
fn verify_non_inclusion_matches_the_reference_vector() {
    let path = [
        from_hex("2b52b90ca9a713e093c3278ea9e3518e5c383a256f790ca473e9fe8dfbe228c2"),
        from_hex("060f7471a50a129f37c6aa6d1e576876db2a8041648ffed663a07fbd7fb43c33"),
        from_hex("1069673dcdb12263df301a6ff584a7ec261a44cb9dc68df067a4774460b1f1e1"),
        from_hex("18f43331537ee2af2e3d758d50f72106467c6eea50371dd528d57eb2b856d238"),
    ];
    let root = from_hex("215914453bf23d4229b91a0c648c573bbbd561726b12b051ee7c6596cf529b7b");
    let (low, next) = (value(30), value(100));
    let verify =
        |candidate: [u8; 32]| verify_non_inclusion(&candidate, &low, &next, 1, &path, &root);

    assert_eq!(verify(value(42)), Ok(()));
    let invalid = Err(TreeError::NonInclusionProofInvalid);
    assert_eq!(verify(low), invalid);
    assert_eq!(verify(next), invalid);
}

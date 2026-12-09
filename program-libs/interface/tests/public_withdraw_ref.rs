use serde::Deserialize;
use spr_hasher::{sha256::Sha256, Hasher};
use spr_interface::instruction::{
    PublicWithdrawAsset, PublicWithdrawInputs, PublicWithdrawIxData, PublicWithdrawIxDataRef,
    PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN, PUBLIC_WITHDRAW_UTXO_PATH_LEN,
};
use spr_tree::{nullifier_tree::constants::DEFAULT_NULLIFIER_TREE_HEIGHT, UTXO_TREE_HEIGHT};

/// The fields `test-vectors/public_withdraw_encoding.json` fixes; the
/// TypeScript encoder test builds the same payload from the same file.
#[derive(Deserialize)]
struct EncodingVector {
    amount: String,
    data_hash_fill: u8,
    blinding_fill: u8,
    nullifier_secret_fill: u8,
    utxo_leaf_index: u32,
    utxo_tree_root_index: u16,
    utxo_path_fill_start: u8,
    nullifier_low_value_fill: u8,
    nullifier_next_value_fill: u8,
    nullifier_low_path_index: String,
    nullifier_tree_root_index: u16,
    nullifier_low_path_fill_start: u8,
    spl_interface_bump: u8,
    sol_payload_len: usize,
    spl_payload_len: usize,
    sol_payload_sha256: String,
    spl_payload_sha256: String,
}

fn vector() -> EncodingVector {
    serde_json::from_str(include_str!(
        "../../../test-vectors/public_withdraw_encoding.json"
    ))
    .expect("encoding vector")
}

/// Level `i` of a path is 32 copies of `start + i`.
fn path<const N: usize>(start: u8) -> [[u8; 32]; N] {
    core::array::from_fn(|level| [start + u8::try_from(level).expect("path level"); 32])
}

fn ix_data(vector: &EncodingVector, asset: PublicWithdrawAsset) -> PublicWithdrawIxData {
    PublicWithdrawIxData {
        asset,
        inputs: inputs(vector),
    }
}

fn inputs(vector: &EncodingVector) -> PublicWithdrawInputs {
    PublicWithdrawInputs {
        amount: vector.amount.parse().expect("amount"),
        data_hash: [vector.data_hash_fill; 32],
        blinding: [vector.blinding_fill; 32],
        nullifier_secret: [vector.nullifier_secret_fill; 32],
        utxo_leaf_index: vector.utxo_leaf_index,
        utxo_tree_root_index: vector.utxo_tree_root_index,
        utxo_path: path(vector.utxo_path_fill_start),
        nullifier_low_value: [vector.nullifier_low_value_fill; 32],
        nullifier_next_value: [vector.nullifier_next_value_fill; 32],
        nullifier_low_path_index: vector
            .nullifier_low_path_index
            .parse()
            .expect("nullifier low path index"),
        nullifier_tree_root_index: vector.nullifier_tree_root_index,
        nullifier_low_path: path(vector.nullifier_low_path_fill_start),
    }
}

fn spl(vector: &EncodingVector) -> PublicWithdrawAsset {
    PublicWithdrawAsset::Spl {
        spl_interface_bump: vector.spl_interface_bump,
    }
}

fn aliases(buffer: &[u8], borrowed: &[u8]) -> bool {
    let start = buffer.as_ptr() as usize;
    let end = start + buffer.len();
    let borrowed_start = borrowed.as_ptr() as usize;
    let borrowed_end = borrowed_start + borrowed.len();
    borrowed_start >= start && borrowed_end <= end
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn path_lengths_match_the_tree_heights() {
    assert_eq!(PUBLIC_WITHDRAW_UTXO_PATH_LEN, UTXO_TREE_HEIGHT);
    assert_eq!(
        PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN,
        DEFAULT_NULLIFIER_TREE_HEIGHT as usize
    );
}

#[test]
fn public_withdraw_ref_borrows_both_paths() {
    let vector = vector();
    let owned = ix_data(&vector, spl(&vector));
    let bytes = owned.serialize().unwrap();
    let borrowed = PublicWithdrawIxDataRef::from_bytes(&bytes).unwrap();

    assert_eq!(borrowed.asset, owned.asset);
    assert_eq!(borrowed.inputs.amount, owned.inputs.amount);
    assert_eq!(
        borrowed.inputs.nullifier_secret,
        &owned.inputs.nullifier_secret
    );
    assert_eq!(borrowed.inputs.utxo_path, &owned.inputs.utxo_path);
    assert_eq!(
        borrowed.inputs.nullifier_low_path,
        &owned.inputs.nullifier_low_path
    );
    assert!(aliases(&bytes, borrowed.inputs.utxo_path.as_flattened()));
    assert!(aliases(
        &bytes,
        borrowed.inputs.nullifier_low_path.as_flattened()
    ));
}

#[test]
fn public_withdraw_ref_rejects_trailing_and_truncated_data() {
    let vector = vector();
    let bytes = ix_data(&vector, PublicWithdrawAsset::Sol)
        .serialize()
        .unwrap();

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(PublicWithdrawIxDataRef::from_bytes(&trailing).is_err());
    assert!(PublicWithdrawIxDataRef::from_bytes(&bytes[..bytes.len() - 1]).is_err());
}

/// Pinned cross-language vector; the TypeScript encoder asserts the same
/// lengths and digests.
#[test]
fn public_withdraw_encoding_is_pinned() {
    let vector = vector();
    let sol = ix_data(&vector, PublicWithdrawAsset::Sol)
        .serialize()
        .unwrap();
    let spl = ix_data(&vector, spl(&vector)).serialize().unwrap();

    assert_eq!(sol.len(), vector.sol_payload_len);
    assert_eq!(spl.len(), vector.spl_payload_len);
    assert_eq!(hex(&Sha256::hash(&sol).unwrap()), vector.sol_payload_sha256);
    assert_eq!(hex(&Sha256::hash(&spl).unwrap()), vector.spl_payload_sha256);
}

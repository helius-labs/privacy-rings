//! Runs the cases the prover's `public_withdraw_diff_test.go` evaluated on the
//! `transfer_confidential_1_2` circuit through the program's native check, and
//! requires the same verdict for each.

use pinocchio::error::ProgramError;
use serde::Deserialize;
use shielded_pool_program::testing::{
    hash_utxo, verify_nullifier_non_inclusion, verify_utxo_inclusion,
};
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{NullifierNonInclusionProofRef, PublicWithdrawUtxoRef, UtxoInclusionProofRef},
    state::{NULLIFIER_TREE_HEIGHT, STATE_HEIGHT},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    name: String,
    expect_accept: bool,
    tree_id: u16,
    owner_pubkey: String,
    asset_field: String,
    amount: u64,
    data_hash: String,
    blinding: String,
    nullifier_secret: String,
    utxo_leaf_index: u32,
    utxo_root: String,
    utxo_path: Vec<String>,
    nullifier_low_value: String,
    nullifier_next_value: String,
    nullifier_low_path_index: u64,
    nullifier_root: String,
    nullifier_low_path: Vec<String>,
    nullifier: String,
    mutate_owner: bool,
}

/// A case with its hex fields decoded.
struct Decoded {
    owner: [u8; 32],
    tree_id: [u8; 32],
    asset_field: [u8; 32],
    amount: u64,
    data_hash: [u8; 32],
    blinding: [u8; 32],
    nullifier_secret: [u8; 32],
    utxo_leaf_index: u32,
    utxo_path: [[u8; 32]; STATE_HEIGHT],
    utxo_root: [u8; 32],
    nullifier_low_value: [u8; 32],
    nullifier_next_value: [u8; 32],
    nullifier_low_path_index: u64,
    nullifier_low_path: [[u8; 32]; NULLIFIER_TREE_HEIGHT as usize],
    nullifier_root: [u8; 32],
}

fn bytes32(hex: &str) -> [u8; 32] {
    hex::decode(hex)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

fn path<const N: usize>(siblings: &[String]) -> [[u8; 32]; N] {
    assert_eq!(siblings.len(), N);
    core::array::from_fn(|level| bytes32(&siblings[level]))
}

impl Decoded {
    fn new(case: &Case) -> Self {
        let mut owner = bytes32(&case.owner_pubkey);
        if case.mutate_owner {
            owner[0] ^= 1;
        }
        let mut tree_id = [0u8; 32];
        tree_id[30..].copy_from_slice(&case.tree_id.to_be_bytes());
        Self {
            owner,
            tree_id,
            asset_field: bytes32(&case.asset_field),
            amount: case.amount,
            data_hash: bytes32(&case.data_hash),
            blinding: bytes32(&case.blinding),
            nullifier_secret: bytes32(&case.nullifier_secret),
            utxo_leaf_index: case.utxo_leaf_index,
            utxo_path: path(&case.utxo_path),
            utxo_root: bytes32(&case.utxo_root),
            nullifier_low_value: bytes32(&case.nullifier_low_value),
            nullifier_next_value: bytes32(&case.nullifier_next_value),
            nullifier_low_path_index: case.nullifier_low_path_index,
            nullifier_low_path: path(&case.nullifier_low_path),
            nullifier_root: bytes32(&case.nullifier_root),
        }
    }

    fn verify(&self) -> Result<[u8; 32], ProgramError> {
        // The same three checks, in the same order, as the processor. They
        // take their roots directly, so the root indices are unused.
        let (utxo_hash, nullifier) = hash_utxo(
            &self.owner,
            &self.tree_id,
            &self.asset_field,
            &PublicWithdrawUtxoRef {
                amount: self.amount,
                data_hash: &self.data_hash,
                blinding: &self.blinding,
                nullifier_secret: &self.nullifier_secret,
            },
        )?;
        verify_utxo_inclusion(
            &utxo_hash,
            &UtxoInclusionProofRef {
                leaf_index: self.utxo_leaf_index,
                root_index: 0,
                path: &self.utxo_path,
            },
            &self.utxo_root,
        )?;
        verify_nullifier_non_inclusion(
            &nullifier,
            &NullifierNonInclusionProofRef {
                low_value: &self.nullifier_low_value,
                next_value: &self.nullifier_next_value,
                low_leaf_index: self.nullifier_low_path_index,
                root_index: 0,
                low_path: &self.nullifier_low_path,
            },
            &self.nullifier_root,
        )?;
        Ok(nullifier)
    }
}

fn cases() -> Vec<Case> {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../../test-vectors/public_withdraw_differential.json"
    ))
    .expect("differential vectors");
    assert_eq!(cases.len(), 21);
    cases
}

#[test]
fn native_check_agrees_with_the_transfer_circuit() {
    for case in cases() {
        let result = Decoded::new(&case).verify();
        assert_eq!(
            result.is_ok(),
            case.expect_accept,
            "case '{}': circuit accepts = {}, native = {result:?}",
            case.name,
            case.expect_accept
        );
        if let Ok(nullifier) = result {
            assert_eq!(
                nullifier,
                bytes32(&case.nullifier),
                "case '{}': nullifier",
                case.name
            );
        }
    }
}

/// The circuit cannot be given a value at or above the modulus, so the vectors
/// have no such case; the native check has to refuse one on its own.
#[test]
fn native_check_rejects_a_non_canonical_field() {
    let mut decoded = Decoded::new(&cases()[0]);
    decoded.data_hash = [0xff; 32];
    assert_eq!(
        decoded.verify(),
        Err(ShieldedPoolError::NonCanonicalWithdrawDataHash.into())
    );
}

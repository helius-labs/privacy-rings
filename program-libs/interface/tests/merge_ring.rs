#[path = "common/attestation_layout.rs"]
mod attestation_layout;

use spr_interface::instruction::instruction_data::{
    merge_ring::{MergeRingIxData, MergeRingIxDataRef},
    merge_transact::{
        MergeOutputEncryption, MergeProof, MergeTransactIxData, ProofAttestation, MAX_MERGE_INPUTS,
        MERGE_DEFAULT_INPUT_COUNT,
    },
};

fn data() -> MergeRingIxData {
    MergeRingIxData {
        output_ring_data_hash: [8u8; 32],
        merge: MergeTransactIxData {
            cache_slot: None,
            expiry_unix_ts: 42,
            proof: MergeProof {
                a: [1u8; 32],
                b: [2u8; 128],
                c: [3u8; 32],
            },
            output_utxo_hash: [1u8; 32],
            output_encryption: MergeOutputEncryption::PoseidonCtrV1 {
                salt: [5u8; 16],
                ciphertext: [[6u8; 32], [7u8; 32], [8u8; 32]],
            },
            nullifiers: (0..MERGE_DEFAULT_INPUT_COUNT as u8)
                .map(|i| [i; 32])
                .collect(),
            utxo_tree_root_index: 4,
            nullifier_tree_root_index: 10,
            private_tx_hash: [3u8; 32],
            attestation: Some(ProofAttestation::secp256k1([4u8; 65])),
        },
    }
}

#[test]
fn rejects_empty_and_oversized_nullifier_lists() {
    for count in [0, MAX_MERGE_INPUTS + 1] {
        let mut owned = data();
        owned.merge.nullifiers = vec![[1u8; 32]; count];
        let bytes = owned.serialize().unwrap();
        assert!(
            MergeRingIxDataRef::from_bytes(&bytes).is_err(),
            "{count} nullifiers"
        );
    }
}

#[test]
fn the_attestation_ends_the_instruction_data() {
    attestation_layout::check(
        &|attestation| {
            let mut owned = data();
            owned.merge.attestation = attestation;
            owned.serialize().unwrap()
        },
        [
            &|bytes| {
                MergeRingIxData::deserialize(bytes)
                    .ok()
                    .map(|data| data.merge.attestation)
            },
            &|bytes| {
                MergeRingIxDataRef::from_bytes(bytes)
                    .ok()
                    .map(|view| view.merge.attestation)
            },
        ],
    );
}

#[test]
fn the_fields_read_without_the_attestation_whatever_follows_them() {
    let bytes = data().serialize().unwrap();
    let fields = MergeRingIxDataRef::from_bytes(&bytes[..bytes.len() - 66]).unwrap();
    for tail in [&[][..], &[7][..], &bytes[bytes.len() - 66..]] {
        let data = [&bytes[..bytes.len() - 66], tail].concat();
        assert_eq!(
            MergeRingIxDataRef::from_bytes_without_attestation(&data).unwrap(),
            fields
        );
    }
}

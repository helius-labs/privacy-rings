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
            attestation: ProofAttestation::secp256k1([4u8; 65]),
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

/// The attestation is the last field: a scheme tag and then the signature, so
/// another scheme moves no byte before it. A tag the program does not know is
/// not parsed as some other attestation.
#[test]
fn the_attestation_ends_the_instruction_data() {
    let mut owned = data();
    let mut signature = [4u8; 65];
    signature[64] = 1;
    owned.merge.attestation = ProofAttestation::secp256k1(signature);
    let bytes = owned.serialize().unwrap();

    let (before, attestation) = bytes.split_at(bytes.len() - 66);
    assert_eq!(attestation[0], 0, "the secp256k1 scheme tag");
    assert_eq!(attestation[1..], signature, "r || s || recovery_id");

    let mut unknown_scheme = bytes.clone();
    unknown_scheme[before.len()] = 1;
    assert!(MergeRingIxData::deserialize(&unknown_scheme).is_err());
    assert!(MergeRingIxDataRef::from_bytes(&unknown_scheme).is_err());
}

/// Clients built before the attestation send the same fields without it; the
/// view reads that layout with no attestation. A partial attestation or bytes
/// after one are not that layout.
#[test]
fn the_view_reads_the_layout_without_an_attestation() {
    let owned = data();
    let bytes = owned.serialize().unwrap();
    let (before, _) = bytes.split_at(bytes.len() - 66);

    let legacy = MergeRingIxDataRef::from_bytes(before).unwrap();
    assert_eq!(legacy.merge.attestation, None);
    let mut attested = MergeRingIxDataRef::from_bytes(&bytes).unwrap();
    assert_eq!(attested.merge.attestation, Some(owned.merge.attestation));
    attested.merge.attestation = None;
    assert_eq!(legacy, attested);
    assert!(MergeRingIxData::deserialize(before).is_err());

    for partial in [&bytes[..before.len() + 1], &bytes[..bytes.len() - 1]] {
        assert!(MergeRingIxDataRef::from_bytes(partial).is_err());
    }
    let mut extended = bytes.clone();
    extended.push(0);
    assert!(MergeRingIxDataRef::from_bytes(&extended).is_err());
}

//! The attestation that later clients append to proof instruction data: the
//! borrowed views read it when present and read the 1.0.0 layout unchanged
//! when it is absent.

use spr_interface::{
    attester::ProofAttestation,
    instruction::instruction_data::{
        merge_ring::{MergeRingIxData, MergeRingIxDataRef},
        merge_transact::{
            MergeOutputEncryption, MergeProof, MergeTransactIxData, MergeTransactIxDataRef,
            MERGE_DEFAULT_INPUT_COUNT,
        },
        transact::{
            CircuitId, InputUtxo, OwnerTag, TransactIxData, TransactIxDataRef, TransactOutput,
            TransactProof, TreeContext,
        },
    },
};

/// The attestation a decoder reads from instruction data, `None` when it
/// refuses the bytes.
type Reader<'a> = &'a dyn Fn(&[u8]) -> Option<Option<ProofAttestation>>;

fn attestation() -> ProofAttestation {
    let mut signature = [4u8; 65];
    signature[64] = 1;
    ProofAttestation::secp256k1(signature)
}

/// `legacy` is the 1.0.0 instruction data. Later clients append the
/// attestation as a scheme tag and the 65 signature bytes.
fn check(legacy: &[u8], read: Reader) {
    let attestation = attestation();
    let encoded = wincode::serialize(&attestation).unwrap();
    let mut expected = vec![0u8];
    expected.extend_from_slice(&[4u8; 64]);
    expected.push(1);
    assert_eq!(encoded, expected, "secp256k1 tag, r || s, recovery id");

    let bytes = [legacy, &encoded].concat();
    assert_eq!(read(legacy), Some(None));
    assert_eq!(read(&bytes), Some(Some(attestation)));

    // An unknown scheme, a partial attestation or bytes after one are
    // neither layout.
    let mut unknown_scheme = bytes.clone();
    unknown_scheme[legacy.len()] = 1;
    let extended = [bytes.as_slice(), &[0]].concat();
    for other in [
        &unknown_scheme[..],
        &bytes[..legacy.len() + 1],
        &bytes[..bytes.len() - 1],
        &extended,
    ] {
        assert_eq!(read(other), None);
    }
}

fn transact() -> TransactIxData {
    TransactIxData {
        proof: TransactProof {
            a: [1u8; 32],
            b: [2u8; 128],
            c: [3u8; 32],
        },
        expiry_unix_ts: 7,
        private_tx_hash: [9u8; 32],
        circuit: CircuitId::ConfidentialSigner(1, 3, 3),
        inputs: vec![InputUtxo {
            nullifier_hash: [1u8; 32],
            tree_index: 0,
        }],
        tree_contexts: vec![TreeContext {
            utxo_tree_root_index: 3,
            nullifier_tree_root_index: 2,
        }],
        interface_transfers: vec![],
        data_hash: None,
        ring_data_hash: None,
        tx_viewing_pk: [4u8; 33],
        salt: [6u8; 16],
        outputs: vec![TransactOutput {
            utxo_hash: [10u8; 32],
            owner_tag: OwnerTag::Inline([11u8; 32]),
            data: Some(vec![1, 2, 3]),
        }],
        messages: vec![],
    }
}

fn merge() -> MergeTransactIxData {
    MergeTransactIxData {
        cache_slot: None,
        expiry_unix_ts: 42,
        proof: MergeProof {
            a: [1u8; 32],
            b: [2u8; 128],
            c: [3u8; 32],
        },
        output_utxo_hash: [9u8; 32],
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
    }
}

#[test]
fn transact_reads_a_trailing_attestation() {
    let legacy = transact().serialize().unwrap();
    check(&legacy, &|bytes| {
        TransactIxDataRef::from_bytes(bytes)
            .ok()
            .map(|parsed| parsed.attestation)
    });
}

/// The external-data prefix ends at `private_tx_hash`, so the attestation
/// leaves it, and the hash the proof binds, unchanged.
#[test]
fn transact_external_data_prefix_excludes_the_attestation() {
    let legacy = transact().serialize().unwrap();
    let attested = [
        legacy.as_slice(),
        &wincode::serialize(&attestation()).unwrap(),
    ]
    .concat();
    let (_, legacy_prefix) = TransactIxDataRef::parse_with_external_data_prefix(&legacy).unwrap();
    let (_, attested_prefix) =
        TransactIxDataRef::parse_with_external_data_prefix(&attested).unwrap();
    assert_eq!(legacy_prefix, attested_prefix);
}

#[test]
fn merge_reads_a_trailing_attestation() {
    let legacy = merge().serialize().unwrap();
    check(&legacy, &|bytes| {
        MergeTransactIxDataRef::from_bytes(bytes)
            .ok()
            .map(|parsed| parsed.attestation)
    });
}

#[test]
fn merge_ring_reads_a_trailing_attestation() {
    let legacy = MergeRingIxData {
        output_ring_data_hash: [8u8; 32],
        merge: merge(),
    }
    .serialize()
    .unwrap();
    check(&legacy, &|bytes| {
        MergeRingIxDataRef::from_bytes(bytes)
            .ok()
            .map(|parsed| parsed.merge.attestation)
    });
}

/// 1.0.0 read merge data without checking what followed it; replaying those
/// transactions still takes any trailing bytes.
#[test]
fn merge_without_attestation_takes_any_trailing_bytes() {
    let owned = merge();
    let trailing = [owned.serialize().unwrap().as_slice(), &[1, 2, 3]].concat();
    let parsed = MergeTransactIxDataRef::from_bytes_without_attestation(&trailing).unwrap();
    assert_eq!(parsed.attestation, None);
    assert_eq!(parsed.nullifiers, owned.nullifiers);

    let ring = MergeRingIxData {
        output_ring_data_hash: [8u8; 32],
        merge: owned,
    };
    let trailing = [ring.serialize().unwrap().as_slice(), &[1, 2, 3]].concat();
    let parsed = MergeRingIxDataRef::from_bytes_without_attestation(&trailing).unwrap();
    assert_eq!(parsed.output_ring_data_hash, &ring.output_ring_data_hash);
}

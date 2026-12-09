use k256::ecdsa::{RecoveryId, Signature, SigningKey};
use shielded_pool_tests::support::{
    fixtures::Pool, merge::write_user_record, transact::write_ring_config_account,
};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::{
    prover::{
        merge::{MergePublicInputBinding, MergePublicInputs},
        transact::{PublicInputs, PublicTransfers},
    },
    ComputeBudgetConfig,
};
use spr_hasher::primitives::{hash_bytes, solana_owner_identity};
use spr_interface::{
    attester::{attester_digest, attester_id, AttestedProof, ATTESTER_DISABLED, ATTESTER_UNSET},
    error::ShieldedPoolError,
    instruction::{
        instruction_data::{
            merge_transact::{
                MergeExternalDataHash, MergeOutputEncryption, MergeProof, MergeTransactIxData,
                MERGE_DEFAULT_INPUT_COUNT,
            },
            transact::{CircuitId, TransactIxData, TransactProof},
        },
        tag, UpdateProtocolConfigData,
    },
    shape::Shape,
    state::{cache::empty_cached_input_fields, discriminator::RING_CONFIG, RingConfig},
    tree_slot::{pack_input_flags, populated_tree_slots_hash_chain, TreeSlot},
    verifying_keys::{
        merge_24_1, transfer_confidential_1_2, transfer_confidential_2_4, transfer_ring_2_4,
    },
    N_PUBLIC_SLOTS,
};
use spr_program::instruction::{MergeTransact, RingTransact, Transact};
use spr_program_test::{Rejection, RING_TEST_PROGRAM_ID};
use spr_protocol_instructions::SyncTreeAttester;
use spr_test_utils::transact::{
    external_data_hash_for_discriminator, fe, inline_output, input_utxo, output_owner_pk_hashes,
    single_tree_context,
};
use spr_tree::{TreeAccount, TreeAccountLayout, PAUSED, UTXO_TREE_HEIGHT};

type Layout = TreeAccountLayout<
    UTXO_TREE_HEIGHT,
    { spr_tree::nullifier_tree::constants::NULLIFIER_TREE_ZKP_BATCHES },
>;

const TEST_SECRET_KEY: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
];

const OTHER_SECRET_KEY: [u8; 32] = [0x42; 32];

fn test_signer(secret: &[u8; 32]) -> (SigningKey, [u8; 64], [u8; 20]) {
    let key = SigningKey::from_bytes(secret.into()).expect("valid secp256k1 secret key");
    let encoded = key.verifying_key().to_sec1_point(false);
    let mut pubkey_64 = [0u8; 64];
    pubkey_64.copy_from_slice(&encoded.as_bytes()[1..65]);
    let id = attester_id(&pubkey_64).expect("attester id");
    (key, pubkey_64, id)
}

fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> [u8; 65] {
    let (sig, recid): (Signature, RecoveryId) = key.sign_prehash_recoverable(digest);
    let sig_bytes = sig.to_bytes();
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig_bytes);
    out[64] = recid.to_byte();
    out
}

/// Sign a proof without a BSB22 commitment and its statement.
fn sign_proof(
    key: &SigningKey,
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
    (a, b, c): (&[u8; 32], &[u8; 128], &[u8; 32]),
) -> [u8; 65] {
    let proof = AttestedProof {
        a,
        b,
        c,
        commitment: None,
    };
    let digest = attester_digest(vk_delta_g2, public_input_hash, &proof).expect("digest");
    sign_digest(key, &digest)
}

fn tree_attester(pool: &Pool, tree: &Pubkey) -> [u8; 20] {
    let mut bytes = pool.rpc.account_data(tree).expect("tree account");
    let attester = TreeAccount::from_bytes(&mut bytes, tree.to_bytes())
        .expect("tree layout")
        .attester();
    attester
}

fn tree_slot_zero(pool: &Pool) -> TreeSlot {
    let mut bytes = pool.rpc.account_data(&pool.tree).expect("tree account");
    let tree = TreeAccount::from_bytes(&mut bytes, pool.tree.to_bytes()).expect("tree layout");
    TreeSlot {
        id: tree.tree_id_array(),
        utxo_root: tree.get_utxo_tree_root(0).expect("utxo root 0"),
        nullifier_root: tree.get_nullifier_tree_root(0).expect("nullifier root 0"),
    }
}

fn transact_data(circuit: CircuitId) -> TransactIxData {
    TransactIxData {
        proof: TransactProof::zeroed(),
        expiry_unix_ts: u64::MAX,
        private_tx_hash: [0u8; 32],
        circuit,
        tx_viewing_pk: [0u8; 33],
        salt: [0u8; 16],
        inputs: (1..=u64::from(circuit.num_inputs()))
            .map(|n| input_utxo(fe(n)))
            .collect(),
        tree_contexts: single_tree_context(0),
        interface_transfers: Vec::new(),
        data_hash: None,
        ring_data_hash: None,
        outputs: (11..11 + u64::from(circuit.num_outputs()))
            .map(|n| inline_output(fe(n), fe(n)))
            .collect(),
        messages: Vec::new(),
    }
}

fn transact_public_input_hash(
    pool: &Pool,
    ix_tag: u8,
    data: &TransactIxData,
    ring_program_id: Option<[u8; 32]>,
) -> [u8; 32] {
    let nullifiers: Vec<_> = data.inputs.iter().map(|i| i.nullifier_hash).collect();
    let output_hashes: Vec<_> = data.outputs.iter().map(|o| o.utxo_hash).collect();
    let slot = tree_slot_zero(pool);
    let tree_slots = core::array::from_fn(|i| if i == 0 { slot } else { TreeSlot::ZERO });
    // A ring rail publishes owners only for marked outputs; these carry none.
    let owners = match ring_program_id {
        Some(_) => vec![[0u8; 32]; output_hashes.len()],
        None => output_owner_pk_hashes(&data.outputs).expect("output owner hashes"),
    };
    let ring_program_id = ring_program_id
        .map(|id| hash_bytes(&id).expect("ring program id"))
        .unwrap_or_default();
    let shape = Shape::new(nullifiers.len(), output_hashes.len());
    PublicInputs {
        nullifiers: &nullifiers,
        output_hashes: &output_hashes,
        tree_slots: &tree_slots,
        output_tree_id: 0,
        private_tx: &data.private_tx_hash,
        external_data_hash: &external_data_hash_for_discriminator(data, ix_tag, &[])
            .expect("external data hash"),
        public_transfers: &PublicTransfers::default(),
        ring_program_id: &ring_program_id,
        input_flags: &pack_input_flags(true, data.inputs.iter().map(|i| i.tree_index))
            .expect("input flags"),
        signer_pk_hashes: &vec![[0u8; 32]; shape.signer_width()],
        output_owner_pk_hashes: Some(&owners),
        cached_inputs: empty_cached_input_fields(nullifiers.len()).expect("empty cache"),
    }
    .hash()
    .expect("public input hash")
}

fn send_transact(pool: &mut Pool, data: TransactIxData) -> ShieldedPoolError {
    let ix = Transact {
        payer: pool.rpc.payer.pubkey(),
        input_trees: vec![pool.tree],
        output_tree: pool.tree,
        owner_signers: Vec::new(),
        interface_transfer_accounts: Vec::new(),
        data,
    }
    .instruction();
    let err = pool
        .rpc
        .create_and_send_default_payer_transaction_with_budget(
            &[ix],
            &[],
            ComputeBudgetConfig::new(1_400_000),
        )
        .expect_err("dummy groth16 proof must fail");
    extract_pool_error(err)
}

fn send_ring_transact(pool: &mut Pool, data: TransactIxData) -> ShieldedPoolError {
    let ring_config = Keypair::new();
    let ring_program_id = Pubkey::new_from_array(RING_TEST_PROGRAM_ID);
    let config = RingConfig {
        discriminator: RING_CONFIG,
        authority: pool.authority.pubkey().to_bytes().into(),
        program_id: RING_TEST_PROGRAM_ID.into(),
        activated: 1,
        ring_authority_transact_is_enabled: 0,
        paused: 0,
        bump: 255,
    };
    write_ring_config_account(
        &mut pool.rpc,
        ring_config.pubkey(),
        spr_interface::PROGRAM_ID_PUBKEY,
        bytemuck::bytes_of(&config).to_vec(),
    );
    let mut ix = RingTransact {
        payer: pool.rpc.payer.pubkey(),
        input_trees: vec![pool.tree],
        output_tree: pool.tree,
        owner_signers: Vec::new(),
        ring_program_id,
        interface_transfer_accounts: Vec::new(),
        data,
    }
    .cpi_instruction();
    ix.accounts[4].pubkey = ring_config.pubkey();
    let err = pool
        .rpc
        .create_and_send_default_payer_transaction_with_budget(
            &[ix],
            &[&ring_config],
            ComputeBudgetConfig::new(1_400_000),
        )
        .expect_err("dummy groth16 proof must fail");
    extract_pool_error(err)
}

fn merge_data() -> MergeTransactIxData {
    MergeTransactIxData {
        cache_slot: None,
        expiry_unix_ts: u64::MAX,
        proof: MergeProof::zeroed(),
        output_utxo_hash: fe(41),
        output_encryption: MergeOutputEncryption::PoseidonCtrV1 {
            salt: [0x5a; 16],
            ciphertext: [fe(42), fe(43), fe(44)],
        },
        private_tx_hash: [0u8; 32],
        nullifiers: (1..=MERGE_DEFAULT_INPUT_COUNT as u64).map(fe).collect(),
        utxo_tree_root_index: 0,
        nullifier_tree_root_index: 0,
    }
}

fn merge_public_input_hash(pool: &Pool, data: &MergeTransactIxData, owner: Pubkey) -> [u8; 32] {
    let external_data_hash = MergeExternalDataHash {
        spp_instruction_discriminator: tag::MERGE_TRANSACT,
        expiry_unix_ts: data.expiry_unix_ts,
        output_utxo_hash: &data.output_utxo_hash,
        cache: None,
    }
    .hash()
    .expect("merge external data hash");
    let tree_slots_chain =
        populated_tree_slots_hash_chain(&[tree_slot_zero(pool)]).expect("tree slots");
    let signing_key_hash = solana_owner_identity(&owner.to_bytes()).expect("owner hash");
    // `write_user_record` writes `[0x22; 32]` as nullifier_pubkey (check support/merge.rs).
    let record_pda = spr_user_registry_interface::user_record_pda(&owner.to_bytes().into()).0;
    let record_data = pool
        .rpc
        .account_data(&Pubkey::new_from_array(record_pda.to_bytes()))
        .expect("user record");
    let record = spr_user_registry_interface::UserRecord::try_from_account_data(&record_data)
        .expect("decode user record");
    MergePublicInputs {
        nullifiers: &data.nullifiers,
        output_hash: data.output_utxo_hash,
        output_tree_id: 0,
        private_tx_hash: data.private_tx_hash,
        external_data_hash,
        allow_dummy_inputs: true,
        binding: MergePublicInputBinding::Owner {
            signing_key_hash,
            nullifier_public_key: record.nullifier_pubkey,
            output_encryption: data.output_encryption,
        },
    }
    .hash(tree_slots_chain)
    .expect("merge public input hash")
}

fn send_merge(
    pool: &mut Pool,
    user_record: Pubkey,
    data: MergeTransactIxData,
) -> ShieldedPoolError {
    let ix = MergeTransact {
        input_tree: pool.tree,
        output_tree: pool.tree,
        payer: pool.rpc.payer.pubkey(),
        user_record,
        data,
        cache: None,
    }
    .instruction();
    let err = pool
        .rpc
        .create_and_send_default_payer_transaction_with_budget(
            &[ix],
            &[],
            ComputeBudgetConfig::new(1_400_000),
        )
        .expect_err("dummy groth16 proof must fail");
    extract_pool_error(err)
}

fn extract_pool_error(err: spr_program_test::ProgramTestError) -> ShieldedPoolError {
    let msg = format!("{err:?}");
    for variant in [
        ShieldedPoolError::AttesterUnset,
        ShieldedPoolError::InvalidAttestation,
        ShieldedPoolError::TransactProofVerificationFailed,
        ShieldedPoolError::InvalidTransactProofEncoding,
    ] {
        if msg.contains(&format!("Custom({})", variant as u32)) {
            return variant;
        }
    }
    panic!("unexpected error: {msg}");
}

/// The protocol config is the only place an attester is chosen: a new tree
/// starts with it, and an existing tree takes it when anyone syncs.
#[test]
fn trees_take_their_attester_from_the_protocol_config() {
    let mut pool = Pool::initialized();
    let authority = pool.authority.insecure_clone();
    let (_, _, attester) = test_signer(&TEST_SECRET_KEY);
    assert_eq!(tree_attester(&pool, &pool.tree), ATTESTER_DISABLED);

    let update = UpdateProtocolConfigData::Attester(attester);
    let err = pool
        .rpc
        .send_protocol_config_update(&Keypair::new(), update.clone())
        .expect_err("only the protocol authority sets the attester");
    Rejection::pool(ShieldedPoolError::UnauthorizedCaller).assert_litesvm(err);

    pool.rpc
        .send_protocol_config_update(&authority, update)
        .expect("set the config attester");
    assert_eq!(
        tree_attester(&pool, &pool.tree),
        ATTESTER_DISABLED,
        "an existing tree keeps its attester until it is synced"
    );
    let new_tree = pool.rpc.create_tree(&authority).expect("create tree");
    assert_eq!(tree_attester(&pool, &new_tree), attester);

    // Syncing needs no signer, works on a paused tree and writes only the
    // 20 attester bytes.
    pool.rpc
        .pause_tree(&authority, &pool.tree, true)
        .expect("pause tree");
    let mut expected = pool.rpc.account_data(&pool.tree).expect("tree");
    {
        let layout: &mut Layout = wincode::deserialize_mut(&mut expected).expect("layout");
        layout.attester = attester;
    }
    let sync = SyncTreeAttester { tree: pool.tree }.instruction();
    pool.rpc
        .create_and_send_default_payer_transaction(&[sync], &[])
        .expect("sync a paused tree");
    let after = pool.rpc.account_data(&pool.tree).expect("tree");
    assert_eq!(after, expected);
    assert_eq!(after.get(1), Some(&PAUSED));
}

#[test]
fn transact_attestation_verification_covers_all_cases() {
    let mut pool = Pool::initialized();
    let authority = pool.authority.insecure_clone();
    let (key, _, attester) = test_signer(&TEST_SECRET_KEY);
    let (other_key, _, _) = test_signer(&OTHER_SECRET_KEY);

    let circuit = CircuitId::ConfidentialSigner(2, 4, N_PUBLIC_SLOTS as u8);
    let base = transact_data(circuit);
    let pih = transact_public_input_hash(&pool, tag::TRANSACT, &base, None);
    let vk_delta = &transfer_confidential_2_4::VERIFYINGKEY.vk_delta_g2;

    // 1. Unset attester (all zero) is rejected.
    pool.rpc
        .set_attester(&authority, &pool.tree, ATTESTER_UNSET)
        .expect("unset attester");
    assert_eq!(
        send_transact(&mut pool, base.clone()),
        ShieldedPoolError::AttesterUnset
    );

    // 2. Active attester: valid signature passes attestation check (reaches Groth16).
    pool.rpc
        .set_attester(&authority, &pool.tree, attester)
        .expect("set attester");
    let points = (&base.proof.a, &base.proof.b, &base.proof.c);
    let valid_sig = sign_proof(&key, vk_delta, &pih, points);
    let mut valid_data = base.clone();
    valid_data.proof.attestation = valid_sig;
    assert_eq!(
        send_transact(&mut pool, valid_data),
        ShieldedPoolError::TransactProofVerificationFailed
    );

    // 3. Wrong key is rejected.
    let mut wrong_key_data = base.clone();
    wrong_key_data.proof.attestation = sign_proof(&other_key, vk_delta, &pih, points);
    assert_eq!(
        send_transact(&mut pool, wrong_key_data),
        ShieldedPoolError::InvalidAttestation
    );

    // 4. Wrong D (other circuit's vk_delta_g2) is rejected.
    let mut wrong_circuit_data = base.clone();
    wrong_circuit_data.proof.attestation = sign_proof(
        &key,
        &transfer_confidential_1_2::VERIFYINGKEY.vk_delta_g2,
        &pih,
        points,
    );
    assert_eq!(
        send_transact(&mut pool, wrong_circuit_data),
        ShieldedPoolError::InvalidAttestation
    );

    // 5. Wrong D (other public_input_hash) is rejected.
    let mut other_pih = pih;
    other_pih[31] ^= 1;
    let mut wrong_pih_data = base.clone();
    wrong_pih_data.proof.attestation = sign_proof(&key, vk_delta, &other_pih, points);
    assert_eq!(
        send_transact(&mut pool, wrong_pih_data),
        ShieldedPoolError::InvalidAttestation
    );

    // The attestation of another proof of the same statement is rejected.
    let mut other_proof_data = base.clone();
    other_proof_data.proof.attestation = valid_sig;
    other_proof_data.proof.c[31] ^= 1;
    assert_eq!(
        send_transact(&mut pool, other_proof_data),
        ShieldedPoolError::InvalidAttestation
    );

    // 6. Bad recovery id is rejected.
    for bad_recid in [2u8, 27, 255] {
        let mut bad_recid_data = base.clone();
        bad_recid_data.proof.attestation = valid_sig;
        bad_recid_data.proof.attestation[64] = bad_recid;
        assert_eq!(
            send_transact(&mut pool, bad_recid_data),
            ShieldedPoolError::InvalidAttestation,
            "recovery id {bad_recid} must fail"
        );
    }

    // 7. The malleated twin of the valid signature (n - s, recovery_id ^ 1),
    // which recovers the same key, is rejected by the low-s rule.
    {
        const SECP256K1_N: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut high_s_data = base.clone();
        high_s_data.proof.attestation = valid_sig;
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let n = u16::from(SECP256K1_N[i]);
            let s = u16::from(valid_sig[32 + i]) + borrow;
            if n >= s {
                high_s_data.proof.attestation[32 + i] = (n - s) as u8;
                borrow = 0;
            } else {
                high_s_data.proof.attestation[32 + i] = (n + 256 - s) as u8;
                borrow = 1;
            }
        }
        high_s_data.proof.attestation[64] ^= 1;
        assert_eq!(
            send_transact(&mut pool, high_s_data),
            ShieldedPoolError::InvalidAttestation,
            "high-s signature must be rejected"
        );
    }

    // 8. Disabled attester (all 0xFF) skips the check even with zeroed attestation.
    pool.rpc
        .set_attester(&authority, &pool.tree, ATTESTER_DISABLED)
        .expect("disable attester");
    assert_eq!(
        send_transact(&mut pool, base),
        ShieldedPoolError::TransactProofVerificationFailed
    );
}

#[test]
fn merge_and_ring_transact_attestation_verification() {
    let mut pool = Pool::initialized();
    let authority = pool.authority.insecure_clone();
    let (key, _, attester) = test_signer(&TEST_SECRET_KEY);
    let payer = pool.rpc.payer.pubkey();
    let user_record = write_user_record(&mut pool.rpc, payer, true);

    pool.rpc
        .set_attester(&authority, &pool.tree, attester)
        .expect("set attester");

    // Merge: invalid attestation fails, valid signature passes attestation check.
    let mut merge = merge_data();
    let merge_pih = merge_public_input_hash(&pool, &merge, payer);
    assert_eq!(
        send_merge(&mut pool, user_record, merge.clone()),
        ShieldedPoolError::InvalidAttestation
    );
    merge.proof.attestation = sign_proof(
        &key,
        &merge_24_1::VERIFYINGKEY.vk_delta_g2,
        &merge_pih,
        (&merge.proof.a, &merge.proof.b, &merge.proof.c),
    );
    assert_eq!(
        send_merge(&mut pool, user_record, merge),
        ShieldedPoolError::TransactProofVerificationFailed
    );

    // Ring transact: invalid attestation fails, valid signature passes attestation check.
    let ring_circuit = CircuitId::ConfidentialRingEddsa(2, 4, N_PUBLIC_SLOTS as u8);
    let mut ring = transact_data(ring_circuit);
    let ring_pih =
        transact_public_input_hash(&pool, tag::RING_TRANSACT, &ring, Some(RING_TEST_PROGRAM_ID));
    assert_eq!(
        send_ring_transact(&mut pool, ring.clone()),
        ShieldedPoolError::InvalidAttestation
    );
    ring.proof.attestation = sign_proof(
        &key,
        &transfer_ring_2_4::VERIFYINGKEY.vk_delta_g2,
        &ring_pih,
        (&ring.proof.a, &ring.proof.b, &ring.proof.c),
    );
    assert_eq!(
        send_ring_transact(&mut pool, ring),
        ShieldedPoolError::TransactProofVerificationFailed
    );
}

#[test]
#[ignore = "prints test-vectors/attester.json; run with --nocapture"]
fn print_attester_vector() {
    let (key, pubkey_64, id) = test_signer(&TEST_SECRET_KEY);
    let vk_delta = transfer_confidential_1_2::VERIFYINGKEY.vk_delta_g2;
    let public_input_hash: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    let proof: [u8; 192] = core::array::from_fn(|i| i as u8 + 1);
    let proof = AttestedProof {
        a: proof[..32].try_into().unwrap(),
        b: proof[32..160].try_into().unwrap(),
        c: proof[160..].try_into().unwrap(),
        commitment: None,
    };
    let digest = attester_digest(&vk_delta, &public_input_hash, &proof).expect("digest");
    let signature = sign_digest(&key, &digest);
    let vector = serde_json::json!({
        "description": "Shared attestation vector checked in Rust and Go.",
        "circuit": "transfer_confidential_1_2",
        "secretKey": hex::encode(TEST_SECRET_KEY),
        "publicKey": hex::encode(pubkey_64),
        "attesterId": hex::encode(id),
        "vkDeltaG2": hex::encode(vk_delta),
        "publicInputHash": hex::encode(public_input_hash),
        "proof": hex::encode([proof.a.as_slice(), proof.b, proof.c].concat()),
        "digest": hex::encode(digest),
        "signature": hex::encode(signature),
    });
    println!("{}", serde_json::to_string_pretty(&vector).unwrap());
}

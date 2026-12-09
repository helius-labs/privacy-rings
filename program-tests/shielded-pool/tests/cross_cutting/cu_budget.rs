use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_interface::instruction::UpdateProtocolConfigData;
use spr_program_test::{SprProgramTest, TransactionOutcome};

// Per-op CU ceilings, pinned at roughly 3x the consumption observed on the
// current build (measured 2026-07 via `last_transaction_trace`; each constant
// records its observed value). All ceilings sit strictly below the 200k
// budget LiteSVM enforces on these single-instruction transactions, so a
// regression trips the ceiling assert instead of aborting the whole
// transaction at the enforced budget (which would make the ceiling
// unfalsifiable).
const CREATE_PROTOCOL_CONFIG_CU_CEILING: u64 = 15_000; // observed 5_538

// Worst of the seven protocol-config updates below (observed 179-240).
const CONFIG_UPDATE_CU_CEILING: u64 = 750;
const CREATE_TREE_CU_CEILING: u64 = 50_000; // observed 16_129 across the allocation steps
const PAUSE_TREE_CU_CEILING: u64 = 800; // observed 250-251
const CREATE_ASSET_COUNTER_CU_CEILING: u64 = 14_000; // observed 4_600
const CREATE_SPL_INTERFACE_CU_CEILING: u64 = 23_000; // observed 7_706
const DEPOSIT_SOL_CU_CEILING: u64 = 90_000; // observed 38_393
const DEPOSIT_SPL_CU_CEILING: u64 = 100_000; // observed 39_424
const PUBLIC_WITHDRAW_SOL_CU_CEILING: u64 = 160_000; // observed ~80_500
const PUBLIC_WITHDRAW_SPL_CU_CEILING: u64 = 165_000; // observed ~82_500
const CREATE_RING_CONFIG_CU_CEILING: u64 = 20_000; // observed 6_658
const UPDATE_RING_CONFIG_CU_CEILING: u64 = 450; // observed 141
const RING_DEPOSIT_SOL_CU_CEILING: u64 = 120_000; // observed 47_441
const UPDATE_RING_CONFIG_OWNER_CU_CEILING: u64 = 700; // observed 218
const SET_RING_ACTIVATION_CU_CEILING: u64 = 700;

#[track_caller]
fn assert_last_under(test: &SprProgramTest, operation: &str, limit: u64) {
    let trace = test
        .last_transaction_trace()
        .unwrap_or_else(|| panic!("missing transaction trace for {operation}"));
    assert_eq!(
        trace.outcome,
        TransactionOutcome::Succeeded,
        "{operation} failed:\n{}",
        trace.diagnostic()
    );
    assert!(
        trace.compute_units_consumed > 0,
        "{operation} reported zero compute units"
    );
    assert!(
        trace.compute_units_consumed <= limit,
        "{operation} consumed {} CU (limit {limit})\n{}",
        trace.compute_units_consumed,
        trace.diagnostic()
    );
}

#[test]
fn proofless_instruction_families_stay_within_transaction_budgets() {
    let mut test = SprProgramTest::new().expect("program test");
    // PDA bump search cost moves with the address, fixed keypairs pin the metered CU.
    let authority = Keypair::new_from_array([1; 32]);
    test.create_protocol_config(&authority)
        .expect("create protocol config");
    assert_last_under(
        &test,
        "create protocol config",
        CREATE_PROTOCOL_CONFIG_CU_CEILING,
    );

    for (name, update) in [
        (
            "update tree permission",
            UpdateProtocolConfigData::TreeCreationPermissionless(true),
        ),
        (
            "update ring permission",
            UpdateProtocolConfigData::RingActivationPermissionless(true),
        ),
        (
            "update SPL permission",
            UpdateProtocolConfigData::SplInterfaceCreationPermissionless(true),
        ),
        (
            "update tree authority",
            UpdateProtocolConfigData::TreeCreationAuthority(authority.pubkey().to_bytes().into()),
        ),
        (
            "update forester authority",
            UpdateProtocolConfigData::ForesterAuthority(authority.pubkey().to_bytes().into()),
        ),
        (
            "update ring authority",
            UpdateProtocolConfigData::RingCreationAuthority(authority.pubkey().to_bytes().into()),
        ),
        (
            "update protocol authority",
            UpdateProtocolConfigData::ProtocolAuthority(authority.pubkey().to_bytes().into()),
        ),
    ] {
        test.send_protocol_config_update(&authority, update)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_last_under(&test, name, CONFIG_UPDATE_CU_CEILING);
    }

    let tree = test.create_tree(&authority).expect("create tree");
    assert_last_under(&test, "create tree", CREATE_TREE_CU_CEILING);
    test.pause_tree(&authority, &tree, true)
        .expect("pause tree");
    assert_last_under(&test, "pause tree", PAUSE_TREE_CU_CEILING);
    test.pause_tree(&authority, &tree, false)
        .expect("unpause tree");
    assert_last_under(&test, "unpause tree", PAUSE_TREE_CU_CEILING);

    let mint = test
        .create_mint_from(
            &Keypair::new_from_array([2; 32]),
            SprProgramTest::token_program_id(),
        )
        .expect("create mint");
    test.create_asset_counter(&authority)
        .expect("create asset counter");
    assert_last_under(
        &test,
        "create asset counter",
        CREATE_ASSET_COUNTER_CU_CEILING,
    );
    test.create_spl_interface(&authority, &mint)
        .expect("create SPL interface");
    assert_last_under(
        &test,
        "create SPL interface",
        CREATE_SPL_INTERFACE_CU_CEILING,
    );

    let depositor = Keypair::new_from_array([3; 32]);
    test.airdrop(&depositor.pubkey(), 1_000_000_000)
        .expect("fund depositor");
    let shielded = spr_keypair::ShieldedKeypair::from_keypair(&depositor).expect("shielded");
    let addr = shielded.shielded_address().expect("shielded address");
    let sol_deposit_data =
        SprProgramTest::wallet_sol_shield_data(2_000_000, &addr).expect("sol shield data");
    let sol_event = test
        .deposit(&tree, &depositor, &sol_deposit_data)
        .expect("deposit SOL");
    assert_last_under(&test, "deposit SOL", DEPOSIT_SOL_CU_CEILING);

    let user_token = test
        .create_token_account(&mint, &depositor.pubkey())
        .expect("create token account");
    test.mint_to(&mint, &user_token, 1_000)
        .expect("mint tokens");
    let mut spl_deposit_data =
        SprProgramTest::wallet_spl_shield_data(1_000, &addr, &mint, &user_token)
            .expect("spl shield data");
    spl_deposit_data.memo = None;
    let spl_event = test
        .deposit(&tree, &depositor, &spl_deposit_data)
        .expect("deposit SPL");
    assert_last_under(&test, "deposit SPL", DEPOSIT_SPL_CU_CEILING);

    // Public withdrawal CU checks (SOL and SPL) against the two deposited UTXOs.
    {
        use num_bigint::BigUint;
        use spr_client::ComputeBudgetConfig;
        use spr_hasher::Poseidon;
        use spr_interface::{
            instruction::{
                deposit_blinding, PublicWithdrawAsset, PublicWithdrawIxData,
                PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN, PUBLIC_WITHDRAW_UTXO_PATH_LEN,
            },
            pda,
            state::STATE_HEIGHT,
        };
        use spr_keypair::ShieldedKeypairTrait;
        use spr_merkle_tree::MerkleTree;
        use spr_program::instruction::{
            PublicWithdraw, PublicWithdrawSettlement, PublicWithdrawSplAccounts,
        };
        use spr_test_utils::transact::nullifier_tree;

        let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
        state_tree.append(&sol_event.utxo_hash).expect("append sol");
        state_tree.append(&spl_event.utxo_hash).expect("append spl");
        let nf_tree = nullifier_tree().expect("nf tree");
        let (utxo_root_index, _, _) =
            shielded_pool_tests::support::transact::current_tree_roots(&test, &tree);

        let nf_key = shielded.nullifier_key();
        let mut nf_secret = [0u8; 32];
        nf_secret[1..].copy_from_slice(&*nf_key.secret());

        let build_paths = |leaf_index: usize, nullifier: &[u8; 32]| {
            let utxo_proof = state_tree.get_proof_of_leaf(leaf_index, true).unwrap();
            let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
            for (dst, src) in utxo_path.iter_mut().zip(utxo_proof.iter()) {
                *dst = *src;
            }
            let ni = nf_tree
                .get_non_inclusion_proof(&BigUint::from_bytes_be(nullifier))
                .unwrap();
            let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
            for (dst, src) in nf_path.iter_mut().zip(ni.merkle_proof.iter()) {
                *dst = *src;
            }
            (utxo_path, ni, nf_path)
        };

        let sol_blinding = deposit_blinding(&tree.to_bytes(), 0).unwrap();
        let sol_nf = nf_key
            .nullifier(&sol_event.utxo_hash, &sol_blinding)
            .unwrap();
        let (sol_utxo_path, sol_ni, sol_nf_path) = build_paths(0, &sol_nf);
        let recipient = Keypair::new_from_array([5; 32]).pubkey();
        test.airdrop(&recipient, 1_000_000).unwrap();
        let sol_pw_ix = PublicWithdraw {
            payer: depositor.pubkey(),
            owner: depositor.pubkey(),
            tree,
            nullifier: sol_nf,
            settlement: PublicWithdrawSettlement::Sol { recipient },
            data: PublicWithdrawIxData {
                asset: PublicWithdrawAsset::Sol,
                amount: 2_000_000,
                data_hash: [0u8; 32],
                blinding: sol_blinding,
                nullifier_secret: nf_secret,
                utxo_leaf_index: 0,
                utxo_tree_root_index: utxo_root_index,
                utxo_path: sol_utxo_path,
                nullifier_low_value: sol_ni.leaf_lower_range_value,
                nullifier_next_value: sol_ni.leaf_higher_range_value,
                nullifier_low_path_index: sol_ni.leaf_index as u64,
                nullifier_tree_root_index: 0,
                nullifier_low_path: sol_nf_path,
            },
        }
        .instruction();
        test.create_and_send_transaction_with_budget(
            &[sol_pw_ix],
            &depositor.pubkey(),
            &[&depositor],
            ComputeBudgetConfig::new(200_000),
        )
        .expect("public_withdraw SOL");
        assert_last_under(&test, "public_withdraw SOL", PUBLIC_WITHDRAW_SOL_CU_CEILING);

        let spl_blinding = deposit_blinding(&tree.to_bytes(), 1).unwrap();
        let spl_nf = nf_key
            .nullifier(&spl_event.utxo_hash, &spl_blinding)
            .unwrap();
        let (spl_utxo_path, spl_ni, spl_nf_path) = build_paths(1, &spl_nf);
        let (_, spl_bump) = pda::spl_interface_with_bump(&mint);
        let spl_pw_ix = PublicWithdraw {
            payer: depositor.pubkey(),
            owner: depositor.pubkey(),
            tree,
            nullifier: spl_nf,
            settlement: PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
                mint,
                recipient_token_account: user_token,
                token_program: SprProgramTest::token_program_id(),
            }),
            data: PublicWithdrawIxData {
                asset: PublicWithdrawAsset::Spl {
                    spl_interface_bump: spl_bump,
                },
                amount: 1_000,
                data_hash: [0u8; 32],
                blinding: spl_blinding,
                nullifier_secret: nf_secret,
                utxo_leaf_index: 1,
                utxo_tree_root_index: utxo_root_index,
                utxo_path: spl_utxo_path,
                nullifier_low_value: spl_ni.leaf_lower_range_value,
                nullifier_next_value: spl_ni.leaf_higher_range_value,
                nullifier_low_path_index: spl_ni.leaf_index as u64,
                nullifier_tree_root_index: 0,
                nullifier_low_path: spl_nf_path,
            },
        }
        .instruction();
        test.create_and_send_transaction_with_budget(
            &[spl_pw_ix],
            &depositor.pubkey(),
            &[&depositor],
            ComputeBudgetConfig::new(200_000),
        )
        .expect("public_withdraw SPL");
        assert_last_under(&test, "public_withdraw SPL", PUBLIC_WITHDRAW_SPL_CU_CEILING);
    }

    test.load_ring_test_program()
        .expect("load ring test program");
    let ring_config = test
        .create_ring_config(&authority, &authority.pubkey())
        .expect("create ring config");
    assert_last_under(&test, "create ring config", CREATE_RING_CONFIG_CU_CEILING);
    // The ring owns only `paused`; governance owns activation and the
    // authority-transact rail, so the rail toggle is a separate instruction.
    test.update_ring_config(&authority, &ring_config, false)
        .expect("update ring config");
    assert_last_under(&test, "update ring config", UPDATE_RING_CONFIG_CU_CEILING);
    test.set_ring_activation(&authority, &ring_config, true, false)
        .expect("deactivate the authority rail");
    assert_last_under(&test, "set ring activation", SET_RING_ACTIVATION_CU_CEILING);
    test.set_ring_activation(&authority, &ring_config, true, true)
        .expect("re-enable the authority rail");

    let ring_data = test.ring_sol_shield_data(1_000_000, [5; 32], [6; 32]);
    test.ring_deposit(&tree, &depositor, &ring_data)
        .expect("ring deposit SOL");
    assert_last_under(&test, "ring deposit SOL", RING_DEPOSIT_SOL_CU_CEILING);

    let next_ring_owner = Keypair::new_from_array([4; 32]);
    test.update_ring_config_owner(&authority, &ring_config, &next_ring_owner)
        .expect("rotate ring config owner");
    assert_last_under(
        &test,
        "update ring config owner",
        UPDATE_RING_CONFIG_OWNER_CU_CEILING,
    );
}

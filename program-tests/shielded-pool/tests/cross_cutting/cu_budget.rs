use shielded_pool_tests::support::public_withdraw::{self, Deposited, Trees};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_interface::instruction::UpdateProtocolConfigData;
use spr_program::instruction::{
    PublicWithdraw, PublicWithdrawSettlement, PublicWithdrawSplAccounts,
};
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

    // Withdraw both deposits without a proof.
    let mut trees = Trees::new();
    let sol_utxo = Deposited::record(
        &test,
        &tree,
        depositor.insecure_clone(),
        2_000_000,
        sol_event.utxo_hash,
        &mut trees,
    );
    let spl_utxo = Deposited::record(
        &test,
        &tree,
        depositor.insecure_clone(),
        1_000,
        spl_event.utxo_hash,
        &mut trees,
    );
    let recipient = Keypair::new_from_array([5; 32]).pubkey();
    test.airdrop(&recipient, 1_000_000).expect("fund recipient");
    let settlements = [
        (
            &sol_utxo,
            PublicWithdrawSettlement::Sol { recipient },
            "public_withdraw SOL",
            PUBLIC_WITHDRAW_SOL_CU_CEILING,
        ),
        (
            &spl_utxo,
            PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
                mint,
                recipient_token_account: user_token,
                token_program: SprProgramTest::token_program_id(),
            }),
            "public_withdraw SPL",
            PUBLIC_WITHDRAW_SPL_CU_CEILING,
        ),
    ];
    for (utxo, settlement, label, ceiling) in settlements {
        let instruction = PublicWithdraw {
            payer: depositor.pubkey(),
            owner: depositor.pubkey(),
            tree,
            nullifier: utxo.nullifier,
            settlement,
            inputs: utxo.inputs(&test, &tree, &trees),
        }
        .instruction();
        public_withdraw::send(&mut test, &depositor, &depositor, instruction).expect(label);
        assert_last_under(&test, label, ceiling);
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

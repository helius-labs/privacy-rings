use num_bigint::BigUint;
use shielded_pool_tests::support::{
    fixtures::{register_mint, spl_depositor, Pool},
    public_withdraw::{path, send, Deposited, Trees},
    transact::current_tree_roots,
};
use solana_instruction::AccountMeta;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::ComputeBudgetConfig;
use spr_event::{EventKind, SplTransfer};
use spr_event_parser::{event_kind_from_indexed, general_event_from_indexed};
use spr_hasher::{primitives::solana_owner_identity, Hasher, Poseidon};
use spr_interface::{
    instruction::{
        deposit_blinding, NullifierNonInclusionProof, PublicWithdrawInputs, PublicWithdrawUtxo,
        UtxoInclusionProof,
    },
    RING_AUTH_PDA_SEED,
};
use spr_keypair::ShieldedKeypair;
use spr_program::instruction::{
    PublicWithdraw, PublicWithdrawSettlement, PublicWithdrawSplAccounts,
};
use spr_program_test::{SprProgramTest, RING_TEST_PROGRAM_ID};
use spr_test_utils::nullifier_pda::{assert_nullifier_pda, nullifier_pda_rent};
use spr_tree::TreeAccount;

fn fee_per_tree(pool: &Pool) -> u64 {
    let mut data = pool.rpc.account_data(&pool.tree).expect("tree data");
    let tree = TreeAccount::from_bytes(&mut data, pool.tree.to_bytes()).expect("load tree");
    tree.fees().fee_per_tree
}

#[test]
fn sol_withdrawal_pays_the_recipient_and_charges_the_payer() {
    let mut pool = Pool::initialized();
    let mut trees = Trees::new();
    let amount = 750_000_000u64;
    let deposited = Deposited::sol(&mut pool, amount, &mut trees);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).expect("airdrop");
    let payer = pool.funded_signer(1_000_000_000);

    let recipient_before = pool.rpc.svm.get_balance(&recipient).unwrap();
    let tree_before = pool.rpc.svm.get_balance(&pool.tree).unwrap();
    let payer_before = pool.rpc.svm.get_balance(&payer.pubkey()).unwrap();
    let fee_per_tree = fee_per_tree(&pool);

    let instruction = deposited
        .withdraw(
            &pool,
            &trees,
            &payer,
            PublicWithdrawSettlement::Sol { recipient },
        )
        .instruction();
    let transaction =
        send(&mut pool.rpc, &payer, &deposited.owner, instruction).expect("SOL public_withdraw");

    assert_eq!(
        pool.rpc.svm.get_balance(&recipient).unwrap(),
        recipient_before + amount
    );
    // As in `transact`, the tree collects its fee and funds the nullifier PDA
    // from its working capital, so the PDA it counts as live is one it paid for.
    let pda_rent = nullifier_pda_rent(&pool.rpc).expect("pda rent");
    assert_eq!(
        pool.rpc.svm.get_balance(&pool.tree).unwrap(),
        tree_before + fee_per_tree - pda_rent
    );
    let payer_spent = payer_before - pool.rpc.svm.get_balance(&payer.pubkey()).unwrap();
    assert!(
        (fee_per_tree..fee_per_tree + pda_rent).contains(&payer_spent),
        "payer pays the tree fee and the transaction fee, not the PDA rent: {payer_spent}"
    );
    assert_nullifier_pda(&pool.rpc, &pool.tree, &deposited.nullifier, 1).expect("nullifier pda");

    assert_eq!(transaction.events.len(), 1);
    assert_eq!(
        event_kind_from_indexed(&transaction.events[0]),
        Some(EventKind::PublicWithdraw)
    );
    let event = general_event_from_indexed(&transaction.events[0]).expect("general event");
    assert_eq!(event.inputs.len(), 1);
    assert_eq!(event.inputs[0].nullifier, deposited.nullifier);
    assert_eq!(event.inputs[0].input_queue_seq, 1);
    assert!(event.outputs.is_empty());
    assert_eq!(
        event.spl_transfers,
        vec![SplTransfer {
            is_deposit: false,
            amount,
            asset: None,
        }]
    );
}

#[test]
fn spl_withdrawal_pays_the_recipient_token_account() {
    let mut pool = Pool::initialized();
    let mut trees = Trees::new();
    let (mint, _, _) = register_mint(&mut pool);
    let amount = 42_000u64;
    let (owner, depositor_token_account) = spl_depositor(&mut pool, mint, amount);
    let address = ShieldedKeypair::from_keypair(&owner)
        .expect("shielded keypair")
        .shielded_address()
        .expect("shielded address");
    let mut deposit =
        SprProgramTest::wallet_spl_shield_data(amount, &address, &mint, &depositor_token_account)
            .expect("spl shield data");
    deposit.memo = None;
    let deposit_event = pool
        .rpc
        .deposit(&pool.tree, &owner, &deposit)
        .expect("deposit SPL");
    let deposited = Deposited::record(
        &pool.rpc,
        &pool.tree,
        owner,
        amount,
        deposit_event.utxo_hash,
        &mut trees,
    );

    let recipient_token_account = pool
        .rpc
        .create_token_account(&mint, &Keypair::new().pubkey())
        .expect("recipient token account");
    let payer = pool.funded_signer(1_000_000_000);
    let instruction = deposited
        .withdraw(
            &pool,
            &trees,
            &payer,
            PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
                mint,
                recipient_token_account,
                token_program: SprProgramTest::token_program_id(),
            }),
        )
        .instruction();
    let transaction =
        send(&mut pool.rpc, &payer, &deposited.owner, instruction).expect("SPL public_withdraw");

    assert_eq!(
        pool.rpc
            .token_balance(&recipient_token_account)
            .expect("recipient balance"),
        amount
    );
    let event = general_event_from_indexed(&transaction.events[0]).expect("general event");
    assert_eq!(
        event.spl_transfers,
        vec![SplTransfer {
            is_deposit: false,
            amount,
            asset: Some(mint.to_bytes()),
        }]
    );
}

/// A program-derived owner has no nullifier key: its UTXO is spent with the
/// zero secret, and the PDA authorizes by signing the CPI into the pool.
#[test]
fn pda_owner_withdraws_through_cpi() {
    let mut pool = Pool::initialized();
    pool.rpc.load_ring_test_program().unwrap();
    let mut trees = Trees::new();

    let ring_program_id = Pubkey::new_from_array(RING_TEST_PROGRAM_ID);
    let (pda_owner, _) = Pubkey::find_program_address(&[RING_AUTH_PDA_SEED], &ring_program_id);
    let nullifier_secret = [0u8; 32];
    let nullifier_pk = Poseidon::hashv(&[&nullifier_secret]).unwrap();
    let owner_identity = solana_owner_identity(pda_owner.as_array()).unwrap();
    let owner_hash = Poseidon::hashv(&[&owner_identity, &nullifier_pk]).unwrap();

    let depositor = pool.funded_signer(2_000_000_000);
    let amount = 2_000_000u64;
    let mut deposit = SprProgramTest::sol_shield_data(amount, [7u8; 32]);
    deposit.owner = owner_hash;
    let deposit_event = pool
        .rpc
        .deposit(&pool.tree, &depositor, &deposit)
        .expect("deposit to PDA owner");
    let leaf_index = trees.append_utxo(&deposit_event.utxo_hash);
    let blinding = deposit_blinding(&pool.tree.to_bytes(), u64::from(leaf_index)).unwrap();
    let nullifier =
        Poseidon::hashv(&[&deposit_event.utxo_hash, &blinding, &nullifier_secret]).unwrap();

    let (utxo_tree_root_index, _, _) = current_tree_roots(&pool.rpc, &pool.tree);
    let utxo_proof = trees
        .state
        .get_proof_of_leaf(leaf_index as usize, true)
        .unwrap();
    let non_inclusion = trees
        .nullifier
        .get_non_inclusion_proof(&BigUint::from_bytes_be(&nullifier))
        .unwrap();

    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);

    let mut instruction = PublicWithdraw {
        payer: payer.pubkey(),
        owner: pda_owner,
        tree: pool.tree,
        nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        inputs: PublicWithdrawInputs {
            utxo: PublicWithdrawUtxo {
                amount,
                data_hash: [0u8; 32],
                blinding,
                nullifier_secret,
            },
            utxo_inclusion: UtxoInclusionProof {
                leaf_index,
                root_index: utxo_tree_root_index,
                path: path(&utxo_proof),
            },
            nullifier_non_inclusion: NullifierNonInclusionProof {
                low_value: non_inclusion.leaf_lower_range_value,
                next_value: non_inclusion.leaf_higher_range_value,
                low_leaf_index: non_inclusion.leaf_index as u64,
                root_index: 0,
                low_path: path(&non_inclusion.merkle_proof),
            },
        },
    }
    .instruction();
    // The ring test program forwards the instruction and signs for the PDA.
    instruction.program_id = ring_program_id;
    instruction.accounts[1] = AccountMeta::new_readonly(pda_owner, false);

    pool.rpc
        .create_and_send_transaction_with_budget(
            &[instruction],
            &payer.pubkey(),
            &[&payer],
            ComputeBudgetConfig::new(400_000),
        )
        .expect("PDA owner public_withdraw via CPI");

    assert_eq!(
        pool.rpc.svm.get_balance(&recipient).unwrap(),
        1_000_000 + amount
    );
}

use num_bigint::BigUint;
use shielded_pool_tests::support::{
    fixtures::{register_mint, spl_depositor, Pool},
    transact::current_tree_roots,
};
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::ComputeBudgetConfig;
use spr_event::{EventKind, SplTransfer};
use spr_event_parser::{event_kind_from_indexed, general_event_from_indexed};
use spr_hasher::{primitives::solana_owner_identity, Hasher, Poseidon};
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{
        deposit_blinding, CircuitId, PublicWithdrawAsset, PublicWithdrawIxData, TransactIxData,
        TransactProof, PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN, PUBLIC_WITHDRAW_UTXO_PATH_LEN,
    },
    pda,
    state::STATE_HEIGHT,
    NullifierPda, DUMMY_DOMAIN, NULLIFIER_PDA_SIZE, N_PUBLIC_SLOTS, RING_AUTH_PDA_SEED,
    SOL_ASSET_FIELD,
};
use spr_keypair::{ShieldedKeypair, ShieldedKeypairTrait};
use spr_merkle_tree::MerkleTree;
use spr_program::instruction::{
    PublicWithdraw, PublicWithdrawSettlement, PublicWithdrawSplAccounts, Transact,
};
use spr_program_test::{
    IndexedTransaction, ProgramTestError, Rejection, SprProgramTest, RING_TEST_PROGRAM_ID,
};
use spr_protocol_instructions::CloseNullifierPdas;
use spr_test_utils::{
    nullifier_pda::{assert_nullifier_pda, assert_nullifier_pdas_absent, nullifier_pda_rent},
    transact::{fe, inline_output, input_utxo, nullifier_tree, single_tree_context},
};
use spr_tree::TreeAccount;

struct DepositedFixture {
    owner: Keypair,
    shielded: ShieldedKeypair,
    tree_id: u16,
    leaf_index: u32,
    amount: u64,
    blinding: [u8; 32],
    nullifier_secret: [u8; 32],
    nullifier: [u8; 32],
}

fn nullifier_secret_32(key: &spr_keypair::NullifierKey) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&*key.secret());
    out
}

fn deposit_sol_for_owner(
    pool: &mut Pool,
    amount: u64,
    state_tree: &mut MerkleTree<Poseidon>,
) -> DepositedFixture {
    let owner = pool.funded_signer(5_000_000_000);
    let shielded = ShieldedKeypair::from_keypair(&owner).expect("shielded keypair");
    let address = shielded.shielded_address().expect("shielded address");
    let data = SprProgramTest::wallet_sol_shield_data(amount, &address).expect("shield data");
    let leaf_index = state_tree.rightmost_index as u32;
    let event = pool
        .rpc
        .deposit(&pool.tree, &owner, &data)
        .expect("deposit SOL");
    let blinding =
        deposit_blinding(&pool.tree.to_bytes(), u64::from(leaf_index)).expect("blinding");
    let nullifier_key = shielded.nullifier_key();
    let nullifier_secret = nullifier_secret_32(&nullifier_key);
    let mut tree_bytes = pool.rpc.account_data(&pool.tree).expect("tree data");
    let tree_id = TreeAccount::from_bytes(&mut tree_bytes, pool.tree.to_bytes())
        .expect("load tree")
        .tree_id();
    let utxo_hash = event.utxo_hash;
    state_tree.append(&utxo_hash).expect("append state leaf");
    let nullifier = nullifier_key
        .nullifier(&utxo_hash, &blinding)
        .expect("nullifier");
    DepositedFixture {
        owner,
        shielded,
        tree_id,
        leaf_index,
        amount,
        blinding,
        nullifier_secret,
        nullifier,
    }
}

fn build_withdraw_data(
    pool: &Pool,
    fixture: &DepositedFixture,
    state_tree: &MerkleTree<Poseidon>,
    nf_tree: &spr_merkle_tree::indexed::IndexedMerkleTree<Poseidon, usize>,
    asset: PublicWithdrawAsset,
) -> PublicWithdrawIxData {
    let (utxo_tree_root_index, utxo_root, nullifier_root) =
        current_tree_roots(&pool.rpc, &pool.tree);
    assert_eq!(state_tree.root(), utxo_root);
    assert_eq!(nf_tree.root(), nullifier_root);
    let mut tree_bytes = pool.rpc.account_data(&pool.tree).expect("tree data");
    let nf_root_index = {
        let mut on_chain =
            TreeAccount::from_bytes(&mut tree_bytes, pool.tree.to_bytes()).expect("tree");
        let nf = on_chain.nullifier_tree();
        let cap = nf.root_history.roots.len() as u64;
        let cursor = nf.root_history.current_index;
        ((cursor + cap - 1) % cap) as u16
    };

    let utxo_proof = state_tree
        .get_proof_of_leaf(fixture.leaf_index as usize, true)
        .expect("state proof");
    let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
    for (dst, src) in utxo_path.iter_mut().zip(utxo_proof.iter()) {
        *dst = *src;
    }

    let ni = nf_tree
        .get_non_inclusion_proof(&BigUint::from_bytes_be(&fixture.nullifier))
        .expect("non-inclusion proof");
    let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
    for (dst, src) in nf_path.iter_mut().zip(ni.merkle_proof.iter()) {
        *dst = *src;
    }

    PublicWithdrawIxData {
        asset,
        amount: fixture.amount,
        data_hash: [0u8; 32],
        blinding: fixture.blinding,
        nullifier_secret: fixture.nullifier_secret,
        utxo_leaf_index: fixture.leaf_index,
        utxo_tree_root_index,
        utxo_path,
        nullifier_low_value: ni.leaf_lower_range_value,
        nullifier_next_value: ni.leaf_higher_range_value,
        nullifier_low_path_index: ni.leaf_index as u64,
        nullifier_tree_root_index: nf_root_index,
        nullifier_low_path: nf_path,
    }
}

fn send_public_withdraw(
    pool: &mut Pool,
    payer: &Keypair,
    owner: &Keypair,
    ix: Instruction,
) -> Result<IndexedTransaction, ProgramTestError> {
    let mut signers: Vec<&dyn Signer> = vec![payer];
    if owner.pubkey() != payer.pubkey() {
        signers.push(owner);
    }
    pool.rpc.create_and_send_transaction_with_budget(
        &[ix],
        &payer.pubkey(),
        &signers,
        ComputeBudgetConfig::new(400_000),
    )
}

#[track_caller]
fn assert_custom_err(
    result: Result<IndexedTransaction, ProgramTestError>,
    expected: ShieldedPoolError,
) {
    Rejection::pool(expected).assert_litesvm(result.expect_err("expected public_withdraw failure"));
}

#[test]
fn public_withdraw_sol_and_spl_succeed_and_index_spent_nullifier() {
    let mut pool = Pool::initialized();
    let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
    let nf_tree = nullifier_tree().expect("nf tree");

    // 1. SOL deposit + public_withdraw
    let sol_amount = 750_000_000u64;
    let sol_fx = deposit_sol_for_owner(&mut pool, sol_amount, &mut state_tree);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).expect("airdrop");
    let payer = pool.funded_signer(1_000_000_000);

    let recipient_before = pool.rpc.svm.get_balance(&recipient).unwrap();
    let tree_before = pool.rpc.svm.get_balance(&pool.tree).unwrap();
    let payer_before = pool.rpc.svm.get_balance(&payer.pubkey()).unwrap();
    let fee_per_tree = {
        let mut data = pool.rpc.account_data(&pool.tree).unwrap();
        let fee = TreeAccount::from_bytes(&mut data, pool.tree.to_bytes())
            .unwrap()
            .fees()
            .fee_per_tree;
        fee
    };

    let sol_data = build_withdraw_data(
        &pool,
        &sol_fx,
        &state_tree,
        &nf_tree,
        PublicWithdrawAsset::Sol,
    );
    let sol_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: sol_fx.owner.pubkey(),
        tree: pool.tree,
        nullifier: sol_fx.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: sol_data,
    }
    .instruction();

    let sol_tx = send_public_withdraw(&mut pool, &payer, &sol_fx.owner, sol_ix)
        .expect("SOL public_withdraw");
    let trace = pool.rpc.last_transaction_trace().expect("trace");
    println!("public_withdraw SOL CU = {}", trace.compute_units_consumed);

    assert_eq!(
        pool.rpc.svm.get_balance(&recipient).unwrap(),
        recipient_before + sol_amount
    );
    // Tree gained fee_per_tree and was NOT debited for nullifier PDA rent.
    assert_eq!(
        pool.rpc.svm.get_balance(&pool.tree).unwrap(),
        tree_before + fee_per_tree
    );
    let pda_rent = nullifier_pda_rent(&pool.rpc).expect("pda rent");
    assert!(
        payer_before - pool.rpc.svm.get_balance(&payer.pubkey()).unwrap()
            >= fee_per_tree + pda_rent,
        "payer must fund both fee_per_tree and nullifier PDA rent"
    );
    assert_nullifier_pda(&pool.rpc, &pool.tree, &sol_fx.nullifier, 1).expect("nullifier pda");

    // Event emitted as EventKind::PublicWithdraw and reconstructed into GeneralEvent
    assert_eq!(sol_tx.events.len(), 1);
    assert_eq!(
        event_kind_from_indexed(&sol_tx.events[0]),
        Some(EventKind::PublicWithdraw)
    );
    let reconstructed = general_event_from_indexed(&sol_tx.events[0]).expect("GeneralEvent");
    assert_eq!(reconstructed.inputs.len(), 1);
    assert_eq!(reconstructed.inputs[0].nullifier, sol_fx.nullifier);
    assert_eq!(reconstructed.inputs[0].input_queue_seq, 1);
    assert!(reconstructed.outputs.is_empty());
    assert_eq!(
        reconstructed.spl_transfers,
        vec![SplTransfer {
            is_deposit: false,
            amount: sol_amount,
            asset: None,
        }]
    );

    // 2. SPL deposit + public_withdraw
    let (mint, _, _) = register_mint(&mut pool);
    let spl_amount = 42_000u64;
    let (spl_owner, depositor_ata) = spl_depositor(&mut pool, mint, spl_amount);
    let spl_shielded = ShieldedKeypair::from_keypair(&spl_owner).expect("shielded");
    let spl_addr = spl_shielded.shielded_address().expect("addr");
    let mut deposit_data =
        SprProgramTest::wallet_spl_shield_data(spl_amount, &spl_addr, &mint, &depositor_ata)
            .expect("spl shield data");
    deposit_data.memo = None;
    let spl_leaf_index = state_tree.rightmost_index as u32;
    let spl_event = pool
        .rpc
        .deposit(&pool.tree, &spl_owner, &deposit_data)
        .expect("deposit SPL");
    let spl_blinding =
        deposit_blinding(&pool.tree.to_bytes(), u64::from(spl_leaf_index)).expect("blinding");
    let spl_nf_key = spl_shielded.nullifier_key();
    let spl_utxo_hash = spl_event.utxo_hash;
    state_tree.append(&spl_utxo_hash).expect("append spl leaf");
    let spl_nullifier = spl_nf_key
        .nullifier(&spl_utxo_hash, &spl_blinding)
        .expect("spl nullifier");
    let spl_fx = DepositedFixture {
        owner: spl_owner,
        shielded: spl_shielded,
        tree_id: sol_fx.tree_id,
        leaf_index: spl_leaf_index,
        amount: spl_amount,
        blinding: spl_blinding,
        nullifier_secret: nullifier_secret_32(&spl_nf_key),
        nullifier: spl_nullifier,
    };

    let recipient_owner = Keypair::new().pubkey();
    let recipient_ata = pool
        .rpc
        .create_token_account(&mint, &recipient_owner)
        .expect("recipient ata");
    let (_, spl_bump) = pda::spl_interface_with_bump(&mint);
    let spl_data = build_withdraw_data(
        &pool,
        &spl_fx,
        &state_tree,
        &nf_tree,
        PublicWithdrawAsset::Spl {
            spl_interface_bump: spl_bump,
        },
    );
    let spl_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: spl_fx.owner.pubkey(),
        tree: pool.tree,
        nullifier: spl_fx.nullifier,
        settlement: PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
            mint,
            recipient_token_account: recipient_ata,
            token_program: SprProgramTest::token_program_id(),
        }),
        data: spl_data,
    }
    .instruction();

    let spl_tx = send_public_withdraw(&mut pool, &payer, &spl_fx.owner, spl_ix)
        .expect("SPL public_withdraw");
    let spl_trace = pool.rpc.last_transaction_trace().expect("trace");
    println!(
        "public_withdraw SPL CU = {}",
        spl_trace.compute_units_consumed
    );
    assert_eq!(
        pool.rpc
            .token_balance(&recipient_ata)
            .expect("recipient balance"),
        spl_amount
    );
    let spl_general = general_event_from_indexed(&spl_tx.events[0]).expect("spl general event");
    assert_eq!(
        spl_general.spl_transfers,
        vec![SplTransfer {
            is_deposit: false,
            amount: spl_amount,
            asset: Some(mint.to_bytes()),
        }]
    );
}

#[test]
fn public_withdraw_double_spend_all_directions() {
    let mut pool = Pool::initialized();
    let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
    let mut nf_tree = nullifier_tree().expect("nf tree");

    // Direction 1 & 2: public_withdraw twice, and public_withdraw then transact on same nullifier
    let fx1 = deposit_sol_for_owner(&mut pool, 2_000_000, &mut state_tree);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);
    let ix1 = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx1.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx1.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: build_withdraw_data(&pool, &fx1, &state_tree, &nf_tree, PublicWithdrawAsset::Sol),
    }
    .instruction();

    send_public_withdraw(&mut pool, &payer, &fx1.owner, ix1.clone()).expect("first withdraw");
    // 1. Second public_withdraw on same UTXO -> NullifierAlreadyQueued
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx1.owner, ix1),
        ShieldedPoolError::NullifierAlreadyQueued,
    );

    // 2. public_withdraw, then transact trying to spend the same nullifier -> NullifierAlreadyQueued
    let transact_same_nf = Transact {
        payer: payer.pubkey(),
        input_trees: vec![pool.tree],
        output_tree: pool.tree,
        owner_signers: vec![fx1.owner.pubkey()],
        interface_transfer_accounts: Vec::new(),
        data: TransactIxData {
            proof: TransactProof::zeroed(),
            expiry_unix_ts: u64::MAX,
            private_tx_hash: [0u8; 32],
            circuit: CircuitId::ConfidentialSigner(1, 2, N_PUBLIC_SLOTS as u8),
            tx_viewing_pk: [0u8; 33],
            salt: [0u8; 16],
            inputs: vec![input_utxo(fx1.nullifier)],
            interface_transfers: Vec::new(),
            data_hash: None,
            ring_data_hash: None,
            outputs: vec![inline_output(fe(11), fe(11)), inline_output(fe(12), fe(12))],
            messages: Vec::new(),
            tree_contexts: single_tree_context(0),
        },
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx1.owner, transact_same_nf),
        ShieldedPoolError::NullifierAlreadyQueued,
    );

    // Direction 3: transact leaves nullifier PDA open, then public_withdraw -> NullifierAlreadyQueued
    let fx2 = deposit_sol_for_owner(&mut pool, 2_000_000, &mut state_tree);
    let (nf_pda2, _) = pda::nullifier_pda(&pool.tree, &fx2.nullifier);
    let mut pda_data = vec![0u8; NULLIFIER_PDA_SIZE];
    NullifierPda {
        queue_index: 2,
        tree_id: fx2.tree_id,
    }
    .write_to(&mut pda_data)
    .unwrap();
    let rent = nullifier_pda_rent(&pool.rpc).expect("pda rent");
    pool.rpc
        .svm
        .set_account(
            nf_pda2,
            solana_account::Account {
                lamports: rent,
                data: pda_data,
                owner: spr_interface::PROGRAM_ID_PUBKEY,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    let ix2 = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx2.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx2.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: build_withdraw_data(&pool, &fx2, &state_tree, &nf_tree, PublicWithdrawAsset::Sol),
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx2.owner, ix2),
        ShieldedPoolError::NullifierAlreadyQueued,
    );

    // Direction 4: transact -> forester batch appends fx2.nullifier to nullifier tree
    // -> PDA closed via close_nullifier_pdas -> public_withdraw fails non-inclusion!
    let pre_batch_data =
        build_withdraw_data(&pool, &fx2, &state_tree, &nf_tree, PublicWithdrawAsset::Sol);
    nf_tree
        .append(&BigUint::from_bytes_be(&fx2.nullifier))
        .expect("append nullifier to indexed tree");
    let new_nf_root = nf_tree.root();
    {
        let mut tree_acc = pool.rpc.svm.get_account(&pool.tree).unwrap();
        {
            let mut on_chain =
                TreeAccount::from_bytes(&mut tree_acc.data, pool.tree.to_bytes()).unwrap();
            on_chain.record_nullifier_pdas_created(1);
            let nf = on_chain.nullifier_tree();
            nf.root_history.roots[0] = new_nf_root;
            nf.root_history.current_index = 1;
            nf.close_before_index = 10;
        }
        pool.rpc.svm.set_account(pool.tree, tree_acc).unwrap();
    }
    let close_ix = CloseNullifierPdas {
        authority: pool.authority.pubkey(),
        tree: pool.tree,
        reimbursement_recipient: payer.pubkey(),
        nullifiers: vec![fx2.nullifier],
    }
    .instruction();
    pool.rpc
        .create_and_send_transaction_with_budget(
            &[close_ix],
            &payer.pubkey(),
            &[&payer, &pool.authority],
            ComputeBudgetConfig::new(200_000),
        )
        .expect("close nullifier PDA");
    assert_nullifier_pdas_absent(&pool.rpc, &pool.tree, &[fx2.nullifier])
        .expect("nullifier pda absent");

    // 4a. Stale pre-batch non-inclusion proof fails against the updated nullifier root.
    let ix2_stale_proof = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx2.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx2.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: pre_batch_data.clone(),
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx2.owner, ix2_stale_proof),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );

    // 4b. Using fx2.nullifier's own real leaf (index 1) in the updated nullifier tree
    // fails strict ordering (low == nullifier).
    let mut own_leaf_data = pre_batch_data;
    own_leaf_data.nullifier_low_value = fx2.nullifier;
    own_leaf_data.nullifier_low_path_index = 1;
    let leaf1_proof = nf_tree.merkle_tree.get_proof_of_leaf(1, true).unwrap();
    for (dst, src) in own_leaf_data
        .nullifier_low_path
        .iter_mut()
        .zip(leaf1_proof.iter())
    {
        *dst = *src;
    }
    let ix2_own_leaf = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx2.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx2.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: own_leaf_data,
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx2.owner, ix2_own_leaf),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
}

#[test]
fn public_withdraw_rejects_bad_inputs_and_non_inclusion_edge_cases() {
    let mut pool = Pool::initialized();
    let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
    let nf_tree = nullifier_tree().expect("nf tree");

    let fx0 = deposit_sol_for_owner(&mut pool, 2_000_000, &mut state_tree);
    let fx1 = deposit_sol_for_owner(&mut pool, 3_000_000, &mut state_tree);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);
    let base = build_withdraw_data(&pool, &fx0, &state_tree, &nf_tree, PublicWithdrawAsset::Sol);

    let run =
        |pool: &mut Pool, owner: &Keypair, nullifier: [u8; 32], data: PublicWithdrawIxData| {
            let ix = PublicWithdraw {
                payer: payer.pubkey(),
                owner: owner.pubkey(),
                tree: pool.tree,
                nullifier,
                settlement: PublicWithdrawSettlement::Sol { recipient },
                data,
            }
            .instruction();
            send_public_withdraw(pool, &payer, owner, ix)
        };

    // Zero amount
    let mut d = base.clone();
    d.amount = 0;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::ZeroWithdrawAmount,
    );

    // Non-canonical blinding / secret / data_hash
    let mut d = base.clone();
    d.blinding = [0xFF; 32];
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NonCanonicalWithdrawField,
    );
    let mut d = base.clone();
    d.nullifier_secret = [0xFF; 32];
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NonCanonicalWithdrawField,
    );
    let mut d = base.clone();
    d.data_hash = [0xFF; 32];
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NonCanonicalWithdrawField,
    );

    // Wrong nullifier_secret -> derived utxo_hash does not match leaf in state tree
    let mut d = base.clone();
    d.nullifier_secret[31] ^= 1;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Wrong blinding -> inclusion fails
    let mut d = base.clone();
    d.blinding[31] ^= 1;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Wrong amount -> inclusion fails
    let mut d = base.clone();
    d.amount -= 1;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Wrong owner (fx1's owner signs for fx0's UTXO) -> inclusion fails
    assert_custom_err(
        run(&mut pool, &fx1.owner, fx0.nullifier, base.clone()),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Path of another leaf (fx1's path for fx0's UTXO) -> inclusion fails
    let fx1_data =
        build_withdraw_data(&pool, &fx1, &state_tree, &nf_tree, PublicWithdrawAsset::Sol);
    let mut d = base.clone();
    d.utxo_path = fx1_data.utxo_path;
    d.utxo_leaf_index = fx1.leaf_index;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Wrong asset (try withdrawing SOL UTXO as SPL) -> inclusion fails
    let (mint, _, _) = register_mint(&mut pool);
    let recipient_ata = pool.rpc.create_token_account(&mint, &recipient).unwrap();
    let (_, spl_bump) = pda::spl_interface_with_bump(&mint);
    let mut wrong_asset_data = base.clone();
    wrong_asset_data.asset = PublicWithdrawAsset::Spl {
        spl_interface_bump: spl_bump,
    };
    let wrong_asset_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx0.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx0.nullifier,
        settlement: PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
            mint,
            recipient_token_account: recipient_ata,
            token_program: SprProgramTest::token_program_id(),
        }),
        data: wrong_asset_data,
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx0.owner, wrong_asset_ix),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Stale / out-of-range UTXO root index and nullifier root index
    let mut d = base.clone();
    d.utxo_tree_root_index = 499;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::StaleNullifierRoot,
    );
    let mut d = base.clone();
    d.nullifier_tree_root_index = 99;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::StaleNullifierRoot,
    );

    // Non-inclusion edge cases:
    // 1. nullifier == low_value
    let mut d = base.clone();
    d.nullifier_low_value = fx0.nullifier;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
    // 2. nullifier == next_value
    let mut d = base.clone();
    d.nullifier_next_value = fx0.nullifier;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
    // 3. outside bracket (low > next)
    let mut d = base.clone();
    d.nullifier_low_value = base.nullifier_next_value;
    d.nullifier_next_value = base.nullifier_low_value;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
    // 4. low leaf not in tree (tampered low path)
    let mut d = base.clone();
    d.nullifier_low_path[0][31] ^= 1;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
    // 5. low_path_index >= 2^40
    let mut d = base.clone();
    d.nullifier_low_path_index = 1u64 << 40;
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, d),
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );

    // Ring UTXO cannot be withdrawn via public_withdraw
    pool.rpc.load_ring_test_program().unwrap();
    let ring_config = pool
        .rpc
        .create_ring_config(&pool.authority, &pool.authority.pubkey())
        .unwrap();
    pool.rpc
        .set_ring_activation(&pool.authority, &ring_config, true, true)
        .unwrap();
    let ring_owner = pool.funded_signer(2_000_000_000);
    let ring_shielded = ShieldedKeypair::from_keypair(&ring_owner).unwrap();
    let ring_nf_pk = ring_shielded.nullifier_key().pubkey().unwrap();
    let ring_owner_hash = spr_keypair::hash::owner_hash(
        &spr_keypair::PublicKey::from_ed25519(&ring_owner.pubkey().to_bytes()),
        &ring_nf_pk,
    )
    .unwrap();
    let ring_blinding = [0x22u8; 32];
    let ring_owner_utxo_hash =
        Poseidon::hashv(&[&ring_owner_hash, &ring_blinding]).expect("owner_utxo_hash");
    let ring_data = pool
        .rpc
        .ring_sol_shield_data(300_000, [9; 32], ring_owner_utxo_hash);
    let ring_leaf_idx = state_tree.rightmost_index as u32;
    let ring_event = pool
        .rpc
        .ring_deposit(&pool.tree, &ring_owner, &ring_data)
        .expect("ring deposit");
    state_tree
        .append(&ring_event.utxo_hash)
        .expect("append ring leaf");
    let ring_nullifier = ring_shielded
        .nullifier_key()
        .nullifier(&ring_event.utxo_hash, &ring_blinding)
        .unwrap();
    let ring_fx = DepositedFixture {
        owner: ring_owner,
        shielded: ring_shielded,
        tree_id: fx0.tree_id,
        leaf_index: ring_leaf_idx,
        amount: 300_000,
        blinding: ring_blinding,
        nullifier_secret: [0u8; 32],
        nullifier: ring_nullifier,
    };
    let mut ring_withdraw_data = build_withdraw_data(
        &pool,
        &ring_fx,
        &state_tree,
        &nf_tree,
        PublicWithdrawAsset::Sol,
    );
    ring_withdraw_data.nullifier_secret = nullifier_secret_32(&ring_fx.shielded.nullifier_key());
    assert_custom_err(
        run(
            &mut pool,
            &ring_fx.owner,
            ring_fx.nullifier,
            ring_withdraw_data,
        ),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Dummy domain leaf inserted directly into state tree cannot be withdrawn via public_withdraw
    let dummy_owner = pool.funded_signer(1_000_000_000);
    let dummy_shielded = ShieldedKeypair::from_keypair(&dummy_owner).unwrap();
    let dummy_nf_secret = nullifier_secret_32(&dummy_shielded.nullifier_key());
    let dummy_nf_pk = Poseidon::hashv(&[&dummy_nf_secret]).unwrap();
    let dummy_owner_id = solana_owner_identity(dummy_owner.pubkey().as_array()).unwrap();
    let dummy_owner_hash = Poseidon::hashv(&[&dummy_owner_id, &dummy_nf_pk]).unwrap();
    let dummy_blinding = [0x13u8; 32];
    let dummy_owner_utxo = Poseidon::hashv(&[&dummy_owner_hash, &dummy_blinding]).unwrap();
    let mut domain_field = [0u8; 32];
    domain_field[30..].copy_from_slice(&DUMMY_DOMAIN.to_be_bytes());
    let mut amount_field = [0u8; 32];
    amount_field[24..].copy_from_slice(&100_000u64.to_be_bytes());
    let mut tree_id_field = [0u8; 32];
    tree_id_field[30..].copy_from_slice(&fx0.tree_id.to_be_bytes());
    let dummy_leaf = Poseidon::hashv(&[
        &domain_field,
        &tree_id_field,
        &SOL_ASSET_FIELD,
        &amount_field,
        &[0u8; 32],
        &Poseidon::zero_bytes()[1],
        &dummy_owner_utxo,
    ])
    .unwrap();
    let dummy_leaf_idx = state_tree.rightmost_index as u32;
    state_tree.append(&dummy_leaf).unwrap();
    {
        let mut tree_acc = pool.rpc.svm.get_account(&pool.tree).unwrap();
        {
            let mut on_chain =
                TreeAccount::from_bytes(&mut tree_acc.data, pool.tree.to_bytes()).unwrap();
            let next_slot = on_chain.utxo_tree().last_update_slot + 1;
            on_chain.utxo_tree().append(dummy_leaf, next_slot).unwrap();
        }
        pool.rpc.svm.set_account(pool.tree, tree_acc).unwrap();
    }
    let dummy_nf = Poseidon::hashv(&[&dummy_leaf, &dummy_blinding, &dummy_nf_secret]).unwrap();
    let dummy_fx = DepositedFixture {
        owner: dummy_owner,
        shielded: dummy_shielded,
        tree_id: fx0.tree_id,
        leaf_index: dummy_leaf_idx,
        amount: 100_000,
        blinding: dummy_blinding,
        nullifier_secret: dummy_nf_secret,
        nullifier: dummy_nf,
    };
    let dummy_data = build_withdraw_data(
        &pool,
        &dummy_fx,
        &state_tree,
        &nf_tree,
        PublicWithdrawAsset::Sol,
    );
    assert_custom_err(
        run(&mut pool, &dummy_fx.owner, dummy_fx.nullifier, dummy_data),
        ShieldedPoolError::UtxoInclusionVerificationFailed,
    );

    // Self-settlement aliasing (recipient == sol_interface or recipient_ata == spl_interface)
    // is rejected so a caller cannot accidentally burn the withdrawn UTXO.
    let self_sol_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx0.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx0.nullifier,
        settlement: PublicWithdrawSettlement::Sol {
            recipient: spr_interface::SOL_INTERFACE_PUBKEY,
        },
        data: base.clone(),
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx0.owner, self_sol_ix),
        ShieldedPoolError::InvalidSettlementAccounts,
    );
    let (spl_interface_pda, _) = pda::spl_interface_with_bump(&mint);
    let self_spl_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx0.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx0.nullifier,
        settlement: PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
            mint,
            recipient_token_account: spl_interface_pda,
            token_program: SprProgramTest::token_program_id(),
        }),
        data: base.clone(),
    }
    .instruction();
    assert_custom_err(
        send_public_withdraw(&mut pool, &payer, &fx0.owner, self_spl_ix),
        ShieldedPoolError::InvalidSettlementAccounts,
    );

    // Paused tree -> TreePaused
    pool.rpc
        .pause_tree(&pool.authority, &pool.tree, true)
        .expect("pause tree");
    let valid_data =
        build_withdraw_data(&pool, &fx0, &state_tree, &nf_tree, PublicWithdrawAsset::Sol);
    assert_custom_err(
        run(&mut pool, &fx0.owner, fx0.nullifier, valid_data),
        ShieldedPoolError::TreePaused,
    );
}

#[test]
fn public_withdraw_succeeds_when_forester_stopped_and_tree_has_zero_spare_lamports() {
    let mut pool = Pool::initialized();
    let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
    let nf_tree = nullifier_tree().expect("nf tree");

    let fx = deposit_sol_for_owner(&mut pool, 2_000_000, &mut state_tree);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);

    // Strip the tree down to exact rent_minimum + fee_balance (zero spare lamports).
    let mut tree_acc = pool.rpc.svm.get_account(&pool.tree).unwrap();
    let rent_min = pool
        .rpc
        .svm
        .minimum_balance_for_rent_exemption(tree_acc.data.len());
    let fee_balance = TreeAccount::from_bytes(&mut tree_acc.data, pool.tree.to_bytes())
        .unwrap()
        .fee_balance();
    tree_acc.lamports = rent_min + fee_balance;
    pool.rpc.svm.set_account(pool.tree, tree_acc).unwrap();

    let ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: fx.owner.pubkey(),
        tree: pool.tree,
        nullifier: fx.nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: build_withdraw_data(&pool, &fx, &state_tree, &nf_tree, PublicWithdrawAsset::Sol),
    }
    .instruction();

    send_public_withdraw(&mut pool, &payer, &fx.owner, ix)
        .expect("public_withdraw must succeed when tree has zero spare lamports");
    assert_eq!(pool.rpc.svm.get_balance(&recipient).unwrap(), 3_000_000);
}

#[test]
fn public_withdraw_pda_owner_through_cpi() {
    let mut pool = Pool::initialized();
    pool.rpc.load_ring_test_program().unwrap();
    let mut state_tree = MerkleTree::<Poseidon>::new(STATE_HEIGHT, 0);
    let nf_tree = nullifier_tree().expect("nf tree");

    // Derive ring_test_program's ring_auth PDA and construct a PdaOwner UTXO (nullifier_secret = 0).
    let ring_program_id = Pubkey::new_from_array(RING_TEST_PROGRAM_ID);
    let (pda_owner, _) = Pubkey::find_program_address(&[RING_AUTH_PDA_SEED], &ring_program_id);
    let nullifier_secret = [0u8; 32];
    let nullifier_pk = Poseidon::hashv(&[&nullifier_secret]).unwrap();
    let owner_id = solana_owner_identity(pda_owner.as_array()).unwrap();
    let owner_hash = Poseidon::hashv(&[&owner_id, &nullifier_pk]).unwrap();

    let depositor = pool.funded_signer(2_000_000_000);
    let amount = 2_000_000u64;
    let mut deposit_data = SprProgramTest::sol_shield_data(amount, [7u8; 32]);
    deposit_data.owner = owner_hash;
    let leaf_index = state_tree.rightmost_index as u32;
    let event = pool
        .rpc
        .deposit(&pool.tree, &depositor, &deposit_data)
        .expect("deposit to PDA owner");
    let blinding = deposit_blinding(&pool.tree.to_bytes(), u64::from(leaf_index)).unwrap();
    state_tree.append(&event.utxo_hash).unwrap();
    let nullifier = Poseidon::hashv(&[&event.utxo_hash, &blinding, &nullifier_secret]).unwrap();

    let (utxo_root_index, _, _) = current_tree_roots(&pool.rpc, &pool.tree);
    let utxo_proof = state_tree
        .get_proof_of_leaf(leaf_index as usize, true)
        .unwrap();
    let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
    for (dst, src) in utxo_path.iter_mut().zip(utxo_proof.iter()) {
        *dst = *src;
    }
    let ni = nf_tree
        .get_non_inclusion_proof(&BigUint::from_bytes_be(&nullifier))
        .unwrap();
    let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
    for (dst, src) in nf_path.iter_mut().zip(ni.merkle_proof.iter()) {
        *dst = *src;
    }

    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);

    let mut cpi_ix = PublicWithdraw {
        payer: payer.pubkey(),
        owner: pda_owner,
        tree: pool.tree,
        nullifier,
        settlement: PublicWithdrawSettlement::Sol { recipient },
        data: PublicWithdrawIxData {
            asset: PublicWithdrawAsset::Sol,
            amount,
            data_hash: [0u8; 32],
            blinding,
            nullifier_secret,
            utxo_leaf_index: leaf_index,
            utxo_tree_root_index: utxo_root_index,
            utxo_path,
            nullifier_low_value: ni.leaf_lower_range_value,
            nullifier_next_value: ni.leaf_higher_range_value,
            nullifier_low_path_index: ni.leaf_index as u64,
            nullifier_tree_root_index: 0,
            nullifier_low_path: nf_path,
        },
    }
    .instruction();
    cpi_ix.program_id = ring_program_id;
    cpi_ix.accounts[1] = AccountMeta::new_readonly(pda_owner, false);

    pool.rpc
        .create_and_send_transaction_with_budget(
            &[cpi_ix],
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

#[test]
fn differential_cases_match_transfer_confidential_1x2_circuit() {
    use shielded_pool_program::testing::{verify_public_withdraw_native, PublicWithdrawCheck};

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DiffCase {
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

    let decode32 = |s: &str| -> [u8; 32] {
        hex::decode(s)
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    };

    let raw = include_str!("../../../test-vectors/public_withdraw_differential.json");
    let cases: Vec<DiffCase> = serde_json::from_str(raw).expect("parse differential vectors");
    assert_eq!(cases.len(), 21);

    for tc in &cases {
        let mut owner_pk = decode32(&tc.owner_pubkey);
        if tc.mutate_owner {
            owner_pk[0] ^= 1;
        }
        let mut tree_id_field = [0u8; 32];
        tree_id_field[30..].copy_from_slice(&tc.tree_id.to_be_bytes());
        let asset_field = decode32(&tc.asset_field);
        let data_hash = decode32(&tc.data_hash);
        let blinding = decode32(&tc.blinding);
        let nf_secret = decode32(&tc.nullifier_secret);
        let utxo_root = decode32(&tc.utxo_root);
        let nf_root = decode32(&tc.nullifier_root);
        let low = decode32(&tc.nullifier_low_value);
        let next = decode32(&tc.nullifier_next_value);
        let expected_nf = decode32(&tc.nullifier);

        let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
        for (dst, src) in utxo_path.iter_mut().zip(tc.utxo_path.iter()) {
            *dst = decode32(src);
        }
        let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
        for (dst, src) in nf_path.iter_mut().zip(tc.nullifier_low_path.iter()) {
            *dst = decode32(src);
        }

        // Calls the exact native verification function used by process_public_withdraw.
        let res = verify_public_withdraw_native(&PublicWithdrawCheck {
            owner: &owner_pk,
            tree_id: &tree_id_field,
            asset_field: &asset_field,
            amount: tc.amount,
            data_hash: &data_hash,
            blinding: &blinding,
            nullifier_secret: &nf_secret,
            utxo_leaf_index: tc.utxo_leaf_index,
            utxo_path: &utxo_path,
            utxo_root: &utxo_root,
            nullifier_low_value: &low,
            nullifier_next_value: &next,
            nullifier_low_path_index: tc.nullifier_low_path_index,
            nullifier_low_path: &nf_path,
            nullifier_root: &nf_root,
        });

        assert_eq!(
            res.is_ok(),
            tc.expect_accept,
            "differential mismatch on case '{}': circuit={}, native={res:?}",
            tc.name,
            tc.expect_accept
        );
        if let Ok(nf) = res {
            assert_eq!(nf, expected_nf, "case {}: nullifier mismatch", tc.name);
        }
    }

    // Also verify non-canonical field rejection directly on the shared verifier.
    let first = &cases[0];
    let owner_pk = decode32(&first.owner_pubkey);
    let asset_field = decode32(&first.asset_field);
    let utxo_root = decode32(&first.utxo_root);
    let nf_root = decode32(&first.nullifier_root);
    let low = decode32(&first.nullifier_low_value);
    let next = decode32(&first.nullifier_next_value);
    let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
    for (dst, src) in utxo_path.iter_mut().zip(first.utxo_path.iter()) {
        *dst = decode32(src);
    }
    let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
    for (dst, src) in nf_path.iter_mut().zip(first.nullifier_low_path.iter()) {
        *dst = decode32(src);
    }
    let non_canonical = [0xFFu8; 32];
    assert_eq!(
        verify_public_withdraw_native(&PublicWithdrawCheck {
            owner: &owner_pk,
            tree_id: &[0u8; 32],
            asset_field: &asset_field,
            amount: first.amount,
            data_hash: &non_canonical,
            blinding: &decode32(&first.blinding),
            nullifier_secret: &decode32(&first.nullifier_secret),
            utxo_leaf_index: first.utxo_leaf_index,
            utxo_path: &utxo_path,
            utxo_root: &utxo_root,
            nullifier_low_value: &low,
            nullifier_next_value: &next,
            nullifier_low_path_index: first.nullifier_low_path_index,
            nullifier_low_path: &nf_path,
            nullifier_root: &nf_root,
        }),
        Err(ShieldedPoolError::NonCanonicalWithdrawField.into())
    );
}

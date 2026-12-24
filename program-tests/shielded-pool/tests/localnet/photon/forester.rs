use super::*;

use std::{sync::mpsc, thread};

use ::forester::{
    close_nullifier_pdas::{plan_batches, ForesterSmartAccount, CLOSES_PER_TRANSACTION},
    config::ForesterConfig,
    run::{run as run_forester, run_until as run_forester_until, RunOptions},
    transaction::{
        compile_message as forester_compile_message, sign_transaction as forester_sign_transaction,
        ComputeBudgetConfig as ForesterComputeBudgetConfig,
    },
};
use solana_account::Account;
use solana_rpc_client_api::request::RpcRequest;
use spr_client::ClientError;
use spr_interface::{
    error::ShieldedPoolError,
    state::{
        default_tree_fees,
        discriminator::{PROTOCOL_CONFIG, TREE_ACCOUNT_DISCRIMINATOR},
    },
    NullifierPda,
};
use spr_program_test::Rejection;
use spr_smart_account_client::{
    create_smart_account_ix, program_config_pda, roles, settings_pda, treasury_pda, Permissions,
    SmartAccountSigner, PROGRAM_CONFIG_ACCOUNT_DISCRIMINATOR, SMART_ACCOUNT_PROGRAM_ID,
};
use spr_test_utils::nullifier_pda::{
    assert_nullifier_pda, assert_nullifier_pdas, assert_nullifier_pdas_absent,
    assert_tree_lamports_after_spend, nullifier_pda_rent, nullifier_queue_next_index,
    tree_close_before_index, tree_fees,
};
use spr_tree::UTXO_TREE_HEIGHT;

#[path = "forester/rolling_close.rs"]
mod rolling_close;

/// Plumbing smoke for `forester run --dry-run`: stand up the validator + Photon,
/// create a fresh pool tree, and confirm the forester binary reconstructs the
/// reference nullifier tree from Photon and matches the on-chain root — no
/// proving or submitting, so no prover is needed.
///
/// Uses the workspace Photon started by the localnet recipe and requires a
/// separately built forester binary (`cargo build -p forester`). It is
/// `#[ignore]`d because Cargo does not build another package's binary for this
/// test target, and is run explicitly:
///   cargo test -p shielded-pool-tests --features localnet --test localnet_photon \
///     forester_dry_run_reconstructs_from_photon -- --ignored --nocapture
#[test]
#[ignore]
fn forester_dry_run_reconstructs_from_photon() -> TestResult {
    restart_localnet();

    let rpc_url = spr_test_utils::localnet::localnet_rpc_url();
    let indexer_url = spr_test_utils::localnet::localnet_indexer_url();

    let program_id = Pubkey::new_from_array(SHIELDED_POOL_PROGRAM_ID);
    let mut rpc = SolanaRpc::new(rpc_url.clone());
    rpc.assert_executable(&program_id)?;

    let LocalnetPool {
        payer: _payer,
        authority: _authority,
        tree,
        tree_id: _tree_id,
    } = initialize_pool(&mut rpc)?;
    let tree_pubkey = tree;

    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let forester_bin = [
        manifest_dir.join("../../target/release/forester"),
        manifest_dir.join("../../target/debug/forester"),
    ]
    .into_iter()
    .find(|path| path.exists())
    .ok_or_else(|| anyhow!("forester binary not built; run `cargo build -p forester`"))?;

    // Photon indexes asynchronously (its Context needs at least one indexed
    // block), so retry the dry-run until it succeeds.
    let started = Instant::now();
    let stdout = loop {
        let output = std::process::Command::new(&forester_bin)
            .args(["run", "--dry-run", "--tree", &tree_pubkey.to_string()])
            .env("RPC_URL", &rpc_url)
            .env("PHOTON_URL", &indexer_url)
            .output()
            .map_err(|err| anyhow!("run forester {}: {err}", forester_bin.display()))?;
        if output.status.success() {
            break String::from_utf8_lossy(&output.stdout).into_owned();
        }
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if started.elapsed() >= INDEXER_TIMEOUT {
            return Err(anyhow!(
                "forester dry-run never succeeded; last error: {stderr}"
            ));
        }
        sleep(Duration::from_millis(500));
    };

    assert!(
        stdout.contains("matches on-chain"),
        "forester dry-run did not confirm root match:\n{stdout}"
    );

    let output = std::process::Command::new(&forester_bin)
        .args(["info", "--json", "--tree", &tree_pubkey.to_string()])
        .env("RPC_URL", &rpc_url)
        .output()
        .map_err(|err| anyhow!("run forester {}: {err}", forester_bin.display()))?;
    if !output.status.success() {
        return Err(anyhow!(
            "forester info --json failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let info: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        info.pointer("/nullifier_queue/ready_to_forest_zkp_batches"),
        Some(&serde_json::json!(0)),
        "fresh tree should have no ready nullifier zkp-batches"
    );
    assert!(
        info.pointer("/nullifier_queue/root")
            .and_then(serde_json::Value::as_str)
            .is_some(),
        "forester info JSON should include the nullifier root"
    );

    println!("forester dry-run plumbing smoke passed:\n{stdout}");
    Ok(())
}

#[test]
#[serial]
fn nullifier_test_forester_batches_queued_nullifiers_with_photon_indexer() -> TestResult {
    let mut env = phase_bootstrap()?;
    let queued_nullifiers = phase_queue_nullifiers(&mut env)?;
    phase_run_forester_batches(&mut env, &queued_nullifiers)?;
    phase_assert_forested_nullifiers(&env, &queued_nullifiers)?;
    phase_assert_nullifier_pda_cleanup(&mut env, &queued_nullifiers)?;
    phase_close_reclaimable_nullifier_pdas(&mut env, &queued_nullifiers)?;

    println!(
        "localnet Photon nullifier forester test passed via rpc={} indexer={}",
        env.rpc_url, env.indexer_url
    );
    Ok(())
}

/// Shared chain/indexer handles, signers, and the smart-account/vault set for
/// the forester batch test, set up once by [`phase_bootstrap`].
struct ForesterEnv {
    rpc_url: String,
    indexer_url: String,
    rpc: SolanaRpc,
    indexer: SprIndexer,
    payer: Keypair,
    forester_key: Keypair,
    accounts: smart_account::StandardAccounts,
    tree_pubkey: Pubkey,
    tree_address: Address,
    /// Raw id of [`Self::tree_pubkey`]; every commitment is hashed under it.
    tree_id: u16,
}

/// Restart the localnet, then stand up the smart-account vaults, the protocol
/// config, and a pool tree with a small localnet nullifier batch: the shared
/// harness bootstrap steps, with the suite's shrunken nullifier ZKP batch.
fn phase_bootstrap() -> TestResult<ForesterEnv> {
    let rpc_url = spr_test_utils::localnet::localnet_rpc_url();
    let indexer_url = spr_test_utils::localnet::localnet_indexer_url();

    let config = BootstrapConfig {
        label: "zolana-photon",
        extra_programs: Vec::new(),
        ring_activation_is_permissionless: false,
        fund_merge_vault: false,
    };
    let (mut rpc, indexer) = LocalnetHarness::<()>::start_stack(&config)?;
    let setup = LocalnetHarness::<()>::setup_protocol_accounts(&mut rpc, &config)?;
    let (tree_pubkey, tree_address, tree_id) =
        LocalnetHarness::<()>::create_tree(&mut rpc, &setup, Some(localnet_nullifier_params()))?;

    Ok(ForesterEnv {
        rpc_url,
        indexer_url,
        rpc,
        indexer,
        payer: setup.payer,
        forester_key: setup.forester_key,
        accounts: setup.accounts,
        tree_pubkey,
        tree_address,
        tree_id,
    })
}

/// Sender context plus the UTXO pool the queue loop drains and refills.
struct QueueContext {
    sender: ShieldedKeypair,
    payer_public_key: PublicKey,
    payer_nullifier_key: NullifierKey,
    payer_nullifier_pk: [u8; 32],
    payer_owner_field: [u8; 32],
    payer_address: Address,
    sender_address: ShieldedAddress,
    spendable_utxos: VecDeque<RealSpendUtxo>,
    queued_nullifiers: Vec<[u8; 32]>,
}

/// Fill the tree's nullifier queue: seed two spendable UTXOs, then run the
/// queue loop whose self-transfers each contribute two nullifiers. Returns
/// the nullifiers in queue order.
fn phase_queue_nullifiers(env: &mut ForesterEnv) -> TestResult<Vec<[u8; 32]>> {
    let zero = [0u8; 32];
    let sender = shielded_ed25519_from_solana(&env.payer)?;
    let payer_public_key = sender.signing_pubkey();
    let payer_nullifier_key = sender.nullifier_key.clone();
    let payer_nullifier_pk = payer_nullifier_key.pubkey()?;
    let payer_owner_field = sender.owner_hash()?;
    let payer_address = Address::new_from_array(env.payer.pubkey().to_bytes());
    let sender_address = sender.shielded_address()?;

    let queue_tx_count = LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT * LOCALNET_NULLIFIER_ZKP_BATCH_SIZE
        / LOCALNET_NULLIFIERS_PER_QUEUE_TX;
    let mut ctx = QueueContext {
        sender,
        payer_public_key,
        payer_nullifier_key,
        payer_nullifier_pk,
        payer_owner_field,
        payer_address,
        sender_address,
        spendable_utxos: VecDeque::new(),
        queued_nullifiers: Vec::with_capacity(
            (queue_tx_count * LOCALNET_NULLIFIERS_PER_QUEUE_TX) as usize,
        ),
    };

    for deposit_index in 0..2 {
        let shield_data = SprProgramTest::sol_shield_data(AMOUNT, ctx.payer_owner_field);
        let shield_view_tag = shield_data.view_tag;
        let shield_ix = Deposit {
            tree: env.tree_pubkey,
            depositor: env.payer.pubkey(),
            deposits: vec![shield_data],
        }
        .instruction()
        .map_err(|err| anyhow!("deposit instruction: {err}"))?;
        let sig = send_transaction(
            &mut env.rpc,
            &[shield_ix],
            &env.payer.pubkey(),
            &[&env.payer],
        )?;
        print_signature(&format!("seed_deposit_{deposit_index}"), &sig);

        let indexed_deposit = wait_for_indexed_utxo(&env.indexer, shield_view_tag, sig);
        // A proofless deposit publishes its blinding in the clear, so Photon's
        // indexed output contains it.
        let deposited = indexed_deposit
            .output_slot
            .proofless_output()
            .ok_or_else(|| anyhow!("indexed deposit output is not a proofless UTXO"))?;
        let utxo = Utxo {
            owner: ctx.payer_public_key,
            asset: Mint::SOL,
            amount: deposited.amount,
            blinding: deposited.blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        assert_eq!((utxo.asset.asset, utxo.amount), (SOL_MINT, AMOUNT));
        let spendable_utxo = RealSpendUtxo::new(
            utxo,
            &ctx.payer_nullifier_key,
            &ctx.payer_nullifier_pk,
            &zero,
            env.tree_id,
        )?;
        assert_eq!(
            indexed_deposit.output_slot.output_context.hash,
            spendable_utxo.hash
        );
        ctx.spendable_utxos.push_back(spendable_utxo);
    }

    for i in 0..queue_tx_count {
        queue_nullifiers_once(env, &mut ctx, i)?;
    }
    Ok(ctx.queued_nullifiers)
}

/// Queue one transaction's worth of nullifiers: pop two spendable UTXOs, gate
/// Photon's roots against the chain, then build, prove, send, and decrypt a
/// self-transfer whose change/recipient outputs refill the pool.
fn queue_nullifiers_once(env: &mut ForesterEnv, ctx: &mut QueueContext, i: u64) -> TestResult {
    let zero = [0u8; 32];
    let roots = latest_tree_roots(&env.rpc, &env.tree_pubkey)?;
    assert_eq!(
        roots.nullifier_root_index, 0,
        "nullifier root should remain unchanged until the forester batch"
    );

    let first_utxo = ctx
        .spendable_utxos
        .pop_front()
        .ok_or_else(|| anyhow!("missing first spendable UTXO for queue tx {i}"))?;
    let second_utxo = ctx
        .spendable_utxos
        .pop_front()
        .ok_or_else(|| anyhow!("missing second spendable UTXO for queue tx {i}"))?;
    ctx.queued_nullifiers.push(first_utxo.nullifier);
    ctx.queued_nullifiers.push(second_utxo.nullifier);

    let first_state_proof = wait_for_merkle_proof(&env.indexer, env.tree_address, first_utxo.hash);
    let second_state_proof =
        wait_for_merkle_proof(&env.indexer, env.tree_address, second_utxo.hash);
    let first_nullifier_proof =
        wait_for_non_inclusion_proof(&env.indexer, env.tree_address, first_utxo.nullifier);
    let second_nullifier_proof =
        wait_for_non_inclusion_proof(&env.indexer, env.tree_address, second_utxo.nullifier);
    assert_eq!(
        first_state_proof.root, roots.utxo_root,
        "Photon state root must match on-chain before queue tx {i}"
    );
    assert_eq!(
        second_state_proof.root, roots.utxo_root,
        "Photon state root must match on-chain before queue tx {i}"
    );
    assert_eq!(
        first_nullifier_proof.root, roots.nullifier_root,
        "Photon nullifier root must match on-chain before queue tx {i}"
    );
    assert_eq!(
        second_nullifier_proof.root, roots.nullifier_root,
        "Photon nullifier root must match on-chain before queue tx {i}"
    );

    let total_amount = first_utxo
        .utxo
        .amount
        .checked_add(second_utxo.utxo.amount)
        .ok_or_else(|| anyhow!("queue tx {i} amount overflow"))?;
    if total_amount <= TRANSFER_AMOUNT {
        return Err(anyhow!(
            "queue tx {i} total amount {total_amount} cannot fund transfer amount {TRANSFER_AMOUNT}"
        ));
    }

    let wait_tag = ctx.payer_public_key.confidential_view_tag()?;
    let notes = vec![
        spr_test_utils::utxo::wallet(
            first_utxo.utxo.clone(),
            &ctx.sender.nullifier_key,
            env.tree_id,
            first_state_proof.leaf_index,
            None,
            None,
        )?,
        spr_test_utils::utxo::wallet(
            second_utxo.utxo.clone(),
            &ctx.sender.nullifier_key,
            env.tree_id,
            second_state_proof.leaf_index,
            None,
            None,
        )?,
    ];
    let mut transfer =
        ConfidentialTransaction::new(notes, ctx.payer_address)?.with_output_tree_id(env.tree_id)?;
    transfer.transfer_sol(&ctx.sender_address, TRANSFER_AMOUNT)?;
    transfer.pad_utxos(Shape::IN2_OUT4, &ctx.sender_address)?;
    let proof_inputs = transfer.encrypt(&ctx.sender)?;
    let commitments = proof_inputs.input_utxo_hashes()?;
    assert_eq!(commitments.len(), 2);
    assert_eq!(
        commitments.first().expect("first commitment").nullifier,
        first_utxo.nullifier
    );
    assert_eq!(
        commitments.get(1).expect("second commitment").nullifier,
        second_utxo.nullifier
    );

    let first_nullifier = commitments
        .first()
        .ok_or_else(|| anyhow!("queue tx missing input commitment"))?
        .nullifier;
    // The payer owns the inputs, so it signs as their owner as well.
    let owner_signers = proof_inputs.owner_signer_pubkeys()?;
    // Both inputs are real (no dummy slots), so no dummy nullifier proofs.
    let mut assembled = spr_client::assemble(
        proof_inputs,
        &[
            SpendProof {
                state: first_state_proof,
                nullifier: first_nullifier_proof,
            },
            SpendProof {
                state: second_state_proof,
                nullifier: second_nullifier_proof,
            },
        ],
        &[],
    )?;
    let proof = assembled.prove(&ProverClient::local(), &ctx.sender)?;
    let ix_data = assembled.with_proof(proof);

    let tx_ix = Transact {
        payer: env.payer.pubkey(),
        input_trees: vec![env.tree_pubkey],
        output_tree: env.tree_pubkey,
        owner_signers,
        interface_transfer_accounts: Vec::new(),
        data: ix_data,
    }
    .instruction();
    let queue_next_before = nullifier_queue_next_index(&env.rpc, &env.tree_pubkey)?;
    let tree_before = fetch_tree_account(env)?;
    let sig = send_transaction(&mut env.rpc, &[tx_ix], &env.payer.pubkey(), &[&env.payer])?;
    print_signature(&format!("queue_nullifiers_{i}"), &sig);

    assert_nullifier_pda(
        &env.rpc,
        &env.tree_pubkey,
        &first_utxo.nullifier,
        queue_next_before,
    )?;
    assert_nullifier_pda(
        &env.rpc,
        &env.tree_pubkey,
        &second_utxo.nullifier,
        queue_next_before + 1,
    )?;
    assert_tree_lamports_after_spend(
        &env.rpc,
        &env.tree_pubkey,
        &tree_before,
        LOCALNET_NULLIFIERS_PER_QUEUE_TX,
    )?;

    let indexed = wait_for_indexed_transaction(&env.indexer, wait_tag, sig);
    assert_eq!(
        indexed.nullifiers,
        vec![first_utxo.nullifier, second_utxo.nullifier]
    );
    assert_eq!(indexed.nullifiers.len(), 2);
    assert_eq!(indexed.output_slots.len(), 4);
    assert!(!indexed.proofless);
    assert!(indexed.tx_viewing_pk.is_some());
    assert!(indexed.salt.is_some());
    assert!(
        !indexed
            .output_slots
            .first()
            .expect("first output slot")
            .payload
            .is_empty(),
        "SPL change slot should carry a payload"
    );
    assert!(
        !indexed
            .output_slots
            .get(1)
            .expect("second output slot")
            .payload
            .is_empty(),
        "SOL change output should carry an encrypted UTXO payload"
    );
    assert!(
        !indexed
            .output_slots
            .get(2)
            .expect("third output slot")
            .payload
            .is_empty(),
        "recipient output should carry an encrypted UTXO payload"
    );

    let tx_viewing_pk = indexed
        .tx_viewing_pk
        .ok_or_else(|| anyhow!("indexed queue tx missing tx_viewing_pk"))?;
    let salt = indexed
        .salt
        .ok_or_else(|| anyhow!("indexed queue tx missing salt"))?;

    // Every output slot carries its own ciphertext; the author re-derives the
    // transaction viewing key and decrypts the SOL change (slot 1) and the
    // recipient (slot 2) directly, reading each committed blinding back out.
    let tx_key = ctx
        .sender
        .viewing_key
        .get_transaction_viewing_key(&first_nullifier)?;
    if tx_key.pubkey() != tx_viewing_pk {
        return Err(anyhow!("sender did not author the indexed queue tx"));
    }
    let decode_output = |slot_index: usize| -> TestResult<ConfidentialOutputPlaintext> {
        let slot = indexed
            .output_slots
            .get(slot_index)
            .ok_or_else(|| anyhow!("indexed queue tx missing output slot {slot_index}"))?;
        let blob = match slot
            .output_data()
            .ok_or_else(|| anyhow!("output slot {slot_index} is not decodable output data"))?
        {
            OutputDataEncoding::Encrypted(blob)
            | OutputDataEncoding::VerifiablyEncrypted(blob)
            | OutputDataEncoding::Plaintext(blob) => blob,
        };
        let (_scheme, body) = blob
            .split_first()
            .ok_or_else(|| anyhow!("output slot {slot_index} missing scheme byte"))?;
        Ok(Confidential::decrypt_with_tx_key(
            &tx_key,
            body,
            salt,
            slot_index as u32,
        )?)
    };
    let change_plaintext = decode_output(1)?;
    let recipient_plaintext = decode_output(0)?;

    let change_utxo = Utxo {
        owner: ctx.payer_public_key,
        asset: Mint::SOL,
        amount: total_amount - TRANSFER_AMOUNT,
        blinding: change_plaintext.blinding,
        ring_program_id: None,
        data: Data::default(),
    };
    let recipient_utxo = Utxo {
        owner: ctx.payer_public_key,
        asset: Mint::SOL,
        amount: TRANSFER_AMOUNT,
        blinding: recipient_plaintext.blinding,
        ring_program_id: None,
        data: Data::default(),
    };
    let change_utxo = RealSpendUtxo::new(
        change_utxo,
        &ctx.payer_nullifier_key,
        &ctx.payer_nullifier_pk,
        &zero,
        env.tree_id,
    )?;
    let recipient_utxo = RealSpendUtxo::new(
        recipient_utxo,
        &ctx.payer_nullifier_key,
        &ctx.payer_nullifier_pk,
        &zero,
        env.tree_id,
    )?;
    assert_eq!(
        change_utxo.hash,
        indexed
            .output_slots
            .get(1)
            .expect("change output slot")
            .output_context
            .hash,
        "decrypted SOL change UTXO should match output commitment"
    );
    assert_eq!(
        recipient_utxo.hash,
        indexed
            .output_slots
            .first()
            .expect("recipient output slot")
            .output_context
            .hash,
        "decrypted recipient UTXO should match output commitment"
    );
    ctx.spendable_utxos.push_back(change_utxo);
    ctx.spendable_utxos.push_back(recipient_utxo);
    Ok(())
}

/// Drain the queued nullifiers through the forester (the `FORESTER_BIN` binary
/// when set, otherwise the in-test forester), asserting the nullifier root
/// advances once per zkp-batch and that Photon tracks each new root.
fn phase_run_forester_batches(env: &mut ForesterEnv, queued_nullifiers: &[[u8; 32]]) -> TestResult {
    let before_forester = latest_tree_roots(&env.rpc, &env.tree_pubkey)?;
    assert_eq!(
        before_forester.nullifier_root_index, 0,
        "queued nullifiers should not update the indexed tree root"
    );

    // Default path drives the in-test forester. Set `FORESTER_BIN` to drain via
    // the real `forester` binary instead (a full end-to-end drain through the
    // smart-account vault: photon RPC -> reconstruct -> prove -> execute_sync
    // submit).
    let (fees, fee_balance_before) = tree_fees(&env.rpc, &env.tree_pubkey)?;
    let expected_reimbursement =
        (LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT * fees.append_reimbursement).min(fee_balance_before);
    let member_before = fetch_member_lamports(env)?;
    if let Ok(forester_bin) = std::env::var("FORESTER_BIN") {
        let prover_url = std::env::var("ZOLANA_PROVER_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:3001".to_string());
        let payer_json = serde_json::to_string(&env.forester_key.to_bytes().to_vec())?;
        let max_batches = LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT.to_string();
        let status = std::process::Command::new(&forester_bin)
            .args([
                "run",
                "--tree",
                &env.tree_pubkey.to_string(),
                "--settings",
                &env.accounts.forester_settings.to_string(),
                "--account-index",
                "0",
                "--max-batches",
                &max_batches,
                "--watch",
                "--poll-secs",
                "1",
            ])
            .env("RPC_URL", &env.rpc_url)
            .env("PROVER_URL", &prover_url)
            .env("PHOTON_URL", &env.indexer_url)
            .env("PAYER", payer_json)
            .status()
            .map_err(|err| anyhow!("run forester binary {forester_bin}: {err}"))?;
        assert!(status.success(), "forester binary drain failed");

        let after_forester = latest_tree_roots(&env.rpc, &env.tree_pubkey)?;
        assert_eq!(
            u64::from(after_forester.nullifier_root_index),
            LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT,
            "forester binary should drain all queued zkp-batches"
        );
    } else {
        let mut forester = NullifierTestForester::default();
        let mut previous_forester_roots = before_forester;
        for batch_index in 0..LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT {
            let forester_sig = forester.run(
                &mut env.rpc,
                ForesterAuthority {
                    signer: &env.forester_key,
                    settings: env.accounts.forester_settings,
                    account_index: 0,
                    vault: env.accounts.forester_vault,
                },
                env.tree_pubkey,
                queued_nullifiers,
            )?;
            print_signature(
                &format!("batch_update_nullifier_tree_{batch_index}"),
                &forester_sig,
            );
            assert_transaction_compute_units(
                &env.rpc,
                &forester_sig,
                &format!("batch nullifier-tree update {batch_index}"),
                BATCH_NULLIFIER_TREE_CU_LIMIT,
            )?;

            let after_forester = latest_tree_roots(&env.rpc, &env.tree_pubkey)?;
            assert_ne!(
                after_forester.nullifier_root_index, previous_forester_roots.nullifier_root_index,
                "forester batch {batch_index} should advance the nullifier root"
            );

            let fresh_nullifier = fe(9_000 + batch_index);
            let fresh_proof = wait_for(
                format!("Photon nullifier root after batch {batch_index}"),
                || {
                    let response = env.indexer.get_non_inclusion_proofs(
                        env.tree_address,
                        vec![fresh_nullifier],
                        None,
                    )?;
                    Ok(response.proofs.into_iter().next().filter(|proof| {
                        proof.root == after_forester.nullifier_root
                            && proof.root_index == after_forester.nullifier_root_index
                    }))
                },
            )?;
            assert_eq!(fresh_proof.leaf, fresh_nullifier);
            previous_forester_roots = after_forester;
        }
        assert_eq!(
            u64::from(previous_forester_roots.nullifier_root_index),
            LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT,
            "all forester batches should advance the nullifier root"
        );
        assert_eq!(
            member_before + expected_reimbursement,
            fetch_member_lamports(env)? + LOCALNET_NULLIFIER_BATCH_UPDATE_COUNT * 5_000,
            "the member pays one signature per batch and receives the append reimbursement"
        );
    }
    let (fees_after, fee_balance_after) = tree_fees(&env.rpc, &env.tree_pubkey)?;
    assert_eq!(
        fees_after, fees,
        "draining leaves the fee schedule untouched"
    );
    assert_eq!(
        fee_balance_before,
        fee_balance_after + expected_reimbursement,
        "every applied batch is reimbursed from the fee balance"
    );
    Ok(())
}

fn fetch_member_lamports(env: &ForesterEnv) -> TestResult<u64> {
    let member = Address::new_from_array(env.forester_key.pubkey().to_bytes());
    Ok(env
        .rpc
        .get_account(member)?
        .ok_or_else(|| anyhow!("forester member account not found: {member}"))?
        .lamports)
}

fn fetch_tree_account(env: &ForesterEnv) -> TestResult<solana_account::Account> {
    env.rpc
        .get_account(env.tree_address)?
        .ok_or_else(|| anyhow!("tree account not found: {}", env.tree_pubkey))
}

/// Nullifier-PDA lifecycle after the drain. The localnet tree keeps the canonical
/// 100 ZKP batches per queue batch, so with Z = 10 one queue batch holds
/// B = 1000 nullifiers; this suite queues 40, batch 0 never fills, and no
/// batch becomes reclaimable: `close_before_index` must stay at zero, every nullifier PDA must
/// survive the drain, and the forester vault's `close_nullifier_pdas` must be rejected
/// with `NullifierPdaNotClosable` without moving lamports. The positive
/// close path (reclaimable batch, rent returned) is covered hermetically in
/// `tests/nullifier/nullifier PDAs.rs` with a `close_before_index` fixture.
fn phase_assert_nullifier_pda_cleanup(
    env: &mut ForesterEnv,
    queued_nullifiers: &[[u8; 32]],
) -> TestResult {
    let batch_size = localnet_nullifier_params().input_queue_batch_size;
    assert!(
        (queued_nullifiers.len() as u64) < batch_size,
        "queue batch 0 (B = {batch_size}) must stay in Fill for this phase's expectations"
    );
    assert_eq!(
        tree_close_before_index(&env.rpc, &env.tree_pubkey)?,
        0,
        "draining a partially filled batch makes nothing reclaimable"
    );
    assert_nullifier_pdas(&env.rpc, &env.tree_pubkey, queued_nullifiers)?;

    let forester = ForesterAuthority {
        signer: &env.forester_key,
        settings: env.accounts.forester_settings,
        account_index: 0,
        vault: env.accounts.forester_vault,
    };
    let close_plan = plan_batches(env.tree_pubkey, forester.smart_account(), queued_nullifiers)?;
    let sample_len = close_plan
        .first()
        .ok_or_else(|| anyhow!("no close-nullifier PDA batch planned"))?
        .nullifiers
        .len();
    let sample = queued_nullifiers
        .get(..sample_len)
        .ok_or_else(|| anyhow!("fewer queued nullifiers than one close chunk"))?;
    let tree_before = fetch_tree_account(env)?;
    let error = NullifierTestForester::default()
        .close_nullifier_pdas(&mut env.rpc, forester, env.tree_pubkey, sample)
        .expect_err("closing nullifier PDAs before the batch is reclaimable must be rejected");
    let client_error = error
        .downcast_ref::<ClientError>()
        .ok_or_else(|| anyhow!("expected a client error, got {error:#}"))?;
    Rejection::pool(ShieldedPoolError::NullifierPdaNotClosable).assert_client(client_error);
    assert_nullifier_pdas(&env.rpc, &env.tree_pubkey, sample)?;
    assert_eq!(
        fetch_tree_account(env)?.lamports,
        tree_before.lamports,
        "rejected close moves no lamports"
    );
    Ok(())
}

/// Positive end-to-end nullifier-PDA cleanup on real Surfpool + Photon + Squads:
/// - Part 1 advances `close_before_index` past the first 3 PDAs and runs
///   one-shot `forester::run::run`.
/// - Part 2 advances `close_before_index` past the remaining full 57-PDA batch
///   and runs `forester::run::run_until` in `--watch` mode against an
///   unreachable batch prover, verifying `run --watch` spawns the closer
///   thread, closes all 57 PDAs, returns rent, pays reimbursement, and updates
///   the single-writer Prometheus gauges.
fn phase_close_reclaimable_nullifier_pdas(
    env: &mut ForesterEnv,
    queued_nullifiers: &[[u8; 32]],
) -> TestResult {
    let full_batch = CLOSES_PER_TRANSACTION as usize;
    assert!(
        queued_nullifiers.len() > full_batch,
        "need more than one full {full_batch}-PDA batch to test both partial and full Squads closes"
    );
    let first_count = queued_nullifiers.len() - full_batch;
    let (first_slice, full_57_slice) = queued_nullifiers.split_at(first_count);
    assert_eq!(full_57_slice.len(), full_batch);
    let payer_json = serde_json::to_string(&env.forester_key.to_bytes().to_vec())?;
    let prover_url =
        std::env::var("ZOLANA_PROVER_URL").unwrap_or_else(|_| "http://127.0.0.1:3001".to_string());
    let pda_rent = nullifier_pda_rent(&env.rpc)?;

    // Part 1: unlock the leading 3 PDAs and close them via one-shot `forester run`.
    let first_close_before_index = 1 + u64::try_from(first_slice.len())?;
    set_tree_close_before_index_on_surfpool(env, first_close_before_index)?;
    assert_eq!(
        tree_close_before_index(&env.rpc, &env.tree_pubkey)?,
        first_close_before_index
    );

    let (fees, fee_balance_before) = tree_fees(&env.rpc, &env.tree_pubkey)?;
    let tree_before = fetch_tree_account(env)?;
    let member_before = fetch_member_lamports(env)?;
    let config = ForesterConfig::new(env.rpc_url.clone(), env.indexer_url.clone())
        .with_prover_url(prover_url)
        .with_payer(payer_json.clone());
    run_forester(
        &config,
        RunOptions {
            tree: env.tree_pubkey,
            settings: Some(env.accounts.forester_settings),
            account_index: 0,
            max_batches: None,
            watch: false,
            poll_secs: 1,
            dry_run: false,
            proof_concurrency: 1,
            client_proof_data: true,
            no_close_pdas: false,
        },
    )?;

    assert_nullifier_pdas_absent(&env.rpc, &env.tree_pubkey, first_slice)?;
    assert_nullifier_pdas(&env.rpc, &env.tree_pubkey, full_57_slice)?;
    let expected_first_reimb =
        (first_slice.len() as u64 * fees.close_reimbursement).min(fee_balance_before);
    let tree_after_first = fetch_tree_account(env)?;
    assert_eq!(
        live_nullifier_pdas_of(&tree_after_first, env.tree_pubkey)?,
        full_57_slice.len() as u64
    );
    assert_eq!(
        tree_after_first.lamports,
        tree_before.lamports + first_slice.len() as u64 * pda_rent - expected_first_reimb
    );
    assert_eq!(
        tree_fees(&env.rpc, &env.tree_pubkey)?.1,
        fee_balance_before - expected_first_reimb
    );
    assert_eq!(
        fetch_member_lamports(env)? + 5_000,
        member_before + expected_first_reimb
    );

    // Part 2: unlock the full 57-PDA batch and run `forester run --watch`
    // against an unreachable batch prover (simulating prover scale-to-zero),
    // verifying that `run --watch` spawns the closer thread, closes all 57 PDAs,
    // and refreshes the single-writer live/closable gauges.
    let second_close_before_index = 1 + u64::try_from(queued_nullifiers.len())?;
    set_tree_close_before_index_on_surfpool(env, second_close_before_index)?;
    assert_eq!(
        tree_close_before_index(&env.rpc, &env.tree_pubkey)?,
        second_close_before_index
    );

    let (_, fee_balance_before_second) = tree_fees(&env.rpc, &env.tree_pubkey)?;
    let tree_before_second = fetch_tree_account(env)?;
    let member_before_second = fetch_member_lamports(env)?;
    let prover_down_config = ForesterConfig::new(env.rpc_url.clone(), env.indexer_url.clone())
        .with_prover_url("http://127.0.0.1:1".to_string())
        .with_payer(payer_json);
    let tree_pubkey = env.tree_pubkey;
    let settings = env.accounts.forester_settings;
    let tree_label = env.tree_pubkey.to_string();
    let expected_live_zero = format!(
        "forester_live_nullifier_pdas{{tree_pubkey=\"{tree_label}\",tree_type=\"nullifier\"}} 0\n"
    );
    let expected_closable_zero = format!(
        "forester_closable_nullifier_pdas{{tree_pubkey=\"{tree_label}\",tree_type=\"nullifier\"}} 0\n"
    );

    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let handle = thread::spawn(move || {
        run_forester_until(
            &prover_down_config,
            RunOptions {
                tree: tree_pubkey,
                settings: Some(settings),
                account_index: 0,
                max_batches: None,
                watch: true,
                poll_secs: 1,
                dry_run: false,
                proof_concurrency: 1,
                client_proof_data: true,
                no_close_pdas: false,
            },
            &stop_rx,
        )
    });

    let deadline = Instant::now() + Duration::from_secs(60);
    let wait_result: TestResult = loop {
        let tree = fetch_tree_account(env)?;
        let metrics = ::forester::metrics::render();
        if live_nullifier_pdas_of(&tree, env.tree_pubkey)? == 0
            && metrics.contains(&expected_live_zero)
            && metrics.contains(&expected_closable_zero)
        {
            break Ok(());
        }
        if Instant::now() >= deadline {
            break Err(anyhow!(
                "timed out waiting for `forester run --watch` to close remaining 57 PDAs (live={}, metrics=\n{metrics})",
                live_nullifier_pdas_of(&tree, env.tree_pubkey)?
            ));
        }
        sleep(Duration::from_millis(250));
    };
    drop(stop_tx);
    let run_result = handle
        .join()
        .map_err(|_| anyhow!("watch forester thread panicked"))?;
    wait_result?;
    run_result?;

    assert_nullifier_pdas_absent(&env.rpc, &env.tree_pubkey, queued_nullifiers)?;
    let expected_second_reimb =
        (full_57_slice.len() as u64 * fees.close_reimbursement).min(fee_balance_before_second);
    let tree_after_second = fetch_tree_account(env)?;
    assert_eq!(
        live_nullifier_pdas_of(&tree_after_second, env.tree_pubkey)?,
        0
    );
    assert_eq!(
        tree_after_second.lamports,
        tree_before_second.lamports + full_57_slice.len() as u64 * pda_rent - expected_second_reimb
    );
    assert_eq!(
        tree_fees(&env.rpc, &env.tree_pubkey)?.1,
        fee_balance_before_second - expected_second_reimb
    );
    assert_eq!(
        fetch_member_lamports(env)? + 5_000,
        member_before_second + expected_second_reimb
    );

    let metrics = ::forester::metrics::render();
    let tree_label = env.tree_pubkey.to_string();
    assert!(
        metrics.contains(&format!(
            "forester_nullifier_pdas_closed_total{{tree_pubkey=\"{tree_label}\",tree_type=\"nullifier\"}} {}\n",
            queued_nullifiers.len()
        )),
        "expected {} closed nullifier PDAs in metrics:\n{metrics}",
        queued_nullifiers.len()
    );
    Ok(())
}

/// Regression test for full 57-PDA close execution through the real Squads
/// smart-account program: default 32 KiB heap hits a heap access violation
/// inside Squads CPI, while the forester's 64 KiB heap configuration closes
/// all 57 PDAs cleanly.
#[test]
fn full_57_pda_close_batch_executes_through_squads_in_litesvm() -> TestResult {
    let mut pt = SprProgramTest::new()?;
    let squads_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy/squads_smart_account_program.so");
    pt.svm
        .add_program_from_file(SMART_ACCOUNT_PROGRAM_ID, &squads_path)
        .map_err(|err| anyhow!("load Squads binary {}: {err}", squads_path.display()))?;

    let member_keypair = Keypair::new();
    let member = member_keypair.pubkey();
    pt.svm
        .airdrop(&member, 10_000_000_000)
        .map_err(|err| anyhow!("airdrop forester member: {err:?}"))?;

    let mut program_config_data = vec![0u8; 160];
    program_config_data[..8].copy_from_slice(&PROGRAM_CONFIG_ACCOUNT_DISCRIMINATOR);
    program_config_data[64..96].copy_from_slice(&treasury_pda().to_bytes());
    pt.svm
        .set_account(
            program_config_pda().0,
            Account {
                lamports: 10_000_000,
                data: program_config_data,
                owner: SMART_ACCOUNT_PROGRAM_ID,
                ..Account::default()
            },
        )
        .map_err(|err| anyhow!("seed Squads program config: {err:?}"))?;

    for seed in 1..=5u128 {
        let authority = if seed == 1 {
            None
        } else {
            Some(roles::Role::Protocol.vault_pda(0).0)
        };
        let create = create_smart_account_ix(
            &member,
            &treasury_pda(),
            seed,
            authority,
            &[SmartAccountSigner {
                key: member,
                permissions: Permissions::all(),
            }],
            1,
            0,
        );
        let msg = forester_compile_message(
            &member,
            &[create],
            pt.svm.latest_blockhash(),
            ForesterComputeBudgetConfig::for_instruction_count(1),
        )?;
        let tx = forester_sign_transaction(msg, &[&member_keypair])?;
        pt.svm
            .send_transaction(tx)
            .map_err(|err| anyhow!("create smart account seed {seed}: {err:?}"))?;
    }

    let forester = ForesterSmartAccount {
        settings: settings_pda(5).0,
        account_index: 0,
        member,
    };
    let pool = pda::shielded_pool_program_id();
    let tree = pda::tree(0);

    let mut config_data = vec![0u8; 166];
    config_data[0] = PROTOCOL_CONFIG;
    config_data[65..97].copy_from_slice(&forester.vault().to_bytes());
    pt.svm
        .set_account(
            pda::protocol_config(),
            Account {
                lamports: 10_000_000,
                data: config_data,
                owner: pool,
                ..Account::default()
            },
        )
        .map_err(|err| anyhow!("seed protocol config: {err:?}"))?;

    let mut tree_data = vec![0u8; TreeAccount::account_size()];
    {
        let mut parsed = TreeAccount::init(
            &mut tree_data,
            TREE_ACCOUNT_DISCRIMINATOR,
            UTXO_TREE_HEIGHT as u8,
            tree.to_bytes(),
            0,
            nullifier_tree_params(),
            default_tree_fees(),
        )
        .map_err(|err| anyhow!("init tree: {err:?}"))?;
        parsed.nullifier_tree().close_before_index = 499_901;
        parsed.record_nullifier_pdas_created(CLOSES_PER_TRANSACTION);
        parsed
            .credit_tree_fee()
            .map_err(|err| anyhow!("credit tree fee: {err:?}"))?;
    }
    pt.svm
        .set_account(
            tree,
            Account {
                lamports: 2_000_000_000_000,
                data: tree_data,
                owner: pool,
                ..Account::default()
            },
        )
        .map_err(|err| anyhow!("seed tree account: {err:?}"))?;

    let nullifiers: Vec<[u8; 32]> = (1..=CLOSES_PER_TRANSACTION)
        .map(|seq| {
            let mut nf = [0u8; 32];
            nf[24..].copy_from_slice(&seq.to_be_bytes());
            pt.svm
                .set_account(
                    pda::nullifier_pda(&tree, &nf).0,
                    Account {
                        lamports: 967_440,
                        data: NullifierPda {
                            queue_index: seq,
                            tree_id: 0,
                        }
                        .to_account_data()
                        .to_vec(),
                        owner: pool,
                        ..Account::default()
                    },
                )
                .expect("seed nullifier PDA");
            nf
        })
        .collect();

    let mut batches = plan_batches(tree, forester, &nullifiers)?;
    assert_eq!(batches.len(), 1);
    let batch = batches.remove(0);
    assert_eq!(batch.nullifiers.len(), CLOSES_PER_TRANSACTION as usize);

    // Negative control: without the 64 KiB heap request, Squads hits a heap
    // access violation on a full 57-PDA close batch.
    let mut default_heap_svm = pt.svm.clone();
    let default_msg = forester_compile_message(
        &member,
        &[batch.instruction()],
        default_heap_svm.latest_blockhash(),
        ForesterComputeBudgetConfig::for_instruction_count(1),
    )?;
    let default_tx = forester_sign_transaction(default_msg, &[&member_keypair])?;
    let default_err = default_heap_svm
        .send_transaction(default_tx)
        .expect_err("default 32 KiB heap must reproduce the Squads heap overflow for 57 PDAs");
    let heap_log = default_err
        .meta
        .logs
        .iter()
        .any(|line| line.contains("Access violation") && line.contains("heap region"));
    assert!(
        heap_log,
        "expected Squads heap access violation under default 32 KiB heap, got logs: {:?}",
        default_err.meta.logs
    );

    // Production path: `batch.compile_message` requests 64 KiB heap and closes
    // all 57 nullifier PDAs in one transaction.
    let close_msg = batch.compile_message(pt.svm.latest_blockhash())?;
    let close_tx = forester_sign_transaction(close_msg, &[&member_keypair])?;
    let meta = pt
        .svm
        .send_transaction(close_tx)
        .map_err(|err| anyhow!("57-PDA close failed with 64 KiB heap: {err:?}"))?;
    assert!(
        meta.compute_units_consumed < 200_000,
        "57-PDA close exceeded 200k CU budget: {}",
        meta.compute_units_consumed
    );
    for nf in &nullifiers {
        assert!(
            pt.svm
                .get_account(&pda::nullifier_pda(&tree, nf).0)
                .is_none(),
            "every nullifier PDA must be closed"
        );
    }
    let tree_after = pt
        .svm
        .get_account(&tree)
        .ok_or_else(|| anyhow!("tree account missing after close"))?;
    assert_eq!(live_nullifier_pdas_of(&tree_after, tree)?, 0);
    Ok(())
}

fn live_nullifier_pdas_of(account: &Account, tree: Pubkey) -> TestResult<u64> {
    let mut data = account.data.clone();
    let parsed = TreeAccount::from_bytes(&mut data, tree.to_bytes())
        .map_err(|err| anyhow!("parse tree account {tree}: {err:?}"))?;
    Ok(parsed.live_nullifier_pdas())
}

fn set_tree_close_before_index_on_surfpool(
    env: &ForesterEnv,
    close_before_index: u64,
) -> TestResult {
    let mut account = fetch_tree_account(env)?;
    {
        let mut parsed = TreeAccount::from_bytes(&mut account.data, env.tree_pubkey.to_bytes())
            .map_err(|err| anyhow!("parse tree account {}: {err:?}", env.tree_pubkey))?;
        parsed.nullifier_tree().close_before_index = close_before_index;
    }
    write_tree_account_on_surfpool(env, &account)
}

fn write_tree_account_on_surfpool(env: &ForesterEnv, account: &Account) -> TestResult {
    let params = serde_json::json!([
        env.tree_pubkey.to_string(),
        {
            "lamports": account.lamports,
            "data": hex::encode(&account.data),
            "owner": account.owner.to_string(),
            "executable": account.executable,
        }
    ]);
    let _: serde_json::Value = env
        .rpc
        .client()
        .send(
            RpcRequest::Custom {
                method: "surfnet_setAccount",
            },
            params,
        )
        .map_err(|err| anyhow!("surfnet_setAccount failed: {err}"))?;
    Ok(())
}

/// Confirm a sample of the queued nullifiers no longer has non-inclusion
/// proofs: they are spent and forested into the tree.
fn phase_assert_forested_nullifiers(
    env: &ForesterEnv,
    queued_nullifiers: &[[u8; 32]],
) -> TestResult {
    for nullifier_index in [0, queued_nullifiers.len() / 2, queued_nullifiers.len() - 1] {
        let nullifier = *queued_nullifiers
            .get(nullifier_index)
            .expect("sampled nullifier index is within the queued set");
        wait_for(
            format!("forested nullifier {nullifier_index} rejected"),
            || match env
                .indexer
                .get_non_inclusion_proofs(env.tree_address, vec![nullifier], None)
            {
                Ok(response) if response.proofs.is_empty() => Ok(Some(())),
                Ok(_) => Ok(None),
                Err(_) => Ok(Some(())),
            },
        )?;
    }
    Ok(())
}

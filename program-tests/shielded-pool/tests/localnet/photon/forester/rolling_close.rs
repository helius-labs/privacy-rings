//! `close_before_index` across a full root-history cycle: real spends, real
//! batch proofs, and the production forester.

use super::*;

use spr_client::{ComputeBudgetConfig, NonInclusionProof};
use spr_interface::instruction::deposit_blinding;
use spr_test_utils::{
    localnet::send_transaction_with_budget, test_validator_asserts::wait_for_non_inclusion_proofs,
};
use spr_tree::nullifier_tree::constants::NULLIFIER_TREE_ZKP_BATCHES;

const ZKP_BATCH_SIZE: u64 = LOCALNET_NULLIFIER_ZKP_BATCH_SIZE;
const ZKP_BATCHES: u64 = NULLIFIER_TREE_ZKP_BATCHES as u64;
const QUEUE_BATCH_SIZE: u64 = ZKP_BATCH_SIZE * ZKP_BATCHES;
/// One real input and 39 dummies, each with its own nullifier.
const SPEND_SHAPE: Shape = Shape::IN40_OUT2;
const SPEND_NULLIFIERS: u64 = 40;
/// Deposits that fit one transaction.
const DEPOSITS_PER_TRANSACTION: usize = 20;
const SPEND_BUDGET: ComputeBudgetConfig = ComputeBudgetConfig::new(1_400_000);

struct Spender {
    keypair: ShieldedKeypair,
    utxos: Vec<RealSpendUtxo>,
}

/// Tree state `close_before_index` is judged by.
#[derive(Clone, Copy, Debug)]
struct Progress {
    applied: u64,
    queued: u64,
    live: u64,
    close_before_index: u64,
}

impl Progress {
    fn closed(&self) -> u64 {
        self.queued - self.live
    }
}

fn read_tree<T>(env: &ForesterEnv, read: impl FnOnce(&mut TreeAccount<'_>) -> T) -> TestResult<T> {
    let mut data = fetch_tree_account(env)?.data;
    let mut tree = TreeAccount::from_bytes(&mut data, env.tree_pubkey.to_bytes())
        .map_err(|err| anyhow!("parse tree account: {err:?}"))?;
    Ok(read(&mut tree))
}

fn progress(env: &ForesterEnv) -> TestResult<Progress> {
    read_tree(env, |tree| Progress {
        live: tree.live_nullifier_pdas(),
        close_before_index: tree.close_before_index(),
        applied: tree.nullifier_tree().next_index - 1,
        queued: tree.nullifier_tree().queue_next_index - 1,
    })
}

fn nullifier_root_at(env: &ForesterEnv, index: u16) -> TestResult<[u8; 32]> {
    read_tree(env, |tree| tree.get_nullifier_tree_root(index))?
        .map_err(|err| anyhow!("nullifier root {index}: {err:?}"))
}

/// Deposit one spendable UTXO per later spend.
fn deposit_utxos(env: &mut ForesterEnv, count: usize) -> TestResult<Spender> {
    let keypair = shielded_ed25519_from_solana(&env.payer)?;
    let owner_field = keypair.owner_hash()?;
    let nullifier_pk = keypair.nullifier_key.pubkey()?;
    let mut utxos = Vec::with_capacity(count);
    while utxos.len() < count {
        let deposits = DEPOSITS_PER_TRANSACTION.min(count - utxos.len());
        let first_leaf = read_tree(env, |tree| tree.utxo_tree().next_index())?;
        let deposit = Deposit {
            tree: env.tree_pubkey,
            depositor: env.payer.pubkey(),
            deposits: vec![SprProgramTest::sol_shield_data(AMOUNT, owner_field); deposits],
        }
        .instruction()
        .map_err(|err| anyhow!("deposit instruction: {err}"))?;
        send_transaction_with_budget(
            &mut env.rpc,
            &[deposit],
            &env.payer.pubkey(),
            &[&env.payer],
            SPEND_BUDGET,
        )?;
        for leaf_index in first_leaf..first_leaf + deposits as u64 {
            let utxo = Utxo {
                owner: keypair.signing_pubkey(),
                asset: Mint::SOL,
                amount: AMOUNT,
                blinding: deposit_blinding(&env.tree_pubkey.to_bytes(), leaf_index)?,
                ring_program_id: None,
                data: Data::default(),
            };
            utxos.push(RealSpendUtxo::new(
                utxo,
                &keypair.nullifier_key,
                &nullifier_pk,
                &[0u8; 32],
                env.tree_id,
            )?);
        }
    }
    Ok(Spender { keypair, utxos })
}

/// Prove a self-transfer of `utxo`. `non_inclusion` replaces the indexer's
/// proof for the UTXO's own nullifier; the dummies always use fresh ones.
fn prove_spend(
    env: &ForesterEnv,
    keypair: &ShieldedKeypair,
    utxo: &RealSpendUtxo,
    non_inclusion: Option<NonInclusionProof>,
) -> TestResult<Transact> {
    let state = wait_for_merkle_proof(&env.indexer, env.tree_address, utxo.hash);
    let sender = keypair.shielded_address()?;
    let input = spr_test_utils::utxo::wallet(
        utxo.utxo.clone(),
        &keypair.nullifier_key,
        env.tree_id,
        state.leaf_index,
        None,
        None,
    )?;
    let payer = Address::new_from_array(env.payer.pubkey().to_bytes());
    let mut transfer =
        ConfidentialTransaction::new(vec![input], payer)?.with_output_tree_id(env.tree_id)?;
    transfer.transfer_sol(&sender, TRANSFER_AMOUNT)?;
    transfer.pad_utxos(SPEND_SHAPE, &sender)?;
    let proof_inputs = transfer.encrypt(keypair)?;
    let owner_signers = proof_inputs.owner_signer_pubkeys()?;

    // One snapshot: every input names the same nullifier root.
    let mut absent = proof_inputs.dummy_nullifiers();
    if non_inclusion.is_none() {
        absent.insert(0, utxo.nullifier);
    }
    let mut proofs = wait_for_non_inclusion_proofs(&env.indexer, env.tree_address, &absent);
    let nullifier = match non_inclusion {
        Some(proof) => proof,
        None => proofs.remove(0),
    };
    let mut assembled =
        spr_client::assemble(proof_inputs, &[SpendProof { state, nullifier }], &proofs)?;
    let proof = assembled.prove(&ProverClient::local(), keypair)?;
    Ok(Transact {
        payer: env.payer.pubkey(),
        input_trees: vec![env.tree_pubkey],
        output_tree: env.tree_pubkey,
        owner_signers,
        interface_transfer_accounts: Vec::new(),
        data: assembled.with_proof(proof),
    })
}

fn nullifiers_of(spend: &Transact) -> Vec<[u8; 32]> {
    spend
        .data
        .inputs
        .iter()
        .map(|input| input.nullifier_hash)
        .collect()
}

fn send_spend(env: &mut ForesterEnv, spend: Transact) -> Result<Signature, ClientError> {
    send_transaction_with_budget(
        &mut env.rpc,
        &[spend.instruction()],
        &env.payer.pubkey(),
        &[&env.payer],
        SPEND_BUDGET,
    )
}

/// Send `spend` with its nullifier root index replaced. The transaction must
/// fail with `expected` and leave the tree as it was.
fn assert_spend_rejected(
    env: &mut ForesterEnv,
    spend: &Transact,
    nullifier_root_index: u16,
    expected: ShieldedPoolError,
) -> TestResult {
    let mut data = spend.data.clone();
    data.tree_contexts
        .first_mut()
        .ok_or_else(|| anyhow!("spend names no tree"))?
        .nullifier_tree_root_index = nullifier_root_index;
    let replay = Transact {
        data,
        payer: spend.payer,
        input_trees: spend.input_trees.clone(),
        output_tree: spend.output_tree,
        owner_signers: spend.owner_signers.clone(),
        interface_transfer_accounts: Vec::new(),
    };
    let before = fetch_tree_account(env)?;
    let error = send_spend(env, replay).expect_err("the UTXO is already spent");
    Rejection::pool(expected).assert_client(&error);
    assert_eq!(fetch_tree_account(env)?, before);
    Ok(())
}

/// Simulate `spend` unchanged.
fn simulate_spend(env: &ForesterEnv, spend: &Transact) -> TestResult<Option<String>> {
    let ix = Transact {
        data: spend.data.clone(),
        payer: spend.payer,
        input_trees: spend.input_trees.clone(),
        output_tree: spend.output_tree,
        owner_signers: spend.owner_signers.clone(),
        interface_transfer_accounts: Vec::new(),
    }
    .instruction();
    let blockhash = env.rpc.client().get_latest_blockhash()?;
    let message = spr_client::compile_message(&env.payer.pubkey(), &[ix], blockhash, SPEND_BUDGET)?;
    let transaction = spr_client::sign_transaction(message, &[&env.payer])?;
    let result = env.rpc.client().simulate_transaction(&transaction)?.value;
    Ok(result.err.map(|err| format!("{err:?}")))
}

fn forester_config(env: &ForesterEnv) -> TestResult<ForesterConfig> {
    Ok(
        ForesterConfig::new(env.rpc_url.clone(), env.indexer_url.clone())
            .with_prover_url(std::env::var("ZOLANA_PROVER_URL")?)
            .with_payer(serde_json::to_string(
                &env.forester_key.to_bytes().to_vec(),
            )?),
    )
}

fn run_options(env: &ForesterEnv) -> RunOptions {
    RunOptions {
        tree: env.tree_pubkey,
        settings: Some(env.accounts.forester_settings),
        account_index: 0,
        max_batches: None,
        watch: false,
        poll_secs: 1,
        dry_run: false,
        proof_concurrency: 4,
        client_proof_data: true,
        no_close_pdas: true,
    }
}

/// Apply `updates` zkp batches with the forester's closer switched off.
fn apply_updates(env: &ForesterEnv, updates: u64) -> TestResult {
    let before = progress(env)?.applied;
    run_forester(
        &forester_config(env)?,
        RunOptions {
            max_batches: Some(updates),
            ..run_options(env)
        },
    )?;
    assert_eq!(progress(env)?.applied, before + updates * ZKP_BATCH_SIZE);
    Ok(())
}

/// Run `work` next to `forester run --watch` with its closer on.
fn with_watching_forester<T>(
    env: &mut ForesterEnv,
    work: impl FnOnce(&mut ForesterEnv) -> TestResult<T>,
) -> TestResult<T> {
    let config = forester_config(env)?;
    let options = RunOptions {
        watch: true,
        no_close_pdas: false,
        ..run_options(env)
    };
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let forester = thread::spawn(move || run_forester_until(&config, options, &stop_rx));
    let result = work(env);
    drop(stop_tx);
    forester
        .join()
        .map_err(|_| anyhow!("watching forester panicked"))??;
    result
}

fn wait_for_progress(
    env: &ForesterEnv,
    mut done: impl FnMut(&Progress) -> bool,
) -> TestResult<Progress> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let progress = progress(env)?;
        if done(&progress) {
            return Ok(progress);
        }
        if Instant::now() >= deadline {
            return Err(anyhow!("forester stopped making progress at {progress:?}"));
        }
        sleep(Duration::from_millis(100));
    }
}

fn close(env: &mut ForesterEnv, nullifiers: &[[u8; 32]]) -> TestResult {
    let authority = ForesterAuthority {
        signer: &env.forester_key,
        settings: env.accounts.forester_settings,
        account_index: 0,
        vault: env.accounts.forester_vault,
    };
    NullifierTestForester::default()
        .close_nullifier_pdas(&mut env.rpc, authority, env.tree_pubkey, nullifiers)
        .map(|_| ())
}

fn assert_not_closable(env: &mut ForesterEnv, nullifier: [u8; 32]) -> TestResult {
    let error = close(env, &[nullifier]).expect_err("the PDA must not close yet");
    let error = error
        .downcast_ref::<ClientError>()
        .ok_or_else(|| anyhow!("expected a client error, got {error:#}"))?;
    Rejection::pool(ShieldedPoolError::NullifierPdaNotClosable).assert_client(error);
    assert_nullifier_pdas(&env.rpc, &env.tree_pubkey, &[nullifier])?;
    Ok(())
}

/// Queue indices start at 1.
fn at_queue_index(nullifiers: &[[u8; 32]], queue_index: u64) -> [u8; 32] {
    nullifiers[queue_index as usize - 1]
}

#[test]
#[serial]
fn nullifier_pdas_close_as_soon_as_their_last_stale_root_is_evicted() -> TestResult {
    let mut env = phase_bootstrap()?;
    let spends = (QUEUE_BATCH_SIZE / SPEND_NULLIFIERS + 3) as usize;
    let Spender { keypair, utxos } = deposit_utxos(&mut env, spends)?;

    // The first spend, and a complete second spend of the same UTXO proven
    // against the same nullifier root, before either is in the tree.
    let victim = &utxos[0];
    let genesis_root = nullifier_root_at(&env, 0)?;
    wait_for_merkle_proof(&env.indexer, env.tree_address, victim.hash);
    let stale_proof =
        wait_for_non_inclusion_proof(&env.indexer, env.tree_address, victim.nullifier);
    assert_eq!(
        (stale_proof.root, stale_proof.root_index),
        (genesis_root, 0)
    );
    let first_spend = prove_spend(&env, &keypair, victim, None)?;
    let second_spend = prove_spend(&env, &keypair, victim, Some(stale_proof.clone()))?;
    let mut nullifiers = nullifiers_of(&first_spend);
    assert_eq!(nullifiers.len() as u64, SPEND_NULLIFIERS);
    assert_eq!(at_queue_index(&nullifiers, 1), victim.nullifier);
    assert_eq!(simulate_spend(&env, &second_spend)?, None);
    send_spend(&mut env, first_spend)?;

    let (first_batch, next_batch) = utxos[1..].split_at(spends - 4);
    for utxo in first_batch {
        let spend = prove_spend(&env, &keypair, utxo, None)?;
        nullifiers.extend(nullifiers_of(&spend));
        send_spend(&mut env, spend)?;
    }
    assert_eq!(nullifiers.len() as u64, QUEUE_BATCH_SIZE);

    // One update before the genesis root is overwritten, the PDA is the only
    // guard against the second spend.
    apply_updates(&env, ZKP_BATCHES - 1)?;
    assert_eq!(nullifier_root_at(&env, 0)?, genesis_root);
    assert_not_closable(&mut env, victim.nullifier)?;
    assert_spend_rejected(
        &mut env,
        &second_spend,
        0,
        ShieldedPoolError::NullifierAlreadyQueued,
    )?;

    // Update 100 overwrites it: exactly the first zkp batch becomes closable.
    apply_updates(&env, 1)?;
    assert_ne!(nullifier_root_at(&env, 0)?, genesis_root);
    let close_before_index = progress(&env)?.close_before_index;
    assert_eq!(close_before_index, 1 + ZKP_BATCH_SIZE);
    assert_not_closable(&mut env, at_queue_index(&nullifiers, close_before_index))?;
    close(
        &mut env,
        &[at_queue_index(&nullifiers, close_before_index - 1)],
    )?;
    close(&mut env, &[victim.nullifier])?;
    let closed = [
        at_queue_index(&nullifiers, close_before_index - 1),
        victim.nullifier,
    ];
    assert_nullifier_pdas_absent(&env.rpc, &env.tree_pubkey, &closed)?;

    // Slot 0 now holds the newest root, slot 1 the oldest. The second spend
    // verifies against neither, nor against any root between them.
    for nullifier_root_index in 0..ZKP_BATCHES as u16 {
        assert_spend_rejected(
            &mut env,
            &second_spend,
            nullifier_root_index,
            ShieldedPoolError::TransactProofVerificationFailed,
        )?;
    }

    // Control: with only the evicted root put back, the same second spend
    // succeeds, so the evicted root is what rejected it.
    let tree = fetch_tree_account(&env)?;
    let mut with_evicted_root = tree.clone();
    TreeAccount::from_bytes(&mut with_evicted_root.data, env.tree_pubkey.to_bytes())
        .map_err(|err| anyhow!("parse tree account: {err:?}"))?
        .nullifier_tree()
        .root_history
        .roots[0] = genesis_root;
    write_tree_account_on_surfpool(&env, &with_evicted_root)?;
    let replay = simulate_spend(&env, &second_spend);
    write_tree_account_on_surfpool(&env, &tree)?;
    assert_eq!(replay?, None, "the control must be a valid double spend");
    assert!(simulate_spend(&env, &second_spend)?.is_some());

    // No proof can be made against a root that holds the nullifier: the
    // indexer has none and the prover refuses the stale path under a new root.
    let fresh =
        env.indexer
            .get_non_inclusion_proofs(env.tree_address, vec![victim.nullifier], None);
    println!("indexer, non-inclusion of a spent nullifier: {fresh:?}");
    assert!(!fresh.is_ok_and(|response| !response.proofs.is_empty()));
    let newest = latest_tree_roots(&env.rpc, &env.tree_pubkey)?;
    let forged = NonInclusionProof {
        root: newest.nullifier_root,
        root_index: newest.nullifier_root_index,
        ..stale_proof
    };
    let refused = prove_spend(&env, &keypair, victim, Some(forged))
        .map(|_| ())
        .expect_err("the prover must refuse a stale path under the newest root");
    println!("prover, stale path under the newest root: {refused:#}");

    // The unmodified forester closes PDAs while batch 1 is only started.
    for utxo in next_batch {
        let spend = prove_spend(&env, &keypair, utxo, None)?;
        nullifiers.extend(nullifiers_of(&spend));
        send_spend(&mut env, spend)?;
    }
    let queued = nullifiers.len() as u64;
    let closable = queued - (ZKP_BATCHES - 1) * ZKP_BATCH_SIZE;
    let done = with_watching_forester(&mut env, |env| {
        wait_for_progress(env, |progress| progress.closed() == closable)
    })?;
    println!("forester run --watch: {done:?}");
    assert_eq!(done.applied, queued);
    assert!(done.applied < 2 * QUEUE_BATCH_SIZE);
    let (closed, open) = nullifiers.split_at(closable as usize);
    assert_nullifier_pdas_absent(&env.rpc, &env.tree_pubkey, closed)?;
    assert_nullifier_pdas(&env.rpc, &env.tree_pubkey, open)?;
    Ok(())
}

/// Prints the measurements of one paced workload; it asserts nothing about
/// `close_before_index`, so it also runs against a program with the full-batch
/// rule. Each spend waits until the forester has applied what is ready and
/// closed what is closable.
#[test]
#[serial]
#[ignore = "measurement"]
fn measure_nullifier_pda_close() -> TestResult {
    let mut env = phase_bootstrap()?;
    let spends = 3 * QUEUE_BATCH_SIZE / SPEND_NULLIFIERS;
    let Spender { keypair, utxos } = deposit_utxos(&mut env, spends as usize)?;
    let member_before = fetch_member_lamports(&env)?;
    let (fees, fee_balance_before) = tree_fees(&env.rpc, &env.tree_pubkey)?;

    let (peak_live, first_unlock, end) = with_watching_forester(&mut env, |env| {
        let (mut peak_live, mut first_unlock, mut last) = (0, None, progress(env)?);
        for utxo in &utxos {
            let spend = prove_spend(env, &keypair, utxo, None)?;
            send_spend(env, spend)?;
            last = wait_for_progress(env, |progress| {
                peak_live = peak_live.max(progress.live);
                if progress.close_before_index > 1 && first_unlock.is_none() {
                    first_unlock = Some(progress.applied);
                }
                progress.applied == progress.queued
                    && progress.closed() == progress.close_before_index.saturating_sub(1)
            })?;
        }
        Ok((peak_live, first_unlock, last))
    })?;

    let appends = end.applied / ZKP_BATCH_SIZE;
    let (_, fee_balance_after) = tree_fees(&env.rpc, &env.tree_pubkey)?;
    let reimbursed = fee_balance_before + spends * fees.fee_per_tree - fee_balance_after;
    let fees_paid = member_before + reimbursed - fetch_member_lamports(&env)?;
    let closes = fees_paid / 5_000 - appends;
    println!(
        "MEASURE first_unlock_applied={first_unlock:?} peak_live={peak_live} appends={appends} closed={} close_transactions={closes} closes_per_append={:.3} close_fees={} close_reimbursement_owed={} end={end:?}",
        end.closed(),
        closes as f64 / appends as f64,
        closes * 5_000,
        end.closed() * fees.close_reimbursement,
    );
    Ok(())
}

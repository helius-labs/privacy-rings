use shielded_pool_tests::support::fixtures::Pool;

use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_account_checks::AccountError;
use spr_hasher::primitives::BN254_SCALAR_MODULUS_BE;
use spr_interface::error::ShieldedPoolError;
use spr_program_test::{Rejection, SprProgramTest};
use spr_protocol_instructions::BatchUpdateNullifierTree;

// On-chain negatives against the real SBF program: the forester-authority,
// instruction-data, and protocol-config gates of `batch_update_nullifier_tree`
// each pinned to their exact error.

fn forester_env() -> (SprProgramTest, Keypair, Pubkey) {
    let Pool {
        rpc,
        authority,
        tree,
        ..
    } = Pool::initialized();
    (rpc, authority, tree)
}

fn batch_update_instruction(authority: Pubkey, tree: Pubkey) -> solana_instruction::Instruction {
    BatchUpdateNullifierTree {
        authority,
        tree,
        reimbursement_recipient: authority,
        new_root: [1u8; 32],
        old_root: [2u8; 32],
        zkp_batch_index: 0,
        proof_a: [0u8; 32],
        proof_b: [0u8; 128],
        proof_c: [0u8; 32],
    }
    .instruction()
}

#[test]
fn batch_update_rejects_a_non_forester_authority() {
    let (mut rpc, _authority, tree) = forester_env();
    let intruder = Keypair::new();
    rpc.airdrop(&intruder.pubkey(), 1_000_000_000)
        .expect("fund intruder");
    let tree_before = rpc.account_data(&tree).expect("tree data");

    let ix = batch_update_instruction(intruder.pubkey(), tree);
    let error = rpc
        .create_and_send_transaction(&[ix], &intruder.pubkey(), &[&intruder])
        .expect_err("a signer that is not the forester authority must be rejected");
    Rejection::pool(ShieldedPoolError::UnauthorizedCaller).assert_litesvm(error);
    assert_eq!(
        rpc.account_data(&tree).expect("tree data"),
        tree_before,
        "rejected batch update must leave the tree untouched"
    );
}

#[test]
fn batch_update_rejects_a_program_owned_reimbursement_recipient() {
    let (mut rpc, authority, tree) = forester_env();
    let tree_before = rpc.account_data(&tree).expect("tree data");

    let mut ix = batch_update_instruction(authority.pubkey(), tree);
    ix.accounts
        .get_mut(3)
        .expect("reimbursement recipient meta")
        .pubkey = tree;
    let error = rpc
        .create_and_send_transaction(&[ix], &authority.pubkey(), &[&authority])
        .expect_err("the tree must not be its own reimbursement recipient");
    Rejection::pool(ShieldedPoolError::InvalidReimbursementRecipient).assert_litesvm(error);
    assert_eq!(
        rpc.account_data(&tree).expect("tree data"),
        tree_before,
        "rejected batch update must leave the tree untouched"
    );
}

#[test]
fn batch_update_rejects_malformed_instruction_data() {
    let (mut rpc, authority, tree) = forester_env();

    let mut ix = batch_update_instruction(authority.pubkey(), tree);
    ix.data.truncate(4);
    let error = rpc
        .create_and_send_transaction(&[ix], &authority.pubkey(), &[&authority])
        .expect_err("truncated batch-update data must be rejected");
    Rejection::pool(ShieldedPoolError::InvalidInstructionData).assert_litesvm(error);
}

#[test]
fn batch_update_rejects_an_unsigned_authority() {
    let (mut rpc, authority, tree) = forester_env();

    // The correct forester authority address, but its meta carries no signature.
    let mut ix = batch_update_instruction(authority.pubkey(), tree);
    ix.accounts.first_mut().expect("authority meta").is_signer = false;
    let error = rpc
        .create_and_send_default_payer_transaction(&[ix], &[])
        .expect_err("an unsigned forester authority must be rejected");
    Rejection::custom(u32::from(AccountError::InvalidSigner)).assert_litesvm(error);
}

/// Non-canonical roots must be rejected before proof verification
/// without modifying the tree account.
#[test]
fn batch_update_rejects_a_non_canonical_root() {
    let (mut rpc, authority, tree) = forester_env();
    let tree_before = rpc.account_data(&tree).expect("tree data");

    for (new_root, old_root) in [
        (BN254_SCALAR_MODULUS_BE, [2u8; 32]),
        ([1u8; 32], BN254_SCALAR_MODULUS_BE),
    ] {
        let ix = BatchUpdateNullifierTree {
            authority: authority.pubkey(),
            tree,
            reimbursement_recipient: authority.pubkey(),
            new_root,
            old_root,
            zkp_batch_index: 0,
            proof_a: [0u8; 32],
            proof_b: [0u8; 128],
            proof_c: [0u8; 32],
        }
        .instruction();
        let error = rpc
            .create_and_send_default_payer_transaction(&[ix], &[&authority])
            .expect_err("a non-canonical root must be rejected");
        Rejection::pool(ShieldedPoolError::NonCanonicalRoot).assert_litesvm(error);
        assert_eq!(
            rpc.account_data(&tree).expect("tree data"),
            tree_before,
            "rejected batch update must leave the tree untouched"
        );
    }
}

#[test]
fn batch_update_rejects_a_proof_for_an_unready_zkp_batch() {
    let (mut rpc, authority, tree) = forester_env();
    let tree_before = rpc.account_data(&tree).expect("tree data");

    // Nothing is queued, so zkp batch 0 has no finalized hash chain.
    let ix = batch_update_instruction(authority.pubkey(), tree);
    let error = rpc
        .create_and_send_default_payer_transaction(&[ix], &[&authority])
        .expect_err("a proof for an unready zkp batch must be rejected");
    Rejection::pool(ShieldedPoolError::NullifierTreeUpdateFailed).assert_litesvm(error);
    assert_eq!(
        rpc.account_data(&tree).expect("tree data"),
        tree_before,
        "rejected batch update must leave the tree untouched"
    );
    // Failing-path frame: no message account other than the fee payer changed.
    rpc.last_transaction_trace()
        .expect("rejected transaction trace")
        .assert_rolled_back_except(&[rpc.payer.pubkey()]);

    // An out-of-range zkp batch index is rejected with the same error.
    let out_of_range = BatchUpdateNullifierTree {
        authority: authority.pubkey(),
        tree,
        reimbursement_recipient: authority.pubkey(),
        new_root: [1u8; 32],
        old_root: [2u8; 32],
        zkp_batch_index: u16::MAX,
        proof_a: [0u8; 32],
        proof_b: [0u8; 128],
        proof_c: [0u8; 32],
    }
    .instruction();
    let error = rpc
        .create_and_send_default_payer_transaction(&[out_of_range], &[&authority])
        .expect_err("an out-of-range zkp batch index must be rejected");
    Rejection::pool(ShieldedPoolError::NullifierTreeUpdateFailed).assert_litesvm(error);
    assert_eq!(
        rpc.account_data(&tree).expect("tree data"),
        tree_before,
        "rejected batch update must leave the tree untouched"
    );
    rpc.last_transaction_trace()
        .expect("rejected transaction trace")
        .assert_rolled_back_except(&[rpc.payer.pubkey()]);
}

#[test]
fn batch_update_rejects_a_paused_tree() {
    let (mut rpc, authority, tree) = forester_env();
    rpc.pause_tree(&authority, &tree, true).expect("pause tree");

    let ix = batch_update_instruction(authority.pubkey(), tree);
    let error = rpc
        .create_and_send_default_payer_transaction(&[ix], &[&authority])
        .expect_err("batch update on a paused tree must be rejected");
    Rejection::pool(ShieldedPoolError::TreePaused).assert_litesvm(error);
}

#[test]
fn batch_update_rejects_a_non_config_account() {
    let (mut rpc, authority, tree) = forester_env();
    let impostor = Pubkey::new_unique();
    rpc.airdrop(&impostor, 1_000_000).expect("fund impostor");

    let mut ix = batch_update_instruction(authority.pubkey(), tree);
    ix.accounts.get_mut(1).expect("protocol config meta").pubkey = impostor;
    let error = rpc
        .create_and_send_transaction(&[ix], &authority.pubkey(), &[&authority])
        .expect_err("a non-config account in the config slot must be rejected");
    Rejection::pool(ShieldedPoolError::InvalidProtocolConfig).assert_litesvm(error);
}

#[test]
fn batch_update_rejects_an_invalid_proof_for_a_ready_zkp_batch() {
    use spr_tree::TreeAccount;

    let (mut rpc, authority, tree) = forester_env();

    let mut account = rpc.svm.get_account(&tree).expect("tree account");

    // Seed a ready proof batch using the real queue insertion
    // algorithm, without running thousands of spend transactions.
    let old_root = {
        let mut tree_account =
            TreeAccount::from_bytes(&mut account.data, tree.to_bytes()).expect("load tree fixture");

        let nullifier_tree = tree_account.nullifier_tree();

        let root_before = nullifier_tree.get_root().unwrap();
        let sequence_before = nullifier_tree.sequence_number;
        let queue_before = nullifier_tree.queue_next_index;
        let batch_size = nullifier_tree.zkp_batch_size;

        assert_eq!(batch_size, 4999);

        for i in 1..=batch_size {
            let mut nullifier = [0u8; 32];
            nullifier[24..].copy_from_slice(&i.to_be_bytes());

            assert_eq!(
                nullifier_tree
                    .insert_nullifier_into_queue(&nullifier)
                    .expect("queue nullifier"),
                queue_before + i - 1
            );
        }

        let pending = nullifier_tree.pending_batch_index as usize;
        let batch = &nullifier_tree.batches[pending];

        // Prove that the fixture can reach proof verification.
        assert_eq!(batch.get_num_ready_zkp_updates(), 1);
        assert_eq!(batch.get_first_ready_zkp_batch().unwrap(), 0);
        assert_eq!(batch.get_num_inserted_zkps(), 0);

        assert_ne!(
            nullifier_tree.get_hash_chain(pending, 0).unwrap(),
            [0u8; 32]
        );

        assert_eq!(nullifier_tree.queue_next_index, queue_before + batch_size);

        assert_eq!(nullifier_tree.get_root(), Some(root_before));
        assert_eq!(nullifier_tree.sequence_number, sequence_before);

        root_before
    };

    rpc.svm
        .set_account(tree, account)
        .expect("install ready batch fixture");

    let tree_before = rpc.svm.get_account(&tree).expect("snapshot tree account");

    let ix = BatchUpdateNullifierTree {
        authority: authority.pubkey(),
        tree,
        reimbursement_recipient: authority.pubkey(),
        new_root: [1u8; 32],
        old_root,
        zkp_batch_index: 0,
        proof_a: [0u8; 32],
        proof_b: [0u8; 128],
        proof_c: [0u8; 32],
    }
    .instruction();

    let error = rpc
        .create_and_send_default_payer_transaction(&[ix], &[&authority])
        .expect_err("invalid proof for a ready batch must fail");

    Rejection::pool(ShieldedPoolError::NullifierTreeUpdateFailed).assert_litesvm(error);

    assert_eq!(
        rpc.svm.get_account(&tree).expect("tree after rejection"),
        tree_before,
        "invalid proof must preserve the complete tree account"
    );

    let trace = rpc
        .last_transaction_trace()
        .expect("rejected transaction trace");

    // Error 7002 also represents earlier batch validation failures.
    // Require the verifier's exact rejection reason.
    assert!(
        trace.logs.iter().any(|log| {
            log.contains("NullifierTreeUpdateFailed caused by ProofVerificationFailed")
        }),
        "expected Groth16 proof rejection, logs:\n{:?}",
        trace.logs
    );

    trace.assert_rolled_back_except(&[rpc.payer.pubkey()]);
}

use spr_interface::{
    attester::ProofAttestation,
    instruction::instruction_data::{MergeOutputEncryption, MergeProof, MergeTransactIxData},
};
use spr_program::instruction::MergeTransact;
use spr_transaction::instructions::merge::MAX_MERGE_INPUTS;

use super::*;

/// The amounts of the UTXOs a merge of at most `max_inputs` asks the prover
/// to merge.
fn merged(wallet: &Wallet, max_inputs: Option<u32>, requests: &Requests) -> Vec<u64> {
    requests.lock().unwrap().clear();
    assert_eq!(
        wallet.prepare_merge(None, max_inputs, None, None).err(),
        Some(WalletError::ProofInvalid)
    );
    let (route, witness) = proof_requests(requests).pop().unwrap();
    assert_eq!(route, "/prove/merge_8_1");
    amounts(&witness["inputs"])
}

#[test]
fn a_merge_asks_the_prover_for_the_smallest_free_utxos_of_its_fullest_tree() {
    let (mut wallet, requests) = merging_wallet(OTHER_PROOF);
    // Tree 1 holds the smallest UTXOs, and fewer.
    let utxos = hold_on(
        &mut wallet,
        &[(9, 0), (3, 0), (7, 0), (5, 0), (1, 1), (2, 1)],
    );
    assert_eq!(merged(&wallet, None, &requests), [3, 5, 7, 9]);
    assert_eq!(merged(&wallet, Some(2), &requests), [3, 5]);
    wallet
        .reserve_until(unsigned(&Keypair::new()), vec![utxos[1].nullifier], 5)
        .unwrap();
    assert_eq!(merged(&wallet, Some(2), &requests), [5, 7]);
}

#[test]
fn a_merge_without_a_valid_proof_fails_and_reserves_nothing() {
    let answers: [(Proved, WalletError); 2] = [
        (OTHER_PROOF, WalletError::ProofInvalid),
        ((200, b"{}"), WalletError::ProofMalformed),
    ];
    for (proof, failure) in answers {
        let (mut wallet, requests) = merging_wallet(proof);
        hold_sol(&mut wallet, &[1, 2]);
        assert_eq!(
            wallet.prepare_merge(None, None, None, None).err(),
            Some(failure)
        );
        assert_eq!(proof_requests(&requests).len(), 1);
        assert!(wallet.reservations().reserved.is_empty());
    }
}

#[test]
fn a_merge_needs_a_record_of_this_wallets_keys_with_merging_on() {
    let signer = Keypair::new();
    for (record, refusal) in merge_refusals(&signer) {
        let (mut wallet, requests) = proving_wallet(&signer, record, OTHER_PROOF);
        hold_sol(&mut wallet, &[1, 2]);
        assert_eq!(
            wallet.prepare_merge(None, None, None, None).err(),
            Some(refusal)
        );
        assert!(proof_requests(&requests).is_empty());
    }
}

/// A merge of the most inputs fits a transaction with the prover's
/// attestation.
#[test]
fn the_largest_merge_fits_a_transaction() {
    let payer = Pubkey::new_unique();
    let merge = MergeTransact {
        input_tree: pda::tree(0),
        output_tree: pda::tree(0),
        payer,
        user_record: user_record_pda(&payer).0,
        cache: None,
        data: MergeTransactIxData {
            attestation: Some(ProofAttestation::zeroed()),
            expiry_unix_ts: u64::MAX,
            proof: MergeProof::zeroed(),
            output_utxo_hash: [1; 32],
            output_encryption: MergeOutputEncryption::PoseidonCtrV1 {
                salt: [0; 16],
                ciphertext: [[0; 32]; 3],
            },
            private_tx_hash: [0; 32],
            nullifiers: vec![[1; 32]; MAX_MERGE_INPUTS],
            utxo_tree_root_index: 0,
            nullifier_tree_root_index: 0,
            cache_slot: None,
        },
    };
    let message = compile_message(
        &payer,
        &[merge.instruction()],
        Default::default(),
        ComputeBudgetConfig::new(MAX_COMPUTE_UNITS).with_priority_fee(1),
    )
    .unwrap();
    assert_eq!(check_size(&message), Ok(()));
}

use num_bigint::BigUint;
use shielded_pool_tests::support::{
    fixtures::{register_mint, Pool},
    public_withdraw::{assert_rejected, nullifier_secret, path, send, Deposited, Trees},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_client::ComputeBudgetConfig;
use spr_hasher::{
    primitives::{solana_owner_identity, BN254_SCALAR_MODULUS_BE},
    Hasher, Poseidon,
};
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{CircuitId, PublicWithdrawInputs, TransactIxData, TransactProof},
    pda, NullifierPda, DUMMY_DOMAIN, NULLIFIER_PDA_SIZE, N_PUBLIC_SLOTS, SOL_ASSET_FIELD,
    SOL_INTERFACE_PUBKEY,
};
use spr_keypair::{ShieldedKeypair, ShieldedKeypairTrait};
use spr_program::instruction::{
    PublicWithdraw, PublicWithdrawSettlement, PublicWithdrawSplAccounts, Transact,
};
use spr_program_test::SprProgramTest;
use spr_protocol_instructions::CloseNullifierPdas;
use spr_test_utils::{
    nullifier_pda::{assert_nullifier_pdas_absent, nullifier_pda_rent},
    transact::{fe, inline_output, input_utxo, single_tree_context},
};
use spr_tree::TreeAccount;

/// A pool with one withdrawable SOL UTXO, a funded payer and a recipient.
struct Setup {
    pool: Pool,
    trees: Trees,
    deposited: Deposited,
    payer: Keypair,
    settlement: PublicWithdrawSettlement,
}

impl Setup {
    fn new() -> Self {
        let mut pool = Pool::initialized();
        let mut trees = Trees::new();
        let deposited = Deposited::sol(&mut pool, 2_000_000, &mut trees);
        let recipient = Keypair::new().pubkey();
        pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
        let payer = pool.funded_signer(1_000_000_000);
        Self {
            pool,
            trees,
            deposited,
            payer,
            settlement: PublicWithdrawSettlement::Sol { recipient },
        }
    }

    fn inputs(&self) -> PublicWithdrawInputs {
        self.deposited
            .inputs(&self.pool.rpc, &self.pool.tree, &self.trees)
    }

    /// Withdraw the setup's UTXO with `inputs` and expect `expected`.
    #[track_caller]
    fn assert_inputs_rejected(
        &mut self,
        inputs: PublicWithdrawInputs,
        expected: ShieldedPoolError,
    ) {
        let withdraw = PublicWithdraw {
            payer: self.payer.pubkey(),
            owner: self.deposited.owner.pubkey(),
            tree: self.pool.tree,
            nullifier: self.deposited.nullifier,
            settlement: self.settlement,
            inputs,
        };
        self.assert_rejected(&withdraw, expected);
    }

    #[track_caller]
    fn assert_rejected(&mut self, withdraw: &PublicWithdraw, expected: ShieldedPoolError) {
        assert_rejected(
            send(
                &mut self.pool.rpc,
                &self.payer,
                &self.deposited.owner,
                withdraw.instruction(),
            ),
            expected,
        );
    }

    /// Withdraw `other`, a leaf of this pool that is not a spendable
    /// default-ring UTXO, and expect its hash not to be found.
    #[track_caller]
    fn assert_leaf_not_withdrawable(&mut self, other: &Deposited) {
        let withdraw = other.withdraw(&self.pool, &self.trees, &self.payer, self.settlement);
        assert_rejected(
            send(
                &mut self.pool.rpc,
                &self.payer,
                &other.owner,
                withdraw.instruction(),
            ),
            ShieldedPoolError::UtxoInclusionVerificationFailed,
        );
    }
}

#[test]
fn zero_amount_is_rejected() {
    let mut setup = Setup::new();
    let mut inputs = setup.inputs();
    inputs.amount = 0;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::ZeroWithdrawAmount);
}

#[test]
fn non_canonical_fields_are_rejected() {
    let mut setup = Setup::new();
    let non_canonical = [0xff; 32];

    let mut inputs = setup.inputs();
    inputs.blinding = non_canonical;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::NonCanonicalWithdrawField);

    let mut inputs = setup.inputs();
    inputs.nullifier_secret = non_canonical;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::NonCanonicalWithdrawField);

    let mut inputs = setup.inputs();
    inputs.data_hash = non_canonical;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::NonCanonicalWithdrawField);
}

/// The paths and bounds have no canonical check of their own. Poseidon
/// refuses a value at or above the modulus, so the proof it is part of fails.
#[test]
fn non_canonical_proof_values_fail_their_proof() {
    let mut setup = Setup::new();
    let non_canonical = [0xff; 32];

    let mut inputs = setup.inputs();
    inputs.utxo_path[5] = non_canonical;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::UtxoInclusionVerificationFailed);

    let failed = ShieldedPoolError::NullifierNonInclusionVerificationFailed;
    let mut inputs = setup.inputs();
    inputs.nullifier_low_path[5] = non_canonical;
    setup.assert_inputs_rejected(inputs, failed);

    let mut inputs = setup.inputs();
    inputs.nullifier_next_value = non_canonical;
    setup.assert_inputs_rejected(inputs, failed);

    let mut inputs = setup.inputs();
    inputs.nullifier_low_value = non_canonical;
    setup.assert_inputs_rejected(inputs, failed);
}

/// `value + p`: another 32-byte encoding of the same field element.
fn alias(value: &[u8; 32]) -> [u8; 32] {
    let sum = BigUint::from_bytes_be(value) + BigUint::from_bytes_be(&BN254_SCALAR_MODULUS_BE);
    let bytes = sum.to_bytes_be();
    let mut alias = [0u8; 32];
    alias[32 - bytes.len()..].copy_from_slice(&bytes);
    alias
}

/// An alias of the true upper bound names the same low leaf but compares
/// larger, so accepting it would widen the range past the real bound and let
/// a nullifier that is already in the tree be spent again.
#[test]
fn alias_of_the_upper_bound_is_rejected() {
    let mut setup = Setup::new();
    let mut inputs = setup.inputs();
    inputs.nullifier_next_value = alias(&inputs.nullifier_next_value);
    setup.assert_inputs_rejected(
        inputs,
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
}

/// An alias of a true sibling must not stand in for it.
#[test]
fn alias_of_a_path_element_is_rejected() {
    let mut setup = Setup::new();

    let mut inputs = setup.inputs();
    inputs.utxo_path[5] = alias(&inputs.utxo_path[5]);
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::UtxoInclusionVerificationFailed);

    let mut inputs = setup.inputs();
    inputs.nullifier_low_path[5] = alias(&inputs.nullifier_low_path[5]);
    setup.assert_inputs_rejected(
        inputs,
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    );
}

/// Every revealed value is hashed into the leaf, so changing any one of them
/// yields a hash the UTXO tree does not hold.
#[test]
fn a_wrong_preimage_is_not_in_the_utxo_tree() {
    let mut setup = Setup::new();
    let not_included = ShieldedPoolError::UtxoInclusionVerificationFailed;

    let mut inputs = setup.inputs();
    inputs.nullifier_secret[31] ^= 1;
    setup.assert_inputs_rejected(inputs, not_included);

    let mut inputs = setup.inputs();
    inputs.blinding[31] ^= 1;
    setup.assert_inputs_rejected(inputs, not_included);

    let mut inputs = setup.inputs();
    inputs.amount -= 1;
    setup.assert_inputs_rejected(inputs, not_included);

    // Another signer: the owner is the transaction signer, not instruction data.
    let other = Deposited::sol(&mut setup.pool, 3_000_000, &mut setup.trees);
    let mut withdraw =
        setup
            .deposited
            .withdraw(&setup.pool, &setup.trees, &setup.payer, setup.settlement);
    withdraw.owner = other.owner.pubkey();
    assert_rejected(
        send(
            &mut setup.pool.rpc,
            &setup.payer,
            &other.owner,
            withdraw.instruction(),
        ),
        not_included,
    );

    // Another leaf's path and index.
    let other_inputs = other.inputs(&setup.pool.rpc, &setup.pool.tree, &setup.trees);
    let mut inputs = setup.inputs();
    inputs.utxo_path = other_inputs.utxo_path;
    inputs.utxo_leaf_index = other_inputs.utxo_leaf_index;
    setup.assert_inputs_rejected(inputs, not_included);

    // Another asset: the SOL UTXO settled as an SPL withdrawal.
    let (mint, _, _) = register_mint(&mut setup.pool);
    let recipient_token_account = setup
        .pool
        .rpc
        .create_token_account(&mint, &Keypair::new().pubkey())
        .unwrap();
    let mut withdraw =
        setup
            .deposited
            .withdraw(&setup.pool, &setup.trees, &setup.payer, setup.settlement);
    withdraw.settlement = PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
        mint,
        recipient_token_account,
        token_program: SprProgramTest::token_program_id(),
    });
    setup.assert_rejected(&withdraw, not_included);
}

#[test]
fn stale_root_indexes_are_rejected() {
    let mut setup = Setup::new();

    let mut inputs = setup.inputs();
    inputs.utxo_tree_root_index = 499;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::StaleNullifierRoot);

    let mut inputs = setup.inputs();
    inputs.nullifier_tree_root_index = 99;
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::StaleNullifierRoot);
}

#[test]
fn invalid_non_inclusion_proofs_are_rejected() {
    let mut setup = Setup::new();
    let failed = ShieldedPoolError::NullifierNonInclusionVerificationFailed;
    let nullifier = setup.deposited.nullifier;
    let valid = setup.inputs();

    // The range is open: the nullifier may equal neither bound.
    let mut inputs = valid.clone();
    inputs.nullifier_low_value = nullifier;
    setup.assert_inputs_rejected(inputs, failed);

    let mut inputs = valid.clone();
    inputs.nullifier_next_value = nullifier;
    setup.assert_inputs_rejected(inputs, failed);

    // Bounds swapped, so the nullifier is outside them.
    let mut inputs = valid.clone();
    inputs.nullifier_low_value = valid.nullifier_next_value;
    inputs.nullifier_next_value = valid.nullifier_low_value;
    setup.assert_inputs_rejected(inputs, failed);

    // A low leaf that is not in the tree.
    let mut inputs = valid.clone();
    inputs.nullifier_low_path[0][31] ^= 1;
    setup.assert_inputs_rejected(inputs, failed);

    // A low leaf index beyond the 40-level tree.
    let mut inputs = valid;
    inputs.nullifier_low_path_index = 1 << 40;
    setup.assert_inputs_rejected(inputs, failed);
}

/// A policy-ring UTXO commits a non-default `ring_hash`, which the withdrawal
/// never hashes.
#[test]
fn ring_utxo_is_rejected() {
    let mut setup = Setup::new();
    let pool = &mut setup.pool;
    pool.rpc.load_ring_test_program().unwrap();
    let ring_config = pool
        .rpc
        .create_ring_config(&pool.authority, &pool.authority.pubkey())
        .unwrap();
    pool.rpc
        .set_ring_activation(&pool.authority, &ring_config, true, true)
        .unwrap();

    let owner = pool.funded_signer(2_000_000_000);
    let nullifier_key = ShieldedKeypair::from_keypair(&owner)
        .unwrap()
        .nullifier_key();
    let owner_hash = spr_keypair::hash::owner_hash(
        &spr_keypair::PublicKey::from_ed25519(&owner.pubkey().to_bytes()),
        &nullifier_key.pubkey().unwrap(),
    )
    .unwrap();
    let blinding = [0x22u8; 32];
    let owner_utxo_hash = Poseidon::hashv(&[&owner_hash, &blinding]).unwrap();
    let amount = 300_000;
    let deposit = pool
        .rpc
        .ring_sol_shield_data(amount, [9; 32], owner_utxo_hash);
    let event = pool
        .rpc
        .ring_deposit(&pool.tree, &owner, &deposit)
        .expect("ring deposit");
    let ring_utxo = Deposited {
        tree_id: setup.deposited.tree_id,
        leaf_index: setup.trees.append_utxo(&event.utxo_hash),
        amount,
        blinding,
        nullifier_secret: nullifier_secret(&nullifier_key),
        nullifier: nullifier_key
            .nullifier(&event.utxo_hash, &blinding)
            .unwrap(),
        owner,
    };

    setup.assert_leaf_not_withdrawable(&ring_utxo);
}

/// A leaf hashed under `DUMMY_DOMAIN` with an otherwise valid preimage is not
/// reproduced, because the withdrawal hashes under `UTXO_DOMAIN` only.
#[test]
fn dummy_domain_leaf_is_rejected() {
    let mut setup = Setup::new();
    let owner = setup.pool.funded_signer(1_000_000_000);
    let secret = nullifier_secret(
        &ShieldedKeypair::from_keypair(&owner)
            .unwrap()
            .nullifier_key(),
    );
    let amount = 100_000u64;
    let blinding = [0x13u8; 32];

    let nullifier_pk = Poseidon::hashv(&[&secret]).unwrap();
    let owner_identity = solana_owner_identity(owner.pubkey().as_array()).unwrap();
    let owner_hash = Poseidon::hashv(&[&owner_identity, &nullifier_pk]).unwrap();
    let owner_utxo_hash = Poseidon::hashv(&[&owner_hash, &blinding]).unwrap();
    let leaf = Poseidon::hashv(&[
        &fe(u64::from(DUMMY_DOMAIN)),
        &fe(u64::from(setup.deposited.tree_id)),
        &SOL_ASSET_FIELD,
        &fe(amount),
        &[0u8; 32],
        &Poseidon::zero_bytes()[1],
        &owner_utxo_hash,
    ])
    .unwrap();

    // No instruction appends a dummy-domain leaf on request, so write it into
    // the tree account directly.
    let mut tree_account = setup.pool.rpc.svm.get_account(&setup.pool.tree).unwrap();
    {
        let mut tree =
            TreeAccount::from_bytes(&mut tree_account.data, setup.pool.tree.to_bytes()).unwrap();
        let slot = tree.utxo_tree().last_update_slot + 1;
        tree.utxo_tree().append(leaf, slot).unwrap();
    }
    setup
        .pool
        .rpc
        .svm
        .set_account(setup.pool.tree, tree_account)
        .unwrap();

    let dummy = Deposited {
        tree_id: setup.deposited.tree_id,
        leaf_index: setup.trees.append_utxo(&leaf),
        amount,
        blinding,
        nullifier_secret: secret,
        nullifier: Poseidon::hashv(&[&leaf, &blinding, &secret]).unwrap(),
        owner,
    };

    setup.assert_leaf_not_withdrawable(&dummy);
}

/// Paying an interface account itself would spend the UTXO and leave its value
/// in the pool.
#[test]
fn interface_as_recipient_is_rejected() {
    let mut setup = Setup::new();
    let mut withdraw =
        setup
            .deposited
            .withdraw(&setup.pool, &setup.trees, &setup.payer, setup.settlement);

    withdraw.settlement = PublicWithdrawSettlement::Sol {
        recipient: SOL_INTERFACE_PUBKEY,
    };
    setup.assert_rejected(&withdraw, ShieldedPoolError::InvalidSettlementAccounts);

    let (mint, _, _) = register_mint(&mut setup.pool);
    let (spl_interface, _) = pda::spl_interface_with_bump(&mint);
    withdraw.settlement = PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
        mint,
        recipient_token_account: spl_interface,
        token_program: SprProgramTest::token_program_id(),
    });
    setup.assert_rejected(&withdraw, ShieldedPoolError::InvalidSettlementAccounts);
}

#[test]
fn paused_tree_is_rejected() {
    let mut setup = Setup::new();
    let inputs = setup.inputs();
    setup
        .pool
        .rpc
        .pause_tree(&setup.pool.authority, &setup.pool.tree, true)
        .expect("pause tree");
    setup.assert_inputs_rejected(inputs, ShieldedPoolError::TreePaused);
}

/// The nullifier queue refuses a nullifier it already holds, whichever
/// instruction queued it first.
#[test]
fn a_withdrawn_utxo_cannot_be_spent_again() {
    let mut setup = Setup::new();
    let withdraw =
        setup
            .deposited
            .withdraw(&setup.pool, &setup.trees, &setup.payer, setup.settlement);
    send(
        &mut setup.pool.rpc,
        &setup.payer,
        &setup.deposited.owner,
        withdraw.instruction(),
    )
    .expect("first withdraw");

    setup.assert_rejected(&withdraw, ShieldedPoolError::NullifierAlreadyQueued);

    // The queue check runs before the proof is verified, so a zeroed proof
    // reaches it.
    let transact = Transact {
        payer: setup.payer.pubkey(),
        input_trees: vec![setup.pool.tree],
        output_tree: setup.pool.tree,
        owner_signers: vec![setup.deposited.owner.pubkey()],
        interface_transfer_accounts: Vec::new(),
        data: TransactIxData {
            proof: TransactProof::zeroed(),
            expiry_unix_ts: u64::MAX,
            private_tx_hash: [0u8; 32],
            circuit: CircuitId::ConfidentialSigner(1, 2, N_PUBLIC_SLOTS as u8),
            tx_viewing_pk: [0u8; 33],
            salt: [0u8; 16],
            inputs: vec![input_utxo(setup.deposited.nullifier)],
            interface_transfers: Vec::new(),
            data_hash: None,
            ring_data_hash: None,
            outputs: vec![inline_output(fe(11), fe(11)), inline_output(fe(12), fe(12))],
            messages: Vec::new(),
            tree_contexts: single_tree_context(0),
        },
    }
    .instruction();
    assert_rejected(
        send(
            &mut setup.pool.rpc,
            &setup.payer,
            &setup.deposited.owner,
            transact,
        ),
        ShieldedPoolError::NullifierAlreadyQueued,
    );
}

/// A nullifier another instruction spent stays unspendable across its whole
/// life: while its PDA is open, and after the forester inserted it into the
/// nullifier tree and the PDA was closed.
#[test]
fn a_nullifier_spent_elsewhere_cannot_be_withdrawn() {
    let mut setup = Setup::new();
    let nullifier = setup.deposited.nullifier;
    let stale_inputs = setup.inputs();

    // Stand in for a `transact` that spent the UTXO: its nullifier PDA exists.
    let (nullifier_pda, _) = pda::nullifier_pda(&setup.pool.tree, &nullifier);
    let mut pda_data = vec![0u8; NULLIFIER_PDA_SIZE];
    NullifierPda {
        queue_index: 1,
        tree_id: setup.deposited.tree_id,
    }
    .write_to(&mut pda_data)
    .unwrap();
    setup
        .pool
        .rpc
        .svm
        .set_account(
            nullifier_pda,
            solana_account::Account {
                lamports: nullifier_pda_rent(&setup.pool.rpc).expect("pda rent"),
                data: pda_data,
                owner: spr_interface::PROGRAM_ID_PUBKEY,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    setup.assert_inputs_rejected(
        stale_inputs.clone(),
        ShieldedPoolError::NullifierAlreadyQueued,
    );

    // Stand in for the forester batch: the nullifier is in the tree, its root
    // is current, and the close watermark has passed its queue index.
    setup
        .trees
        .nullifier
        .append(&BigUint::from_bytes_be(&nullifier))
        .expect("append nullifier");
    let nullifier_root = setup.trees.nullifier.root();
    let mut tree_account = setup.pool.rpc.svm.get_account(&setup.pool.tree).unwrap();
    {
        let mut tree =
            TreeAccount::from_bytes(&mut tree_account.data, setup.pool.tree.to_bytes()).unwrap();
        tree.record_nullifier_pdas_created(1);
        let nullifier_tree = tree.nullifier_tree();
        nullifier_tree.root_history.roots[0] = nullifier_root;
        nullifier_tree.root_history.current_index = 1;
        nullifier_tree.close_before_index = 10;
    }
    setup
        .pool
        .rpc
        .svm
        .set_account(setup.pool.tree, tree_account)
        .unwrap();
    let close = CloseNullifierPdas {
        authority: setup.pool.authority.pubkey(),
        tree: setup.pool.tree,
        reimbursement_recipient: setup.payer.pubkey(),
        nullifiers: vec![nullifier],
    }
    .instruction();
    setup
        .pool
        .rpc
        .create_and_send_transaction_with_budget(
            &[close],
            &setup.payer.pubkey(),
            &[&setup.payer, &setup.pool.authority],
            ComputeBudgetConfig::new(200_000),
        )
        .expect("close nullifier PDA");
    assert_nullifier_pdas_absent(&setup.pool.rpc, &setup.pool.tree, &[nullifier])
        .expect("nullifier pda absent");

    let failed = ShieldedPoolError::NullifierNonInclusionVerificationFailed;
    // The proof made before the batch no longer matches the nullifier root.
    setup.assert_inputs_rejected(stale_inputs.clone(), failed);

    // The nullifier's own leaf is in the tree, but a value equal to the low
    // bound is not inside the open range.
    let mut own_leaf = stale_inputs;
    own_leaf.nullifier_low_value = nullifier;
    own_leaf.nullifier_low_path_index = 1;
    own_leaf.nullifier_low_path = path(
        &setup
            .trees
            .nullifier
            .merkle_tree
            .get_proof_of_leaf(1, true)
            .unwrap(),
    );
    setup.assert_inputs_rejected(own_leaf, failed);
}

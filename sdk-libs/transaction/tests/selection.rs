//! Which UTXOs a spend takes: largest first, at most `MAX_SPEND_INPUTS` from
//! at most `MAX_INPUT_TREES` trees, leaving out excluded and zero-amount UTXOs.
//! Which a merge takes: the smallest plain UTXOs of one tree.
mod common;

use std::collections::HashSet;

use common::{keypair, wallet_utxo};
use solana_address::Address;
use spr_interface::MAX_INPUT_TREES;
use spr_transaction::{
    error::TransactionError,
    instructions::{merge::MAX_PLAIN_MERGE_INPUTS, transact::MAX_SPEND_INPUTS},
    max_spend_inputs_for_outputs, max_spendable_amount, select_merge, select_spend,
    select_spend_excluding, select_spend_with_limit, Mint, WalletUtxo,
};

const TOKEN: Mint = Mint::new(Address::new_from_array([7; 32]), 2);

fn amounts(utxos: &[WalletUtxo]) -> Vec<u64> {
    utxos.iter().map(|utxo| utxo.utxo.amount).collect()
}

#[test]
fn takes_the_largest_utxos_of_the_asset_until_the_amount_is_covered() {
    let owner = keypair(1);
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 20, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 50, 0, 2),
        wallet_utxo(&owner, Mint::SOL, 30, 0, 3),
        wallet_utxo(&owner, TOKEN, 500, 0, 4),
    ];
    let select = |amount| select_spend(&wallet, Mint::SOL.asset, amount);
    assert_eq!(amounts(&select(40).unwrap()), [50]);
    assert_eq!(amounts(&select(60).unwrap()), [50, 30]);
    assert_eq!(
        select(101),
        Err(TransactionError::InsufficientBalance {
            requested: 101,
            available: 100,
        })
    );
    assert_eq!(select(0), Err(TransactionError::ZeroSpendAmount));
    assert_eq!(
        amounts(&select_spend(&wallet, TOKEN.asset, 500).unwrap()),
        [500]
    );
}

#[test]
fn leaves_out_excluded_utxos() {
    let owner = keypair(1);
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 50, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 30, 0, 2),
        wallet_utxo(&owner, Mint::SOL, 20, 0, 3),
    ];
    let excluded = HashSet::from([wallet[0].nullifier]);
    let select = |amount| select_spend_excluding(&wallet, Mint::SOL.asset, amount, &excluded);
    assert_eq!(amounts(&select(40).unwrap()), [30, 20]);
    assert_eq!(
        select(60),
        Err(TransactionError::SpendNeedsExcludedUtxos { amount: 60 })
    );
    assert_eq!(
        select(101),
        Err(TransactionError::InsufficientBalance {
            requested: 101,
            available: 50,
        })
    );

    // With every UTXO excluded, nothing is left: the excluded UTXOs are needed.
    let only = vec![wallet_utxo(&owner, Mint::SOL, 100, 0, 4)];
    let excluded = HashSet::from([only[0].nullifier]);
    assert_eq!(
        select_spend_excluding(&only, Mint::SOL.asset, 50, &excluded),
        Err(TransactionError::SpendNeedsExcludedUtxos { amount: 50 })
    );
}

#[test]
fn leaves_out_zero_amount_and_ring_bound_utxos() {
    let owner = keypair(1);
    let mut ring_bound = wallet_utxo(&owner, Mint::SOL, 1_000, 0, 1);
    ring_bound.utxo.ring_program_id = Some(Address::new_from_array([9; 32]));
    let mut ring_data = wallet_utxo(&owner, Mint::SOL, 1_000, 0, 2);
    ring_data.ring_data_hash = Some([5; 32]);
    let wallet = vec![
        ring_bound,
        ring_data,
        wallet_utxo(&owner, Mint::SOL, 0, 0, 3),
        wallet_utxo(&owner, Mint::SOL, 10, 0, 4),
    ];
    let select = |amount| select_spend(&wallet, Mint::SOL.asset, amount);
    assert_eq!(amounts(&select(10).unwrap()), [10]);
    assert_eq!(
        select(11),
        Err(TransactionError::InsufficientBalance {
            requested: 11,
            available: 10,
        })
    );
    assert_eq!(
        select_spend(&wallet[..3], Mint::SOL.asset, 1),
        Err(TransactionError::NoSpendableBalance {
            asset: Mint::SOL.asset
        })
    );
}

#[test]
fn spans_at_most_max_input_trees() {
    let owner = keypair(1);
    let tree_count = u16::try_from(MAX_INPUT_TREES + 1).unwrap();
    let wallet: Vec<_> = (0..tree_count)
        .map(|tree| wallet_utxo(&owner, Mint::SOL, 10, tree, u8::try_from(tree).unwrap()))
        .collect();
    let fits = 10 * u64::try_from(MAX_INPUT_TREES).unwrap();
    let selected = select_spend(&wallet, Mint::SOL.asset, fits).unwrap();
    let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
    assert_eq!(trees.len(), MAX_INPUT_TREES);
    assert_eq!(
        select_spend(&wallet, Mint::SOL.asset, fits + 1),
        Err(TransactionError::TooManyInputTrees {
            got: MAX_INPUT_TREES + 1,
            max: MAX_INPUT_TREES,
        })
    );
}

#[test]
fn a_merge_takes_the_smallest_plain_utxos_of_the_fuller_tree() {
    let owner = keypair(1);
    let mut with_data = wallet_utxo(&owner, Mint::SOL, 1, 0, 9);
    with_data.data_hash = Some([4; 32]);
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 30, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 10, 0, 2),
        wallet_utxo(&owner, Mint::SOL, 20, 0, 3),
        wallet_utxo(&owner, Mint::SOL, 0, 0, 4),
        with_data,
        wallet_utxo(&owner, TOKEN, 5, 0, 5),
        wallet_utxo(&owner, Mint::SOL, 5, 1, 6),
        wallet_utxo(&owner, Mint::SOL, 6, 1, 7),
    ];
    let none = HashSet::new();
    let merged = select_merge(&wallet, Mint::SOL.asset, 8, &none).unwrap();
    assert_eq!(amounts(&merged), [10, 20, 30]);
    assert!(merged.iter().all(|utxo| utxo.tree_id() == 0));
    // At most `max_inputs`, the smallest kept.
    let merged = select_merge(&wallet, Mint::SOL.asset, 2, &none).unwrap();
    assert_eq!(amounts(&merged), [10, 20]);
    // Excluded UTXOs leave tree 0 with one; tree 1 has two.
    let excluded = HashSet::from([wallet[0].nullifier, wallet[1].nullifier]);
    let merged = select_merge(&wallet, Mint::SOL.asset, 8, &excluded).unwrap();
    assert_eq!(amounts(&merged), [5, 6]);
    assert!(merged.iter().all(|utxo| utxo.tree_id() == 1));
}

#[test]
fn a_tie_between_trees_goes_to_the_lower_tree() {
    let owner = keypair(1);
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 1, 3, 1),
        wallet_utxo(&owner, Mint::SOL, 2, 3, 2),
        wallet_utxo(&owner, Mint::SOL, 3, 2, 3),
        wallet_utxo(&owner, Mint::SOL, 4, 2, 4),
    ];
    let merged = select_merge(&wallet, Mint::SOL.asset, 8, &HashSet::new()).unwrap();
    assert!(merged.iter().all(|utxo| utxo.tree_id() == 2));
}

#[test]
fn a_merge_takes_at_most_the_inputs_one_transaction_holds() {
    let owner = keypair(1);
    let wallet: Vec<_> = (0..60u8)
        .map(|nonce| wallet_utxo(&owner, Mint::SOL, 100 - u64::from(nonce), 0, nonce))
        .collect();
    let merged = select_merge(&wallet, Mint::SOL.asset, usize::MAX, &HashSet::new()).unwrap();
    assert_eq!(merged.len(), MAX_PLAIN_MERGE_INPUTS);
    assert_eq!(merged[0].utxo.amount, 41);
}

#[test]
fn nothing_to_merge_below_two_utxos_on_a_tree() {
    let owner = keypair(1);
    let wallet = [
        wallet_utxo(&owner, Mint::SOL, 10, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 10, 1, 2),
    ];
    for (utxos, asset) in [
        (&wallet[..], Mint::SOL.asset),
        (&wallet[..1], Mint::SOL.asset),
        (&wallet[..], TOKEN.asset),
    ] {
        assert_eq!(
            select_merge(utxos, asset, 8, &HashSet::new()),
            Err(TransactionError::NothingToMerge { asset })
        );
    }
    // A merge of fewer than two is no merge, whatever `max_inputs` allows.
    let one_tree = [
        wallet_utxo(&owner, Mint::SOL, 10, 0, 3),
        wallet_utxo(&owner, Mint::SOL, 20, 0, 4),
    ];
    for max_inputs in [0, 1] {
        assert_eq!(
            select_merge(&one_tree, Mint::SOL.asset, max_inputs, &HashSet::new()),
            Err(TransactionError::NothingToMerge {
                asset: Mint::SOL.asset
            })
        );
    }
}

#[test]
fn needs_a_merge_beyond_max_spend_inputs() {
    let owner = keypair(1);
    let count = u8::try_from(MAX_SPEND_INPUTS + 1).unwrap();
    let wallet: Vec<_> = (1..=count)
        .map(|nonce| wallet_utxo(&owner, Mint::SOL, 10, 0, nonce))
        .collect();
    let amount = 10 * u64::from(count);
    assert_eq!(
        select_spend(&wallet, Mint::SOL.asset, amount),
        Err(TransactionError::SpendNeedsMerge {
            amount,
            max_inputs: MAX_SPEND_INPUTS
        })
    );
}

#[test]
fn a_merge_is_reported_even_when_excluded_utxos_would_cover_the_amount() {
    let owner = keypair(1);
    let count = u8::try_from(MAX_SPEND_INPUTS + 1).unwrap();
    let large = wallet_utxo(&owner, Mint::SOL, 100, 0, count + 1);
    let excluded = HashSet::from([large.nullifier]);
    let mut wallet: Vec<_> = (1..=count)
        .map(|nonce| wallet_utxo(&owner, Mint::SOL, 10, 0, nonce))
        .collect();
    wallet.push(large);
    let amount = 10 * u64::from(count);
    assert_eq!(
        select_spend_excluding(&wallet, Mint::SOL.asset, amount, &excluded),
        Err(TransactionError::SpendNeedsMerge {
            amount,
            max_inputs: MAX_SPEND_INPUTS
        })
    );
}

/// Selecting native signers happens before encryption, while padding can still
/// choose the proof rail's key shape.
#[test]
fn transaction_signers_choose_the_rail_before_padding() {
    use spr_transaction::instructions::transact::ConfidentialTransaction;

    let owner = keypair(21);
    let owner_address =
        Address::new_from_array(owner.signing_pubkey().confidential_view_tag().unwrap());
    let relayer = Address::new_from_array([22; 32]);
    let input = wallet_utxo(&owner, Mint::SOL, 10, 0, 1);
    let build = || {
        let mut transaction = ConfidentialTransaction::new(vec![input.clone()], relayer).unwrap();
        transaction
            .transfer_sol(&owner.shielded_address().unwrap(), 4)
            .unwrap();
        transaction
    };
    for (signers, expected) in [
        (vec![relayer], (2, 8)),
        (vec![relayer, owner_address], (1, 2)),
    ] {
        let prepared = build()
            .with_transaction_signers(&signers)
            .encrypt(&owner)
            .unwrap();
        assert_eq!(
            (prepared.input_utxos.len(), prepared.output_utxos.len()),
            expected
        );
    }
    let default = build().encrypt(&owner).unwrap();
    assert_eq!(
        (default.input_utxos.len(), default.output_utxos.len()),
        (1, 2)
    );
}

#[test]
fn selecting_eddsa_refuses_an_already_padded_signer_only_shape() {
    use spr_transaction::instructions::transact::{ConfidentialTransaction, Shape};

    let owner = keypair(23);
    let relayer = Address::new_from_array([24; 32]);
    let mut transaction =
        ConfidentialTransaction::new(vec![wallet_utxo(&owner, Mint::SOL, 10, 0, 1)], relayer)
            .unwrap();
    transaction
        .transfer_sol(&owner.shielded_address().unwrap(), 4)
        .unwrap();
    transaction
        .pad_utxos(Shape::IN1_OUT2, &owner.shielded_address().unwrap())
        .unwrap();
    assert!(matches!(
        transaction
            .with_transaction_signers(&[relayer])
            .encrypt(&owner),
        Err(TransactionError::UnsupportedShape { n_in: 1, n_out: 2 })
    ));
}

#[test]
fn custom_ring_shape_selection_keeps_its_existing_keys() {
    use spr_transaction::instructions::transact::ConfidentialTransaction;

    let owner = keypair(25);
    let payer = Address::new_from_array([26; 32]);
    let ring = Address::new_from_array([27; 32]);
    let mut transaction = ConfidentialTransaction::new_with_ring(
        vec![wallet_utxo(&owner, Mint::SOL, 10, 0, 1)],
        payer,
        ring,
    )
    .unwrap()
    .with_transaction_signers(&[payer]);
    transaction
        .transfer_sol(&owner.shielded_address().unwrap(), 4)
        .unwrap();
    let prepared = transaction.encrypt(&owner).unwrap();
    assert_eq!(
        (prepared.input_utxos.len(), prepared.output_utxos.len()),
        (1, 2)
    );
}

#[test]
fn multi_tree_selection_and_max_spendable_agree_across_compatible_trees() {
    let owner = keypair(31);
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 800, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 700, 1, 2),
        wallet_utxo(&owner, Mint::SOL, 600, 2, 3),
        wallet_utxo(&owner, Mint::SOL, 500, 0, 4),
    ];
    let excluded = HashSet::new();

    // Best 2-tree combination is trees {0, 1}: 800 + 500 + 700 = 2_000.
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, 4),
        2_000
    );

    // Selecting any amount up to 2_000 picks compatible trees instead of failing
    // greedily on {800 (tree 0), 700 (tree 1), 600 (tree 2)}.
    for requested in [1_950, 2_000] {
        let selected =
            select_spend_with_limit(&wallet, Mint::SOL.asset, requested, &excluded, 4).unwrap();
        let sum: u64 = selected.iter().map(|u| u.utxo.amount).sum();
        assert!(sum >= requested);
        let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
        assert!(trees.len() <= MAX_INPUT_TREES);
    }

    assert_eq!(
        select_spend_with_limit(&wallet, Mint::SOL.asset, 2_001, &excluded, 4),
        Err(TransactionError::TooManyInputTrees {
            got: 3,
            max: MAX_INPUT_TREES,
        })
    );

    // Respects max_inputs cap and excluded UTXOs.
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, 2),
        1_500
    );
    let excluded_800 = HashSet::from([wallet[0].nullifier]);
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded_800, 4),
        1_300
    );

    // Supported output widths map to protocol input caps.
    assert!(max_spend_inputs_for_outputs(2) >= max_spend_inputs_for_outputs(16));
    assert!(max_spend_inputs_for_outputs(16) > 0);
    assert_eq!(max_spend_inputs_for_outputs(17), 0);
}

#[test]
fn multi_tree_fallback_prefers_fewest_inputs_over_highest_tree_balance() {
    use spr_transaction::instructions::transact::ConfidentialTransaction;

    let owner = keypair(32);
    let recipient_a = keypair(33).shielded_address().unwrap();
    let recipient_b = keypair(34).shielded_address().unwrap();
    let payer = Address::new_from_array([35; 32]);

    // Greedy for 2,000 takes [1,000 (tree 1), 900 (tree 2), 800 (tree 0)] -> 3 trees.
    // Trees {0, 1} cover 2,000 in 3 inputs (1,000 + 800 + 200).
    // Trees {3, 4} hold the highest 2-tree total (40 * 56 = 2,240), but covering
    // 2,000 from {3, 4} takes 36 inputs, which cannot fit a 2-recipient spend.
    let mut wallet = vec![
        wallet_utxo(&owner, Mint::SOL, 800, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 200, 0, 2),
        wallet_utxo(&owner, Mint::SOL, 1_000, 1, 3),
        wallet_utxo(&owner, Mint::SOL, 900, 2, 4),
    ];
    for nonce in 0..20u8 {
        wallet.push(wallet_utxo(&owner, Mint::SOL, 56, 3, 10 + nonce));
        wallet.push(wallet_utxo(&owner, Mint::SOL, 56, 4, 40 + nonce));
    }

    let excluded = HashSet::new();
    // max_spendable_amount still reports the maximum 2-tree balance ({3, 4} = 2,240),
    // and select_spend can still cover that full maximum.
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, MAX_SPEND_INPUTS),
        2_240
    );
    assert_eq!(
        select_spend(&wallet, Mint::SOL.asset, 2_240).unwrap().len(),
        40
    );

    // Default MAX_SPEND_INPUTS (40) picks the same 3-input pair {0, 1} as limit 3,
    // instead of 36 inputs from {3, 4}.
    let selected = select_spend(&wallet, Mint::SOL.asset, 2_000).unwrap();
    assert_eq!(amounts(&selected), [1_000, 800, 200]);
    assert_eq!(
        select_spend_with_limit(&wallet, Mint::SOL.asset, 2_000, &excluded, 3).unwrap(),
        selected
    );

    // Splitting 2,000 across two recipients encrypts cleanly with the 3 selected inputs.
    let mut tx = ConfidentialTransaction::new(selected, payer).unwrap();
    tx.transfer_sol(&recipient_a, 1_000).unwrap();
    tx.transfer_sol(&recipient_b, 1_000).unwrap();
    let prepared = tx.encrypt(&owner).unwrap();
    assert_eq!(prepared.input_utxos.len(), 3);
}

#[test]
fn overflowing_wallet_balance_aligns_max_spendable_and_selection() {
    use spr_transaction::instructions::transact::ConfidentialTransaction;

    let owner = keypair(36);
    let recipient = keypair(37).shielded_address().unwrap();
    let payer = Address::new_from_array([38; 32]);
    let excluded = HashSet::new();

    // Total wallet balance overflows u64, yet every spend up to u64::MAX fits [u64::MAX].
    let wallet = vec![
        wallet_utxo(&owner, Mint::SOL, u64::MAX, 0, 1),
        wallet_utxo(&owner, Mint::SOL, 1, 0, 2),
    ];
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, 2),
        u64::MAX
    );
    assert_eq!(
        amounts(&select_spend(&wallet, Mint::SOL.asset, 1).unwrap()),
        [u64::MAX]
    );
    assert_eq!(
        amounts(&select_spend(&wallet, Mint::SOL.asset, u64::MAX).unwrap()),
        [u64::MAX]
    );
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, 0),
        0
    );
    assert_eq!(
        select_spend_with_limit(&wallet, Mint::SOL.asset, 1, &excluded, 0),
        Err(TransactionError::SpendNeedsMerge {
            amount: 1,
            max_inputs: 0,
        })
    );

    // Excluding u64::MAX leaves 1 free; requesting 2 reports SpendNeedsExcludedUtxos
    // even though the full wallet balance overflows u64.
    let exclude_max = HashSet::from([wallet[0].nullifier]);
    assert_eq!(
        max_spendable_amount(&wallet, Mint::SOL.asset, &exclude_max, 2),
        1
    );
    assert_eq!(
        amounts(&select_spend_excluding(&wallet, Mint::SOL.asset, 1, &exclude_max).unwrap()),
        [1]
    );
    assert_eq!(
        select_spend_excluding(&wallet, Mint::SOL.asset, 2, &exclude_max),
        Err(TransactionError::SpendNeedsExcludedUtxos { amount: 2 })
    );

    // Selected inputs whose sum exceeds u64::MAX still yield valid u64 change.
    let overflowing_cover = vec![
        wallet_utxo(&owner, Mint::SOL, u64::MAX - 10, 0, 3),
        wallet_utxo(&owner, Mint::SOL, 20, 0, 4),
    ];
    assert_eq!(
        max_spendable_amount(&overflowing_cover, Mint::SOL.asset, &excluded, 2),
        u64::MAX
    );
    let selected = select_spend(&overflowing_cover, Mint::SOL.asset, u64::MAX).unwrap();
    assert_eq!(amounts(&selected), [u64::MAX - 10, 20]);
    let mut tx = ConfidentialTransaction::new(selected, payer).unwrap();
    tx.transfer_sol(&recipient, u64::MAX).unwrap();
    let prepared = tx.encrypt(&owner).unwrap();
    let mut out_amounts: Vec<u64> = prepared.output_utxos.iter().map(|o| o.amount).collect();
    out_amounts.sort_unstable();
    assert_eq!(out_amounts, [10, u64::MAX]);

    // Multi-tree fallback also handles sums exceeding u64::MAX and breaks ties
    // by exact u128 covered sum: {0, 1} covers u64::MAX + 500 vs {0, 2}'s u64::MAX + 400.
    let third = u64::MAX / 3;
    assert_eq!(third * 3, u64::MAX);
    let multi_tree = vec![
        wallet_utxo(&owner, Mint::SOL, third + 100, 0, 10),
        wallet_utxo(&owner, Mint::SOL, third + 100, 0, 11),
        wallet_utxo(&owner, Mint::SOL, third + 100, 0, 12),
        wallet_utxo(&owner, Mint::SOL, third + 300, 1, 13),
        wallet_utxo(&owner, Mint::SOL, third + 200, 2, 14),
    ];
    assert_eq!(
        max_spendable_amount(&multi_tree, Mint::SOL.asset, &excluded, 3),
        u64::MAX
    );
    let selected =
        select_spend_with_limit(&multi_tree, Mint::SOL.asset, u64::MAX, &excluded, 3).unwrap();
    assert_eq!(amounts(&selected), [third + 300, third + 100, third + 100]);
    let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
    assert_eq!(trees, HashSet::from([0, 1]));
    let mut tx = ConfidentialTransaction::new(selected, payer).unwrap();
    tx.transfer_sol(&recipient, u64::MAX).unwrap();
    let prepared = tx.encrypt(&owner).unwrap();
    let mut out_amounts: Vec<u64> = prepared
        .output_utxos
        .iter()
        .filter(|o| o.amount > 0)
        .map(|o| o.amount)
        .collect();
    out_amounts.sort_unstable();
    assert_eq!(out_amounts, [500, u64::MAX]);
}

#[test]
fn multi_tree_selection_groups_top_cap_per_tree_deterministically() {
    let owner = keypair(39);
    let template = wallet_utxo(&owner, Mint::SOL, 1, 0, 1);
    let mut next_id = 0u64;
    let mut make_note = |amount: u64, tree_id: u16| {
        next_id += 1;
        let mut note = template.clone();
        note.utxo.amount = amount;
        note.tree_id = tree_id;
        note.leaf_index = next_id;
        note.nullifier[..8].copy_from_slice(&next_id.to_le_bytes());
        note
    };

    // Equal (count, sum) ties in fallback go to the lowest sorted tree IDs
    // regardless of wallet order.
    let tied_forward = vec![
        make_note(500, 2),
        make_note(500, 1),
        make_note(500, 0),
        make_note(100, 0),
    ];
    let mut tied_reversed = tied_forward.clone();
    tied_reversed.reverse();
    let excluded = HashSet::new();
    for wallet in [&tied_forward, &tied_reversed] {
        let selected =
            select_spend_with_limit(wallet, Mint::SOL.asset, 1_100, &excluded, 4).unwrap();
        assert_eq!(amounts(&selected), [500, 500, 100]);
        let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
        assert_eq!(trees, HashSet::from([0, 1]));
    }

    // Many trees with more UTXOs than `cap` per tree: trees 0..120 each hold 60
    // small notes (60 * 10 = 600, top-4 total = 40), while trees 120 and 121 hold
    // fewer notes with larger top-4 totals (2 * 900 = 1_800 and 1 * 800 + 2 * 500 = 1_800),
    // and tree 122 holds [950] to force the 3-tree greedy fallback for 2_600.
    let mut large_wallet = Vec::with_capacity(120 * 60 + 6);
    for tree in 0..120u16 {
        for _ in 0..60 {
            large_wallet.push(make_note(10, tree));
        }
    }
    large_wallet.push(make_note(900, 120));
    large_wallet.push(make_note(900, 120));
    large_wallet.push(make_note(800, 121));
    large_wallet.push(make_note(500, 121));
    large_wallet.push(make_note(500, 121));
    large_wallet.push(make_note(950, 122));

    // Top 4 inputs across 2 trees: {120, 121} = 900 + 900 + 800 + 500 = 3_100
    // ({120, 122} only has 3 inputs totaling 2_750).
    assert_eq!(
        max_spendable_amount(&large_wallet, Mint::SOL.asset, &excluded, 4),
        3_100
    );

    // Greedy for 2_750 takes [950 (122), 900 (120), 900 (120)] -> 2 trees (succeeds).
    // Greedy for 2_800 takes [950 (122), 900 (120), 900 (120), 800 (121)] -> 3 trees;
    // fallback picks {120, 121} = [900, 900, 800, 500] = 3_100.
    let selected =
        select_spend_with_limit(&large_wallet, Mint::SOL.asset, 2_800, &excluded, 4).unwrap();
    assert_eq!(amounts(&selected), [900, 900, 800, 500]);
    let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
    assert_eq!(trees, HashSet::from([120, 121]));

    // Beyond the best 2-tree total fails cleanly with TooManyInputTrees.
    assert_eq!(
        select_spend_with_limit(&large_wallet, Mint::SOL.asset, 3_101, &excluded, 4),
        Err(TransactionError::TooManyInputTrees {
            got: 3,
            max: MAX_INPUT_TREES,
        })
    );

    // Equal-total trees exercise unpruned pair merging across all pairs while
    // retaining only the top `cap` notes per tree.
    let mut uniform_wallet = Vec::with_capacity(80 * 60);
    for tree in 0..80u16 {
        for i in 0..60u64 {
            uniform_wallet.push(make_note(100 + (i % 3), tree));
        }
    }
    // Each tree's top 40 notes are twenty 102s and twenty 101s; across two trees
    // the top 40 are all forty 102s = 4_080.
    assert_eq!(
        max_spendable_amount(&uniform_wallet, Mint::SOL.asset, &excluded, 40),
        4_080
    );
    let selected =
        select_spend_with_limit(&uniform_wallet, Mint::SOL.asset, 4_080, &excluded, 40).unwrap();
    assert_eq!(selected.len(), 40);
    assert!(selected.iter().all(|u| u.utxo.amount == 102));
    let trees: HashSet<u16> = selected.iter().map(WalletUtxo::tree_id).collect();
    assert_eq!(trees, HashSet::from([0, 1]));
}

#[test]
fn pruned_multi_tree_search_matches_exhaustive_oracle_including_overflows() {
    let owner = keypair(40);
    let template = wallet_utxo(&owner, Mint::SOL, 1, 0, 1);
    let mut state = 0x5eed_cafe_1234_5678u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut next_id = 0u64;
    let mut make_note = |amount: u64, tree_id: u16| {
        next_id += 1;
        let mut note = template.clone();
        note.utxo.amount = amount;
        note.tree_id = tree_id;
        note.leaf_index = next_id;
        note.nullifier[..8].copy_from_slice(&next_id.to_le_bytes());
        note
    };

    // Brute-force oracle over all subsets of <= MAX_INPUT_TREES trees.
    let oracle_max = |free: &[&WalletUtxo], cap: usize| -> u64 {
        if cap == 0 || free.is_empty() {
            return 0;
        }
        let mut tree_ids: Vec<u16> = free.iter().map(|u| u.tree_id()).collect();
        tree_ids.sort_unstable();
        tree_ids.dedup();
        let top_sum = |allowed: &[u16]| -> u128 {
            let mut vals: Vec<u64> = free
                .iter()
                .filter(|u| allowed.contains(&u.tree_id()))
                .map(|u| u.utxo.amount)
                .collect();
            vals.sort_unstable_by(|a, b| b.cmp(a));
            vals.into_iter().take(cap).map(u128::from).sum()
        };
        let mut best = 0u128;
        if tree_ids.len() <= MAX_INPUT_TREES {
            best = top_sum(&tree_ids);
        } else {
            assert_eq!(MAX_INPUT_TREES, 2);
            for i in 0..tree_ids.len() {
                for j in (i + 1)..tree_ids.len() {
                    best = best.max(top_sum(&[tree_ids[i], tree_ids[j]]));
                }
            }
        }
        u64::try_from(best).unwrap_or(u64::MAX)
    };
    let oracle_best_cover = |free: &[&WalletUtxo], target: u64, cap: usize| -> (usize, u128) {
        let mut tree_ids: Vec<u16> = free.iter().map(|u| u.tree_id()).collect();
        tree_ids.sort_unstable();
        tree_ids.dedup();
        let cover = |allowed: &[u16]| -> Option<(usize, u128)> {
            let mut vals: Vec<u64> = free
                .iter()
                .filter(|u| allowed.contains(&u.tree_id()))
                .map(|u| u.utxo.amount)
                .collect();
            vals.sort_unstable_by(|a, b| b.cmp(a));
            let mut sum = 0u128;
            for (idx, val) in vals.into_iter().take(cap).enumerate() {
                sum += u128::from(val);
                if sum >= u128::from(target) {
                    return Some((idx + 1, sum));
                }
            }
            None
        };
        let mut best: Option<(usize, u128)> = None;
        let mut consider = |cand: Option<(usize, u128)>| {
            if let Some((c, s)) = cand {
                if best.is_none_or(|(bc, bs)| c < bc || (c == bc && s > bs)) {
                    best = Some((c, s));
                }
            }
        };
        if tree_ids.len() <= MAX_INPUT_TREES {
            consider(cover(&tree_ids));
        } else {
            for i in 0..tree_ids.len() {
                for j in (i + 1)..tree_ids.len() {
                    consider(cover(&[tree_ids[i], tree_ids[j]]));
                }
            }
        }
        best.expect("target <= oracle_max must have a cover")
    };

    for case in 0..64 {
        let num_trees = (next_u64() % 6 + 1) as u16;
        let cap = (next_u64() % 7) as usize;
        let overflow_case = case % 4 == 0;
        let mut wallet = Vec::new();
        for tree in 0..num_trees {
            let count = (next_u64() % 9) as usize;
            for _ in 0..count {
                let amount = if overflow_case {
                    match next_u64() % 5 {
                        0 => u64::MAX,
                        1 => u64::MAX - (next_u64() % 100),
                        2 => u64::MAX / 2 + (next_u64() % 50),
                        3 => u64::MAX / 3 + (next_u64() % 50),
                        _ => (next_u64() % 100) + 1,
                    }
                } else {
                    (next_u64() % 20) + 1
                };
                wallet.push(make_note(amount, tree));
            }
        }
        let excluded: HashSet<[u8; 32]> = wallet
            .iter()
            .filter(|_| next_u64() % 5 == 0)
            .map(|u| u.nullifier)
            .collect();
        let free: Vec<&WalletUtxo> = wallet
            .iter()
            .filter(|u| !excluded.contains(&u.nullifier))
            .collect();

        let expected_max = oracle_max(&free, cap);
        let actual_max = max_spendable_amount(&wallet, Mint::SOL.asset, &excluded, cap);
        assert_eq!(actual_max, expected_max, "case {case} cap={cap}");

        if actual_max == 0 {
            assert!(
                select_spend_with_limit(&wallet, Mint::SOL.asset, 1, &excluded, cap).is_err(),
                "case {case}: zero max_spendable_amount must reject spend of 1"
            );
        } else {
            for target in [1, actual_max / 2 + 1, actual_max] {
                let target = target.min(actual_max);
                let picked =
                    select_spend_with_limit(&wallet, Mint::SOL.asset, target, &excluded, cap)
                        .unwrap_or_else(|e| {
                            panic!("case {case}: target={target} <= max={actual_max} failed: {e}")
                        });
                assert!(picked.len() <= cap);
                let picked_sum: u128 = picked.iter().map(|u| u128::from(u.utxo.amount)).sum();
                assert!(picked_sum >= u128::from(target));
                assert!(picked_sum - u128::from(target) < u128::from(u64::MAX));
                assert_eq!(
                    (picked.len(), picked_sum),
                    oracle_best_cover(&free, target, cap),
                    "case {case}: target={target} cap={cap}"
                );
                let picked_trees: HashSet<u16> = picked.iter().map(WalletUtxo::tree_id).collect();
                assert!(picked_trees.len() <= MAX_INPUT_TREES);
            }
            if actual_max < u64::MAX {
                assert!(
                    select_spend_with_limit(
                        &wallet,
                        Mint::SOL.asset,
                        actual_max + 1,
                        &excluded,
                        cap
                    )
                    .is_err(),
                    "case {case}: target > max={actual_max} must fail"
                );
            }
        }
    }
}

use super::*;
use crate::wallet::Settings;

/// The UTXOs and history wait for the indexer to reach the RPC's slot,
/// and a stalled indexer fails as `IndexerBehind` instead of answering
/// with UTXOs another session may have spent.
#[test]
fn utxos_are_read_once_the_indexer_has_the_rpcs_slot() {
    let signer = Keypair::new();
    // Photon refuses a read whose minContextSlot it has not reached.
    let at_slot = |indexed: u64| {
        move |method: &str| match method {
            "getSlot" => serde_json::json!({"result": 100}),
            _ if indexed < 100 => serde_json::json!({"error": {
                "code": -32016,
                "message": "Minimum context slot has not been reached",
                "data": {"contextSlot": indexed},
            }}),
            _ => serde_json::json!({"result": {
                "context": {"blockTime": 0, "slot": indexed},
                "data": [],
                "paginationToken": null,
            }}),
        }
    };

    let (wallet, asked) = rpc_wallet(&signer, at_slot(100));
    assert!(wallet.balances().expect("caught up").is_empty());
    assert!(wallet.activity().expect("caught up").is_empty());
    asked.lock().unwrap().clear();
    assert_eq!(
        wallet.overview().expect("caught up"),
        WalletOverview {
            balances: Vec::new(),
            activity: Vec::new(),
            unresolved_assets: UnresolvedAssets {
                asset_ids: Vec::new(),
                mints: Vec::new(),
            },
        }
    );
    // One read of each stream serves both halves.
    let tag_reads = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|method| *method == "getShieldedTransactionsByTags")
        .count();
    assert_eq!(tag_reads, 1);

    let (wallet, asked) = rpc_wallet(&signer, at_slot(90));
    let behind = WalletError::IndexerBehind {
        indexer_slot: 90,
        rpc_slot: 100,
    };
    assert_eq!(wallet.balances().unwrap_err(), behind);
    let reads = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|method| *method == "getShieldedTransactionsByTags")
        .count();
    assert_eq!(reads, INDEXER_CATCH_UP.num_retries as usize + 1);
}

/// The settings of a wallet whose spends take at most `max` UTXOs.
fn capped(max: usize) -> Settings {
    Settings::new(&WalletConfig {
        max_spend_inputs: Some(max as u32),
        ..config()
    })
    .unwrap()
}

#[test]
fn balances_count_their_utxos_and_what_prepared_spends_hold() {
    let utxos = || vec![utxo(50, 1, 0), utxo(30, 2, 0), utxo(0, 3, 0)];
    assert_eq!(
        token_balance(&balance(utxos()), &reserved(&[]), &capped(MAX_SPEND_INPUTS)),
        TokenBalance {
            mint: None,
            amount: 80,
            utxos: 3,
            reserved: 0,
            limits: [2, 4, 8, 16]
                .map(|outputs| SpendLimit {
                    outputs,
                    amount: 80
                })
                .to_vec(),
        }
    );
    // A reserved UTXO stays in the amount and leaves the limits.
    let held = token_balance(
        &balance(utxos()),
        &reserved(&[1]),
        &capped(MAX_SPEND_INPUTS),
    );
    assert_eq!((held.amount, held.reserved), (80, 50));
    assert_eq!(limits(&held), [(2, 30), (4, 30), (8, 30), (16, 30)]);
}

/// Each width's limit is what selection takes from the free UTXOs,
/// largest first: at most the width's cap, or the configured one, and
/// nothing from a third tree.
#[test]
fn limits_stop_at_the_cap_and_before_a_third_tree() {
    let three = || vec![utxo(50, 1, 0), utxo(30, 2, 0), utxo(20, 3, 0)];
    assert_eq!(
        limits(&token_balance(
            &balance(three()),
            &reserved(&[]),
            &capped(2)
        )),
        [(2, 80), (4, 80), (8, 80), (16, 80)]
    );
    assert_eq!(
        limits(&token_balance(
            &balance(three()),
            &reserved(&[]),
            &capped(1)
        )),
        [(2, 50), (4, 50), (8, 50), (16, 50)]
    );
    // The UTXO on the third tree stops the count, and the smaller UTXO
    // on the first tree after it is not taken either.
    let trees = vec![
        utxo(30, 1, 0),
        utxo(20, 2, 1),
        utxo(10, 3, 2),
        utxo(5, 4, 0),
    ];
    assert_eq!(
        token_balance(&balance(trees), &reserved(&[]), &capped(MAX_SPEND_INPUTS)).limits[0].amount,
        50
    );
    // Of 25 equal UTXOs, the 2-output keys take all, the 4-output keys
    // 24, the 8-output keys 16 and the 16-output keys 8.
    let many = balance((1..=25).map(|n| utxo(10, n, 0)).collect());
    assert_eq!(
        limits(&token_balance(
            &many,
            &reserved(&[]),
            &capped(MAX_SPEND_INPUTS)
        )),
        [(2, 250), (4, 240), (8, 160), (16, 80)]
    );
    assert_eq!(proof_widths(), [2, 4, 8, 16]);
}

/// Every amount up to a width's limit selects within that width's cap,
/// and one more fails: short, too many UTXOs or too many trees.
#[test]
fn every_amount_up_to_a_limit_selects_and_one_more_does_not() {
    let sets: [Vec<WalletUtxo>; 5] = [
        vec![utxo(50, 1, 0), utxo(30, 2, 0), utxo(20, 3, 0)],
        vec![
            utxo(30, 1, 0),
            utxo(20, 2, 1),
            utxo(10, 3, 2),
            utxo(5, 4, 0),
        ],
        (1..=41).map(|n| utxo(10, n, 0)).collect(),
        vec![utxo(7, 1, 0), utxo(7, 2, 1), utxo(7, 3, 2)],
        vec![utxo(0, 1, 0), utxo(9, 2, 0)],
    ];
    let free = reserved(&[]);
    for utxos in sets {
        let spendable = spendable(utxos);
        let balance = &spendable.balances.assets[0];
        for width in proof_widths() {
            let cap = max_spend_inputs(width);
            let limit = spend_limit(&balance.utxos, &free, cap);
            let select = |amount| {
                select_spend_excluding(spendable.utxos(), spr_transaction::SOL_MINT, amount, &free)
                    .map_err(|failure| spend_failure(amount, failure))
                    .and_then(|inputs| within_cap(inputs, amount, cap))
            };
            for amount in 1..=limit {
                assert!(select(amount).is_ok(), "{amount} of {limit} at {width}");
            }
            assert!(
                select(limit + 1).is_err(),
                "{} past {limit} at {width}",
                limit + 1
            );
        }
    }
}

#[test]
fn a_spend_takes_at_most_the_configured_utxos() {
    let utxos = vec![utxo(50, 1, 0), utxo(30, 2, 0), utxo(20, 3, 0)];
    assert_eq!(within_cap(utxos.clone(), 100, 3).unwrap().len(), 3);
    assert_eq!(
        within_cap(utxos, 100, 2).unwrap_err(),
        WalletError::MergeRequired {
            amount: 100,
            max_inputs: 2
        }
    );

    let signer = Keypair::new();
    let with = |max_spend_inputs| {
        open_with(
            &signer,
            WalletConfig {
                max_spend_inputs,
                ..config()
            },
        )
    };
    for (max, cap) in [(None, MAX_SPEND_INPUTS), (Some(4), 4), (Some(40), 40)] {
        assert_eq!(with(max).unwrap().settings.max_spend_inputs, cap);
    }
    for max in [0, 41] {
        assert_eq!(
            with(Some(max)).err(),
            Some(WalletError::InvalidMaxSpendInputs {
                max_inputs: max.into(),
                limit: 40
            })
        );
    }
}

/// With `reuse_utxos_ms`, a spend takes its UTXOs from a read made within
/// the window instead of reading again; a send or a confirmation ends
/// the reuse, and without the window every spend reads.
#[test]
fn a_spend_reuses_the_last_read_within_its_window() {
    let signer = Keypair::new();
    let caught_up = |method: &str| match method {
        "getSlot" => serde_json::json!({"result": 100}),
        "getBlockHeight" => serde_json::json!({"result": 5}),
        _ => serde_json::json!({"result": {
            "context": {"blockTime": 0, "slot": 100},
            "data": [],
            "paginationToken": null,
        }}),
    };
    let tag_reads = |asked: &Arc<Mutex<Vec<String>>>| {
        asked
            .lock()
            .unwrap()
            .iter()
            .filter(|method| *method == "getShieldedTransactionsByTags")
            .count()
    };
    let (wallet, asked) = rpc_wallet_with(
        &signer,
        WalletConfig {
            reuse_utxos_ms: Some(60_000),
            ..config()
        },
        caught_up,
    );
    wallet.balances().unwrap();
    assert_eq!(tag_reads(&asked), 1);
    // The merge finds nothing to take, in the UTXOs of the read.
    assert!(matches!(
        wallet.prepare_merge(None, None, None, None).err(),
        Some(WalletError::NothingToMerge { .. })
    ));
    assert_eq!(tag_reads(&asked), 1, "no read within the window");
    wallet.recent().forget();
    let _ = wallet.prepare_merge(None, None, None, None);
    assert_eq!(tag_reads(&asked), 2, "read again once forgotten");
    let stale = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
    wallet.recent().utxos.as_mut().unwrap().0 = stale;
    let _ = wallet.prepare_merge(None, None, None, None);
    assert_eq!(tag_reads(&asked), 3, "a read older than the window");
    // A send that ends while a read runs: the read began before it.
    let began = wallet.recent().begin();
    let read = wallet.spendable().unwrap();
    wallet.recent().forget();
    wallet.recent().keep(began, &read);
    let _ = wallet.prepare_merge(None, None, None, None);
    assert_eq!(tag_reads(&asked), 5, "a read begun before a send ended");

    let (wallet, asked) = rpc_wallet_with(&signer, config(), caught_up);
    wallet.balances().unwrap();
    let _ = wallet.prepare_merge(None, None, None, None);
    assert_eq!(tag_reads(&asked), 2, "every spend reads without a window");
}

#[test]
fn selection_leaves_out_reserved_utxos_and_reports_what_it_lacks() {
    let utxos = spendable(vec![utxo(50, 1, 0), utxo(30, 2, 0), utxo(20, 3, 0)]);
    let select = |utxos: &SpendableDecryptionResult, mint, amount, reserved: &[u8]| {
        let reserved = reserved.iter().map(|&n| [n; 32]).collect();
        select_spend_excluding(utxos.utxos(), mint, amount, &reserved)
            .map(|picked| nullifiers(&picked))
            .map_err(|failure| spend_failure(amount, failure))
    };
    let sol = spr_transaction::SOL_MINT;
    assert_eq!(select(&utxos, sol, 40, &[]), Ok(vec![[1; 32]]));
    // The largest UTXO is reserved: the others cover it.
    assert_eq!(select(&utxos, sol, 40, &[1]), Ok(vec![[2; 32], [3; 32]]));
    assert_eq!(
        select(&utxos, sol, 60, &[1]).unwrap_err(),
        WalletError::UtxosReserved { amount: 60 }
    );
    assert_eq!(
        select(&utxos, sol, 200, &[1]).unwrap_err(),
        WalletError::InsufficientPrivateBalance {
            requested: 200,
            available: 50
        }
    );
    assert_eq!(
        select(&utxos, Pubkey::new_unique(), 1, &[]).unwrap_err(),
        WalletError::InsufficientPrivateBalance {
            requested: 1,
            available: 0
        }
    );
    assert_eq!(
        select(&utxos, sol, 0, &[]).unwrap_err(),
        WalletError::AmountZero
    );
    // A spend takes UTXOs from two trees, not from three.
    let two_trees = spendable(vec![utxo(50, 1, 0), utxo(30, 2, 1)]);
    assert_eq!(select(&two_trees, sol, 70, &[]), Ok(vec![[1; 32], [2; 32]]));
    let three_trees = spendable(vec![utxo(30, 1, 0), utxo(20, 2, 1), utxo(10, 3, 2)]);
    assert_eq!(
        select(&three_trees, sol, 55, &[]).unwrap_err(),
        WalletError::TooManyInputTrees {
            trees: 3,
            max_trees: 2
        }
    );
    let many = spendable((1..=41).map(|n| utxo(10, n, 0)).collect());
    assert_eq!(
        select(&many, sol, 410, &[]).unwrap_err(),
        WalletError::MergeRequired {
            amount: 410,
            max_inputs: 40
        }
    );
}

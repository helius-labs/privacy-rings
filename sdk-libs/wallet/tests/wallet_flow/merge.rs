use solana_signer::Signer;
use spr_client::{Rpc, SolanaRpc};
use spr_wallet::{ActivityKind, Operation};

use crate::support::*;

/// A merge needs no signature of its owner: the sender pays alone.
#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn merges_utxos() {
    let owner = account("ZOLANA_E2E_RECIPIENT_SEED");
    let payer = account("ZOLANA_E2E_SENDER_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    for signer in [&owner, &payer] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < FEES + 2 * SPLIT {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }
    let mut wallet = open(&owner);
    register(&wallet, &owner);
    if let Some(pending) = wallet.prepare_merging(true, None).expect("prepare merging") {
        submit(&wallet, &[&owner], pending);
    }
    assert!(wallet.merging_enabled().unwrap());
    assert_eq!(
        wallet
            .prepare_merging(true, None)
            .unwrap()
            .map(|p| p.operation()),
        None
    );
    // UTXOs to merge on a fresh account too.
    for _ in 0..2 {
        let pending = wallet.prepare_deposit(None, SPLIT, None).unwrap();
        submit(&wallet, &[&owner], pending);
    }
    let before = private_sol(&wallet);
    let started = std::time::Instant::now();
    let pending = wallet
        .prepare_merge(None, Some(8), Some(payer.pubkey().to_string()), None)
        .expect("prepare merge");
    println!("merge proved in {:?}", started.elapsed());
    let Operation::Merge {
        mint: None,
        amount: merged,
    } = pending.operation()
    else {
        panic!("a SOL merge: {:?}", pending.operation());
    };
    let signature = submit(&wallet, &[&payer], pending);
    assert_eq!(private_sol(&wallet), before);
    newest(&wallet, &signature, ActivityKind::SelfTransfer, merged);
}

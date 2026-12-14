use solana_signer::Signer;
use spr_client::{Rpc, SolanaRpc};
use spr_wallet::{HistoryKind, Operation, RegistrationStatus, SOL_MINT};

use crate::support::*;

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
    let wallet = open(&owner);
    register(&wallet, &owner);
    if let Some(pending) = wallet.prepare_merging(true, None).expect("prepare merging") {
        submit(&wallet, &[&owner], pending);
    }
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered {
            merging_enabled: true
        }
    );
    assert!(wallet.prepare_merging(true, None).unwrap().is_none());

    for _ in 0..2 {
        let pending = wallet.prepare_deposit(None, SPLIT, None).unwrap();
        submit(&wallet, &[&owner], pending);
    }
    let before = private_sol(&wallet);
    let started = std::time::Instant::now();
    let pending = wallet
        .prepare_merge(None, Some(8), Some(payer.pubkey()), None)
        .expect("prepare merge");
    println!("merge proved in {:?}", started.elapsed());
    let Operation::Merge {
        mint,
        amount: merged,
    } = *pending.operation()
    else {
        panic!("expected a SOL merge: {:?}", pending.operation());
    };
    assert_eq!(mint, SOL_MINT);
    let signature = submit(&wallet, &[&payer], pending);
    assert_eq!(private_sol(&wallet), before);
    newest(&wallet, signature, HistoryKind::SelfTransfer, merged);
}

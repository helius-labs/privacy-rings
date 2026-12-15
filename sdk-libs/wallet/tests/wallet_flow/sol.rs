use solana_signer::Signer;
use spr_client::{Rpc, SolanaRpc};
use spr_wallet::{HistoryKind, Operation, ReconcileTarget, Wallet, SOL_MINT};

use crate::support::*;

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn register_deposit_transfer_and_receive() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    for (signer, needed) in [(&sender, DEPOSIT + SPLIT + FEES), (&recipient, FEES)] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < needed {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }

    let sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    let sender_before = private_sol(&sender_wallet);
    let recipient_before = private_sol(&recipient_wallet);

    let pending = sender_wallet.prepare_deposit(None, DEPOSIT, None).unwrap();
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(private_sol(&sender_wallet), sender_before + DEPOSIT);
    newest(&sender_wallet, deposit, HistoryKind::Deposit, DEPOSIT);

    let stale = Wallet::from_keys(sender.pubkey(), sender_wallet.export_keys(), client())
        .expect("open from saved keys");
    assert_eq!(stale.shielded_address(), sender_wallet.shielded_address());

    let started = std::time::Instant::now();
    let pending = private_transfer(&sender_wallet, &recipient, TRANSFER);
    println!("built and proved in {:?}", started.elapsed());
    let transfer = submit(&sender_wallet, &[&sender], pending);

    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER
    );
    assert_eq!(private_sol(&recipient_wallet), recipient_before + TRANSFER);
    newest(&sender_wallet, transfer, HistoryKind::Sent, TRANSFER);

    let outcome = recipient_wallet
        .reconcile(ReconcileTarget::Signature {
            signature: transfer,
            last_valid_block_height: None,
            needs_indexing: true,
        })
        .expect("reconcile landed transaction");
    assert!(outcome.is_final(), "{outcome:?}");
    newest(&recipient_wallet, transfer, HistoryKind::Received, TRANSFER);

    let public_before = rpc.get_balance(sender.pubkey()).unwrap();
    let recipient_before = private_sol(&recipient_wallet);
    let payments = vec![
        public(&sender, WITHDRAWAL),
        private(&recipient, WITHDRAWAL_FEE),
    ];
    let pending = stale
        .prepare_spend(None, payments.clone(), Some(recipient.pubkey()), None)
        .expect("another session still builds a spendable withdrawal");
    assert_eq!(
        pending.operation(),
        &Operation::Spend {
            mint: SOL_MINT,
            payments,
            created_token_accounts: Vec::new(),
        }
    );
    let withdrawal = submit(&stale, &[&recipient, &sender], pending);
    assert_eq!(
        rpc.get_balance(sender.pubkey()).unwrap(),
        public_before + WITHDRAWAL
    );
    assert_eq!(
        private_sol(&recipient_wallet),
        recipient_before + WITHDRAWAL_FEE
    );
    newest(
        &stale,
        withdrawal,
        HistoryKind::Sent,
        WITHDRAWAL + WITHDRAWAL_FEE,
    );
    assert_eq!(
        private_sol(&stale),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE
    );

    // Two transfers prepared before either is sent reserve disjoint UTXOs.
    let pending = sender_wallet.prepare_deposit(None, SPLIT, None).unwrap();
    submit(&sender_wallet, &[&sender], pending);
    let recipient_before = private_sol(&recipient_wallet);
    let first = private_transfer(&sender_wallet, &recipient, SPLIT);
    let second = private_transfer(&sender_wallet, &recipient, SPLIT);
    submit(&sender_wallet, &[&sender], first);
    submit(&sender_wallet, &[&sender], second);
    assert_eq!(private_sol(&recipient_wallet), recipient_before + 2 * SPLIT);
    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE - SPLIT
    );
}

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn pays_two_recipients_in_one_transfer() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    if private_sol(&sender_wallet) < SPLIT * 3 {
        let pending = sender_wallet.prepare_deposit(None, DEPOSIT, None).unwrap();
        submit(&sender_wallet, &[&sender], pending);
    }
    let sender_before = private_sol(&sender_wallet);
    let recipient_before = private_sol(&recipient_wallet);

    let payments = vec![private(&recipient, SPLIT), private(&recipient, SPLIT / 4)];
    let pending = sender_wallet
        .prepare_spend(None, payments.clone(), None, None)
        .expect("prove a transfer with two payments");
    assert_eq!(
        pending.operation(),
        &Operation::Spend {
            mint: SOL_MINT,
            payments,
            created_token_accounts: Vec::new(),
        }
    );
    let transfer = submit(&sender_wallet, &[&sender], pending);

    assert_eq!(
        private_sol(&sender_wallet),
        sender_before - SPLIT - SPLIT / 4
    );
    assert_eq!(
        private_sol(&recipient_wallet),
        recipient_before + SPLIT + SPLIT / 4
    );
    newest(
        &sender_wallet,
        transfer,
        HistoryKind::Sent,
        SPLIT + SPLIT / 4,
    );
}

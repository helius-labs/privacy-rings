use solana_signer::Signer;
use spr_client::{Rpc, SolanaRpc};
use spr_wallet::{derivation_message, ActivityKind, Operation, Wallet, WalletConfig, WalletError};

use crate::support::*;

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn register_deposit_transfer_and_receive() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    // The sender pays the deposits and fees, the recipient registration and
    // the withdrawal fee.
    for (signer, needed) in [(&sender, DEPOSIT + SPLIT + FEES), (&recipient, FEES)] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < needed {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }

    let mut sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    // Reused accounts may already hold private balances from earlier runs.
    let sender_before = private_sol(&sender_wallet);
    let recipient_before = private_sol(&recipient_wallet);

    let pending = sender_wallet.prepare_deposit(None, DEPOSIT, None).unwrap();
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(private_sol(&sender_wallet), sender_before + DEPOSIT);
    newest(&sender_wallet, &deposit, ActivityKind::Deposit, DEPOSIT);

    // A second session of the sender, opened before the transfer spends its
    // UTXOs from the keys the first one exported: the same account on another
    // device.
    let mut stale = Wallet::open_with_keys(
        config(),
        sender.pubkey().to_string(),
        sender_wallet.export_keys(),
        transport(),
    )
    .expect("open from saved keys");
    assert_eq!(stale.shielded_address(), sender_wallet.shielded_address());

    let started = std::time::Instant::now();
    let pending = private_transfer(&mut sender_wallet, &recipient, TRANSFER);
    println!("built and proved in {:?}", started.elapsed());
    // A slow approval: the same proof under a new blockhash.
    let refreshed = (0..40)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let refreshed = sender_wallet.refresh(&pending).expect("refresh");
            (refreshed.message() != pending.message()).then_some(refreshed)
        })
        .expect("a new blockhash");
    assert!(refreshed.last_valid_block_height() >= pending.last_valid_block_height());
    assert_eq!(refreshed.signers(), pending.signers());
    assert_eq!(refreshed.operation(), pending.operation());
    let transfer = submit(&sender_wallet, &[&sender], refreshed);

    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER
    );
    assert_eq!(private_sol(&recipient_wallet), recipient_before + TRANSFER);
    newest(&sender_wallet, &transfer, ActivityKind::Sent, TRANSFER);
    // After a restart the signature alone is enough to wait for one that
    // landed.
    recipient_wallet
        .wait_for_transaction(transfer.clone(), None)
        .expect("wait for a landed transaction");
    newest(
        &recipient_wallet,
        &transfer,
        ActivityKind::Received,
        TRANSFER,
    );

    // The other session must not pick a UTXO the transfer already spent.
    // A withdrawal to the sender's public account and the application's fee
    // to the recipient's wallet, in one proof. The recipient pays the
    // network fee, so the sender receives the full amount.
    let public_before = rpc.get_balance(sender.pubkey()).unwrap();
    let recipient_before = private_sol(&recipient_wallet);
    let payments = vec![
        public(&sender, WITHDRAWAL),
        private(&recipient, WITHDRAWAL_FEE),
    ];
    let pending = stale
        .prepare_spend(
            payments.clone(),
            None,
            Some(recipient.pubkey().to_string()),
            None,
        )
        .expect("another session still builds a spendable withdrawal");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: None,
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
    // A spend with a UTXO for another wallet reads as sent, for the whole
    // total.
    newest(
        &stale,
        &withdrawal,
        ActivityKind::Sent,
        WITHDRAWAL + WITHDRAWAL_FEE,
    );
    assert_eq!(
        stale.private_balance(None).unwrap(),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE
    );

    // Two transfers prepared before either is sent take different UTXOs, so
    // both land: the first reserves the UTXOs it spends.
    let pending = sender_wallet.prepare_deposit(None, SPLIT, None).unwrap();
    submit(&sender_wallet, &[&sender], pending);
    let recipient_before = private_sol(&recipient_wallet);
    let first = private_transfer(&mut sender_wallet, &recipient, SPLIT);
    let second = private_transfer(&mut sender_wallet, &recipient, SPLIT);
    submit(&sender_wallet, &[&sender], first);
    submit(&sender_wallet, &[&sender], second);
    assert_eq!(private_sol(&recipient_wallet), recipient_before + 2 * SPLIT);
    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE - SPLIT
    );

    // A proof the pinned verifying key rejects fails the spend before a
    // message is built: here a real proof of another transaction.
    let pubkey = sender.pubkey().to_string();
    let signature = sender.sign_message(&derivation_message(pubkey.clone()).unwrap());
    let replaying = WalletConfig {
        prover_url: REPLAYING_PROVER.to_string(),
        prover_tee_network: None,
        ..config()
    };
    let error = Wallet::open(replaying, pubkey, signature.as_ref().to_vec(), transport())
        .expect("open wallet")
        .prepare_spend(vec![private(&recipient, SPLIT)], None, None, None)
        .err();
    assert_eq!(error, Some(WalletError::ProofInvalid));
}

/// Two private payments in one proof, as an application pays a recipient and
/// its own fee collector: here both go to the recipient, which is registered.
#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn pays_two_recipients_in_one_transfer() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut sender_wallet = open(&sender);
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
        .prepare_spend(payments.clone(), None, None, None)
        .expect("prove a transfer with two payments");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: None,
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
        &transfer,
        ActivityKind::Sent,
        SPLIT + SPLIT / 4,
    );
}

use solana_keypair::Keypair;

use super::*;
use crate::{error::invalid, snapshot::Envelope};

#[test]
fn snapshots_authenticate_message_metadata_wallet_and_restore_reservations() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let mut pending = unsigned(&signer);
    pending.spends = vec![[9; 32]];
    pending.last_valid_block_height = 123;
    let snapshot = wallet.export_prepared_transaction(&pending).unwrap();
    let reopened = open(&signer).unwrap();
    let restored = reopened
        .restore_prepared_transaction(snapshot.clone())
        .unwrap();
    assert_eq!(restored.message(), pending.message());
    assert_eq!(restored.last_valid_block_height(), 123);
    {
        let held = reopened.reservations();
        assert_eq!(held.reserved[&restored.key()].spends, vec![[9; 32]]);
        assert_eq!(held.reserved[&restored.key()].until, u64::MAX);
    }
    // Restored again, and with another blockhash, it is the same
    // transaction, holding the same UTXOs.
    reopened
        .restore_prepared_transaction(snapshot.clone())
        .unwrap();
    pending.message.set_recent_blockhash([8; 32].into());
    reopened
        .restore_prepared_transaction(wallet.export_prepared_transaction(&pending).unwrap())
        .unwrap();
    assert_eq!(reopened.reservations().reserved.len(), 1);
    let other = open(&Keypair::new()).unwrap();
    assert!(other
        .restore_prepared_transaction(snapshot.clone())
        .is_err());
    // A new API key restores it; another endpoint does not.
    let at = |rpc_url: &str| {
        let endpoints = WalletConfig {
            rpc_url: rpc_url.to_string(),
            ..config()
        };
        open_with(&signer, endpoints)
            .unwrap()
            .restore_prepared_transaction(snapshot.clone())
    };
    assert!(at("https://rpc.example?api-key=rotated").is_ok());
    assert!(at("https://other.example").is_err());
    let mut envelope: Envelope = serde_json::from_str(&snapshot).unwrap();
    envelope.payload = envelope.payload.replace("123", "124");
    assert!(reopened
        .restore_prepared_transaction(serde_json::to_string(&envelope).unwrap())
        .is_err());
    // Another transaction may spend the same inputs. Releasing the first
    // must not release the second after a restart.
    let budget = ComputeBudgetConfig {
        cu_limit: 1,
        priority_fee_lamports: None,
    };
    pending.message = compile_message(&signer.pubkey(), &[], Default::default(), budget).unwrap();
    let another = reopened
        .restore_prepared_transaction(wallet.export_prepared_transaction(&pending).unwrap())
        .unwrap();
    reopened.release(&restored);
    assert_eq!(reopened.reservations().reserved.len(), 1);
    reopened.release(&another);
    assert!(reopened.reservations().reserved.is_empty());
}

/// A wallet uses only what it prepared: not a transaction of another
/// account, nor one of its account under other keys.
#[test]
fn another_wallets_transaction_is_not_used() {
    let alice = Keypair::new();
    let (a, _) = proving_wallet(&alice, [], OTHER_PROOF);
    let (of_another_account, _) = proving_wallet(&Keypair::new(), [], OTHER_PROOF);
    let of_other_keys = Wallet::open_with_keys(
        config(),
        alice.pubkey().to_string(),
        open(&Keypair::new()).unwrap().export_keys(),
        unreachable(),
    )
    .unwrap();
    assert_ne!(a.shielded_address(), of_other_keys.shielded_address());
    let deposit = a.prepare_deposit(None, 20, None).unwrap();
    let refusal = Some(invalid("another wallet prepared this transaction"));
    for b in [of_another_account, of_other_keys] {
        assert_eq!(b.export_prepared_transaction(&deposit).err(), refusal);
        assert_eq!(b.refresh(&deposit).err(), refusal);
        assert_eq!(b.confirm(&deposit, String::new()).err(), refusal);
        assert_eq!(b.submit(&deposit, Vec::new()).err(), refusal);
    }
}

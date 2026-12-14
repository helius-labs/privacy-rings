//! The bindings' own behaviour, driven from Rust as Swift and Kotlin drive
//! them: a transport the application implements, calls that run on the
//! library's threads, failures as data. What the wallet reads, proves and
//! reserves is `spr-wallet`'s to test.

mod support;

use std::{collections::HashMap, sync::Arc};

use futures::executor::block_on;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;
use spr_transaction::Mint;
use spr_uniffi::{
    ActivityEntry, ActivityKind, Operation, RegistrationStatus, SprTransport, SprWallet,
    TokenBalance, WalletError, WalletOverview,
};
use spr_user_registry_interface::user_registry_program_id;
use support::{
    config, config_at, deposit_page, deposit_page_of, signature, user_record, Transport,
    BLOCK_TIME, LAST_VALID_BLOCK_HEIGHT, RPC_SLOT,
};

fn open(signer: &Keypair, transport: Arc<Transport>) -> Result<Arc<SprWallet>, WalletError> {
    block_on(SprWallet::open(
        config(),
        signer.pubkey().to_string(),
        signature(signer),
        transport,
    ))
}

fn read(wallet: &SprWallet) -> Result<WalletOverview, WalletError> {
    block_on(wallet.overview())
}

/// Each balance as its mint, amount and UTXO count.
fn holdings(balances: &[TokenBalance]) -> Vec<(Option<String>, u64, u64)> {
    balances
        .iter()
        .map(|balance| (balance.mint.clone(), balance.amount, balance.utxos))
        .collect()
}

#[test]
fn a_call_reaches_the_chain_through_the_applications_transport() {
    let transport = Transport::empty();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();
    assert!(
        transport.seen.lock().unwrap().is_empty(),
        "opening asks nothing"
    );

    let status = block_on(wallet.registration_status()).unwrap();

    assert_eq!(status, RegistrationStatus::NotRegistered);
    assert!(!block_on(wallet.merging_enabled()).unwrap());
    assert_eq!(
        transport.methods(false),
        ["getAccountInfo", "getAccountInfo"]
    );
    assert!(transport.methods(true).is_empty());
    let caller = std::thread::current().id();
    let seen = transport.seen.lock().unwrap();
    assert!(seen.iter().all(|(_, _, thread)| *thread != caller));
}

#[test]
fn an_overview_reads_the_indexer_at_the_rpcs_slot() {
    let transport = Transport::empty();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let overview = read(&wallet).unwrap();

    assert!(overview.balances.is_empty(), "{:?}", overview.balances);
    assert!(overview.activity.is_empty());
    assert!(overview.unresolved_assets.asset_ids.is_empty());
    assert_eq!(transport.methods(false), ["getSlot"]);
    let asked = transport.methods(true);
    assert!(
        asked.contains(&"getShieldedTransactionsByTags".to_string()),
        "{asked:?}"
    );
    // Every answer is required to hold the slot the RPC was at.
    let required = transport.required.lock().unwrap().clone();
    assert!(!required.is_empty());
    assert!(
        required.iter().all(|slot| *slot == Some(RPC_SLOT)),
        "{required:?}"
    );
    assert!(block_on(wallet.balances()).unwrap().is_empty());
    assert!(block_on(wallet.activity()).unwrap().is_empty());
}

#[test]
fn a_deposit_reads_as_a_balance_and_a_history_entry() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    *transport.deposits.lock().unwrap() = Some(deposit_page(&signer, &keys, 1_500, 3));

    let overview = read(&wallet).unwrap();

    assert_eq!(holdings(&overview.balances), [(None, 1_500, 1)]);
    let deposited = ActivityEntry {
        kind: ActivityKind::Deposit,
        mint: None,
        amount: 1_500,
        signature: Signature::from([9; 64]).to_string(),
        slot: 3,
        block_time: Some(BLOCK_TIME),
        recipients: vec![],
        index: 1,
    };
    assert_eq!(overview.activity, std::slice::from_ref(&deposited));
    assert!(overview.unresolved_assets.asset_ids.is_empty());
    // The UTXO's nullifier was looked for among the spends.
    let asked = transport.methods(true);
    assert!(
        asked.contains(&"getShieldedTransactionsByNullifiers".to_string()),
        "{asked:?}"
    );

    assert_eq!(block_on(wallet.activity()).unwrap(), [deposited]);
    assert_eq!(block_on(wallet.balances()).unwrap(), overview.balances);
    assert_eq!(block_on(wallet.private_balance(None)), Ok(1_500));
    let utxos = block_on(wallet.spendable_utxos()).unwrap();
    assert_eq!(utxos.len(), 1);
    assert_eq!((utxos[0].mint.as_deref(), utxos[0].amount), (None, 1_500));
}

#[test]
fn a_token_is_read_once_the_pools_registrations_name_it() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    let token = Mint::new(Keypair::new().pubkey(), 2);
    *transport.deposits.lock().unwrap() = Some(deposit_page_of(&signer, &keys, token, 1_500, 3));
    *transport.registrations.lock().unwrap() = vec![(token.asset, token.asset_id)];
    let held = [(Some(token.asset.to_string()), 1_500, 1)];

    // No mint list to configure: the read lists the pool's registrations
    // for the asset it does not know.
    assert_eq!(holdings(&read(&wallet).unwrap().balances), held);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 1);

    // The wallet keeps the registry while it is open, as the SDK's scan
    // asks: the next read lists nothing.
    assert_eq!(holdings(&read(&wallet).unwrap().balances), held);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 1);
}

#[test]
fn reads_run_side_by_side() {
    let transport = Transport::holding();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let readers: Vec<_> = (0..2)
        .map(|_| {
            let wallet = Arc::clone(&wallet);
            std::thread::spawn(move || block_on(wallet.registration_status()))
        })
        .collect();
    // Both are asking while neither has an answer.
    transport.wait_for_requests(2);
    transport.release();

    for reader in readers {
        assert_eq!(
            reader.join().unwrap(),
            Ok(RegistrationStatus::NotRegistered)
        );
    }
}

#[test]
fn discard_refuses_new_calls_at_once_and_waits_for_the_running_one() {
    let transport = Transport::holding_the_first();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let running = {
        let wallet = Arc::clone(&wallet);
        std::thread::spawn(move || block_on(wallet.registration_status()))
    };
    transport.wait_for_requests(1);
    let discarding = {
        let wallet = Arc::clone(&wallet);
        std::thread::spawn(move || block_on(wallet.discard()))
    };
    // `discard` has been called once a new call is refused. A call made
    // before that is answered, only the first request being held; one made
    // as `discard` starts waits behind it, so each is asked from a thread.
    let ask = || {
        let wallet = Arc::clone(&wallet);
        let (answered, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || answered.send(block_on(wallet.merging_enabled())));
        answer.recv_timeout(std::time::Duration::from_millis(100))
    };
    let refused = (0..500).any(|_| match ask() {
        Ok(Err(WalletError::WalletClosed)) => true,
        Ok(answer) => {
            assert_eq!(answer, Ok(false));
            false
        }
        Err(_) => false,
    });
    assert!(refused, "a call after discard is refused");
    assert!(
        !discarding.is_finished(),
        "the running call still has the wallet"
    );

    transport.release();

    assert_eq!(
        running.join().unwrap(),
        Ok(RegistrationStatus::NotRegistered)
    );
    discarding.join().unwrap();
    assert_eq!(
        block_on(wallet.export_keys()).err(),
        Some(WalletError::WalletClosed)
    );
    // Public, and no call into the wallet.
    assert!(!wallet.shielded_address().is_empty());
    // Discarding again is nothing.
    block_on(wallet.discard());
}

#[test]
fn an_rpc_that_refuses_fails_the_call_without_naming_its_url() {
    // A key in the path and one spelled another way: neither is `api-key=`.
    let rpc_url = "https://rpc.example/v2/path-secret?API-KEY=query-secret";
    let transport = Transport::empty();
    *transport.rpc_refusal.lock().unwrap() = Some((500, HashMap::new()));
    let signer = Keypair::new();
    let wallet = block_on(SprWallet::open(
        config_at(rpc_url),
        signer.pubkey().to_string(),
        signature(&signer),
        Arc::clone(&transport) as Arc<dyn SprTransport>,
    ))
    .unwrap();

    let failure = block_on(wallet.registration_status()).unwrap_err();

    let WalletError::Client { message: reason } = &failure else {
        panic!("{failure:?}");
    };
    assert!(reason.contains("500"), "{reason}");
    assert!(!reason.contains("secret"), "{reason}");
}

#[test]
fn a_rate_limited_rpc_fails_the_call_within_seconds() {
    let transport = Transport::empty();
    let wait = HashMap::from([("retry-after".to_string(), "100".to_string())]);
    *transport.rpc_refusal.lock().unwrap() = Some((429, wait));
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let started = std::time::Instant::now();
    let failure = block_on(wallet.registration_status()).unwrap_err();

    assert!(matches!(failure, WalletError::Client { .. }), "{failure:?}");
    // Asked again a few times, half a second apart, not after 100 seconds.
    assert!(transport.methods(false).len() > 1);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

/// The message of a prepared transaction, parsed.
fn parsed(message: &[u8]) -> solana_message::VersionedMessage {
    wincode::deserialize(message).unwrap()
}

#[test]
fn registration_is_prepared_signed_by_the_application_and_sent() {
    let signer = Keypair::new();
    let account = signer.pubkey().to_string();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();

    // No record yet: the record, with its merge opt-in, is the transaction.
    let pending = block_on(wallet.prepare_registration(true, None, None))
        .unwrap()
        .unwrap();
    assert_eq!(pending.operation(), Operation::Registration);
    assert_eq!(pending.signers(), std::slice::from_ref(&account));
    assert_eq!(pending.fee_payer(), account);
    assert_eq!(pending.last_valid_block_height(), LAST_VALID_BLOCK_HEIGHT);
    let message = pending.message();
    let compiled = parsed(&message);
    assert!(matches!(compiled, solana_message::VersionedMessage::V1(_)));
    let programs: Vec<_> = compiled
        .instructions()
        .iter()
        .map(|instruction| {
            compiled.static_account_keys()[usize::from(instruction.program_id_index)]
        })
        .collect();
    assert!(
        programs.contains(&user_registry_program_id()),
        "{programs:?}"
    );

    // The wallet signs nothing: the application's signature sends it.
    let signature = signer.sign_message(&message);
    assert_eq!(
        block_on(wallet.submit(Arc::clone(&pending), vec![vec![7; 64]])),
        Err(WalletError::SignatureInvalid)
    );
    assert_eq!(
        block_on(wallet.submit(Arc::clone(&pending), Vec::new())),
        Err(WalletError::SignatureCountMismatch {
            expected: 1,
            got: 0
        })
    );
    assert!(transport.sent.lock().unwrap().is_empty());
    assert_eq!(
        block_on(wallet.submit(pending, vec![signature.as_ref().to_vec()])),
        Ok(signature.to_string())
    );
    let sent = transport.sent.lock().unwrap().clone();
    let transaction: solana_transaction::versioned::VersionedTransaction =
        wincode::deserialize(&sent[0]).unwrap();
    assert_eq!(transaction.signatures, [signature]);
    assert_eq!(transaction.message.serialize(), message);

    // The record without its merge opt-in: the opt-in is its own transaction.
    let record = |nullifier_pubkey: &[u8], merging| {
        user_record(&signer, nullifier_pubkey, &keys.viewing_public_key, merging)
    };
    *transport.account.lock().unwrap() = Some(record(&keys.nullifier_public_key, false));
    assert!(block_on(wallet.prepare_registration(false, None, None))
        .unwrap()
        .is_none());
    let opt_in = block_on(wallet.prepare_merging(true, None))
        .unwrap()
        .unwrap();
    assert_eq!(opt_in.operation(), Operation::Merging { enabled: true });

    // Both on chain: nothing is left.
    *transport.account.lock().unwrap() = Some(record(&keys.nullifier_public_key, true));
    assert!(block_on(wallet.prepare_merging(true, None))
        .unwrap()
        .is_none());

    // A record with other keys is a conflict, said as one.
    let another = block_on(
        open(&Keypair::new(), Transport::empty())
            .unwrap()
            .export_keys(),
    )
    .unwrap();
    *transport.account.lock().unwrap() = Some(record(&another.nullifier_public_key, true));
    assert_eq!(
        block_on(wallet.registration_status()),
        Ok(RegistrationStatus::Conflict)
    );
    assert_eq!(
        block_on(wallet.prepare_registration(false, None, None)).err(),
        Some(WalletError::RegistrationConflict { owner: account })
    );
}

#[test]
fn a_prepared_transaction_survives_a_restart_and_a_new_blockhash() {
    let signer = Keypair::new();
    let wallet = open(&signer, Transport::empty()).unwrap();

    let pending = block_on(wallet.prepare_deposit(None, 1_000, None)).unwrap();
    assert_eq!(
        pending.operation(),
        Operation::Deposit {
            mint: None,
            amount: 1_000,
            creates_spl_interface: false
        }
    );
    assert!(pending.cached_output().is_none());

    let snapshot = block_on(wallet.export_prepared_transaction(Arc::clone(&pending))).unwrap();
    let restored = block_on(wallet.restore_prepared_transaction(snapshot)).unwrap();
    assert_eq!(restored.message(), pending.message());
    assert_eq!(restored.operation(), pending.operation());

    let refreshed = block_on(wallet.refresh(Arc::clone(&pending))).unwrap();
    assert_eq!(refreshed.operation(), pending.operation());
    assert_eq!(refreshed.signers(), pending.signers());
    assert_eq!(block_on(wallet.release(pending)), Ok(()));
}

/// A restore or a refresh nobody waits for any more keeps the transaction's
/// UTXOs reserved: it may have been sent, and the application still has
/// what it came from.
#[test]
fn a_restore_or_a_refresh_nobody_waits_for_keeps_the_utxos_reserved() {
    use std::{future::Future, sync::mpsc, task, time::Duration};

    struct Woken(mpsc::Sender<()>);
    impl task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
        }
    }
    /// `call` until it has its answer, which the dropped wait never takes.
    fn unclaimed<T>(call: impl Future<Output = T>) {
        let mut call = Box::pin(call);
        let (woken, wakes) = mpsc::channel();
        let waker = task::Waker::from(Arc::new(Woken(woken)));
        let answer = call.as_mut().poll(&mut task::Context::from_waker(&waker));
        assert!(answer.is_pending());
        wakes.recv_timeout(Duration::from_secs(3)).unwrap();
    }

    // A spend of the UTXO of `deposit_page`, as the wallet of this signer
    // over `config()` exports it.
    let snapshot = include_str!("support/restored-spend.json");
    let signer = Keypair::new_from_array([37; 32]);
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    *transport.deposits.lock().unwrap() = Some(deposit_page(&signer, &keys, 1_500, 3));
    let reserved = || block_on(wallet.balances()).unwrap()[0].reserved;
    let restore = || wallet.restore_prepared_transaction(snapshot.to_owned());

    unclaimed(restore());
    assert_eq!(reserved(), 1_500);
    let restored = block_on(restore()).unwrap();
    unclaimed(restore());
    assert_eq!(reserved(), 1_500);
    unclaimed(wallet.refresh(Arc::clone(&restored)));
    assert_eq!(reserved(), 1_500);
    block_on(wallet.release(restored)).unwrap();
    assert_eq!(reserved(), 0);
}

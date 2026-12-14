//! The wallet under concurrent use, at scale and over time, on a chain in
//! memory. The heavy variants are ignored: run them with
//! `cargo nextest run -p spr-wallet --run-ignored ignored-only stress`.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        PoisonError,
    },
    thread::{self, sleep},
};

use spr_transaction::Mint;

use super::*;

mod chain;
mod concurrency;
mod scale;
mod soak;

use self::chain::{Chain, Faults, NONCE, SPENDER};

/// A seeded xorshift generator: the same seed, the same run.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// Once in `rate` draws; never for zero.
    pub(crate) fn one_in(&mut self, rate: u64) -> bool {
        rate != 0 && self.below(rate) == 0
    }
}

/// The size a heavy variant reads from the environment.
fn size(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A second mint the pool has registered, beside [`MINT`].
const OTHER_MINT: Pubkey = Pubkey::new_from_array([8; 32]);

/// A wallet on a chain of its own, shared as a binding shares it: every call
/// beside the others.
struct Shared {
    chain: Arc<Chain>,
    signer: Keypair,
    wallet: Wallet,
    tokens: [Mint; 2],
}

impl Shared {
    fn new(seed: u64, faults: Faults, config: WalletConfig) -> Arc<Self> {
        let chain = Chain::new(seed, faults);
        let signer = Keypair::new();
        let mut wallet = open_over(&signer, config, chain.transport()).unwrap();
        wallet.settings.send_lookup = QUICK;
        Arc::new(Self {
            tokens: [chain.register(MINT, 7), chain.register(OTHER_MINT, 8)],
            chain,
            signer,
            wallet,
        })
    }

    /// The wallet with `utxos` UTXOs.
    fn funded(seed: u64, faults: Faults, config: WalletConfig, utxos: u64) -> Arc<Self> {
        let shared = Self::new(seed, faults, config);
        shared.deposit(utxos);
        shared
    }

    /// `count` more UTXOs, one in four of them a token's. Returns their
    /// nullifiers.
    fn deposit(&self, count: u64) -> Vec<[u8; 32]> {
        let wallet = self.read();
        (0..count)
            .map(|index| {
                let asset = match index % 8 {
                    3 => self.tokens[0],
                    7 => self.tokens[1],
                    _ => Mint::SOL,
                };
                self.chain.deposit(wallet, asset, 10 + index % 7)
            })
            .collect()
    }

    fn read(&self) -> &Wallet {
        &self.wallet
    }

    /// The signer's signature of `pending`'s message.
    fn signature(&self, pending: &PreparedTransaction) -> Signature {
        self.signer.sign_message(&pending.message())
    }

    fn signatures(&self, pending: &PreparedTransaction) -> Vec<Vec<u8>> {
        vec![self.signature(pending).as_ref().to_vec()]
    }

    /// How many prepared transactions hold UTXOs.
    fn reservations(&self) -> usize {
        self.read().reservations().reserved.len()
    }
}

/// A wallet that reuses a read for a minute.
fn reusing() -> WalletConfig {
    WalletConfig {
        reuse_utxos_ms: Some(60_000),
        ..config()
    }
}

/// What `prepare_spend` does around its proof: select UTXOs of `mint` that
/// cover `amount`, build the message and reserve them.
fn prepare_spend(
    wallet: &Wallet,
    mint: Pubkey,
    amount: u64,
) -> Result<PreparedTransaction, WalletError> {
    let cap = wallet.settings.input_cap(2);
    let (inputs, _held) = wallet.select(|utxos, reserved| {
        let inputs = select_spend_excluding(utxos.utxos(), mint, amount, reserved)
            .map_err(|failure| spend_failure(amount, failure))?;
        within_cap(inputs, amount, cap)
    })?;
    spend_of(wallet, nullifiers(&inputs))
}

/// A prepared spend of the UTXOs with `spends`, which it reserves. Its
/// message names them for the chain, and no two are the same.
fn spend_of(wallet: &Wallet, spends: Vec<[u8; 32]>) -> Result<PreparedTransaction, WalletError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut data = NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes().to_vec();
    assert_eq!(data.len(), NONCE);
    data.extend(spends.iter().flatten());
    let spend = Instruction {
        program_id: SPENDER,
        accounts: Vec::new(),
        data,
    };
    let message = crate::prepared::message(&wallet.owner, &[spend])?;
    let operation = Operation::Spend {
        mint: None,
        payments: Vec::new(),
        created_token_accounts: Vec::new(),
    };
    wallet.reserve(wallet.pending(operation, message)?, spends)
}

/// A UTXO of a read the test plants: of SOL, with a nullifier of its own.
fn planted(index: u64) -> WalletUtxo {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&index.to_le_bytes());
    WalletUtxo {
        utxo_hash: id,
        nullifier: id,
        ..utxo(10, 0, 0)
    }
}

/// `utxos` as the wallet's last read, just made.
fn plant(wallet: &Wallet, utxos: Vec<WalletUtxo>) {
    wallet.recent().utxos = Some((Instant::now(), spendable(utxos)));
}

/// What `work` returns on each of `threads` threads. A thread still running
/// after `limit` fails the test instead of hanging it.
fn on_threads<T: Send + 'static>(
    threads: usize,
    limit: Duration,
    work: impl Fn(usize) -> T + Send + Sync + 'static,
) -> Vec<T> {
    let work = Arc::new(work);
    let handles: Vec<_> = (0..threads)
        .map(|index| {
            let work = Arc::clone(&work);
            thread::spawn(move || work(index))
        })
        .collect();
    let deadline = Instant::now() + limit;
    handles
        .into_iter()
        .map(|handle| {
            while !handle.is_finished() {
                assert!(
                    Instant::now() < deadline,
                    "a call has not returned after {limit:?}: deadlock"
                );
                sleep(Duration::from_millis(1));
            }
            handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
        .collect()
}

/// A refresh of a transaction from before the wallet was opened again does
/// not take the reservation of another spend of its UTXOs for its own.
#[test]
fn a_refresh_after_reopening_respects_another_spend_of_its_utxos() {
    let original = Shared::funded(1, Faults::default(), config(), 1);
    let old = prepare_spend(original.read(), Mint::SOL.asset, 1).unwrap();
    let reopened = open_over(&original.signer, config(), original.chain.transport()).unwrap();
    let current = prepare_spend(&reopened, Mint::SOL.asset, 1).unwrap();
    assert_ne!(old.message(), current.message());
    assert_eq!(old.spends, current.spends);
    assert!(reopened.refresh(&old).is_err());
    assert_eq!(reopened.reservations().reserved.len(), 1);
}

/// A restored spend holds its UTXOs until it has an outcome, refreshed or
/// not: the blockhash a refresh gives it does not end that.
#[test]
fn a_refresh_keeps_the_utxos_of_a_restored_spend_past_its_blockhash() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let pending = prepare_spend(shared.read(), Mint::SOL.asset, 1).unwrap();
    let snapshot = shared.read().export_prepared_transaction(&pending).unwrap();
    let reopened = open_over(&shared.signer, config(), shared.chain.transport()).unwrap();
    let restored = reopened.restore_prepared_transaction(snapshot).unwrap();
    let refreshed = reopened.refresh(&restored).unwrap();
    assert_eq!(refreshed.message(), restored.message());
    shared.chain.expire_blockhashes();
    assert!(reopened.spendable_utxos().unwrap().is_empty());
    let refreshed = reopened.refresh(&refreshed).unwrap();
    assert_ne!(refreshed.message(), restored.message());
    shared.chain.expire_blockhashes();
    assert!(reopened.spendable_utxos().unwrap().is_empty());
    reopened.release(&restored);
    assert_eq!(reopened.spendable_utxos().unwrap().len(), 1);
}

/// The chain's refusal of a spend with one blockhash says nothing of it with
/// another: its UTXOs stay held while that one may still land.
#[test]
fn a_refusal_keeps_the_utxos_of_a_spend_sent_with_another_blockhash() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let original = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared.chain.expire_blockhashes();
    let refreshed = wallet.refresh(&original).unwrap();
    shared.chain.script(&[chain::Fate::Dropped]);
    assert!(matches!(
        wallet.submit(&refreshed, shared.signatures(&refreshed)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    let refused = wallet.submit(&original, shared.signatures(&original));
    assert!(
        matches!(refused, Err(WalletError::Client { .. })),
        "{refused:?}"
    );
    assert_eq!(shared.reservations(), 1);
    assert!(wallet.spendable_utxos().unwrap().is_empty());

    // The refreshed one lands after all, and has its outcome.
    assert!(shared.chain.send(&VersionedTransaction {
        message: refreshed.message.clone(),
        signatures: vec![shared.signature(&refreshed)],
    }));
    let signature = shared.signature(&refreshed).to_string();
    wallet.confirm(&refreshed, signature).unwrap();
    assert_eq!(shared.reservations(), 0);
}

/// So does the refusal of a refreshed spend, for the one handed out for
/// sending before it.
#[test]
fn a_refusal_of_a_refreshed_spend_keeps_the_utxos_of_the_one_handed_out() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let original = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    let by_signer = TransactionSignature {
        signer: shared.signer.pubkey().to_string(),
        signature: shared.signature(&original).as_ref().to_vec(),
    };
    original.signed_transaction(vec![by_signer]).unwrap();
    shared.chain.expire_blockhashes();
    let refreshed = wallet.refresh(&original).unwrap();
    shared.chain.expire_blockhashes();
    let refused = wallet.submit(&refreshed, shared.signatures(&refreshed));
    assert!(
        matches!(refused, Err(WalletError::Client { .. })),
        "{refused:?}"
    );
    assert_eq!(shared.reservations(), 1);
    wallet.release(&original);
    assert_eq!(shared.reservations(), 0);
}

/// Signing a transaction for the application to send does not wait for a
/// send of it in progress.
#[test]
fn signing_does_not_wait_for_a_send() {
    use std::sync::mpsc;
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let pending = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    let held = shared.chain.hold("sendTransaction");
    let (done, signed) = mpsc::channel();
    thread::scope(|scope| {
        let submitting = scope.spawn(|| wallet.submit(&pending, shared.signatures(&pending)));
        held.reached();
        let signing = scope.spawn(|| {
            let by_signer = TransactionSignature {
                signer: shared.signer.pubkey().to_string(),
                signature: shared.signature(&pending).as_ref().to_vec(),
            };
            done.send(pending.signed_transaction(vec![by_signer]))
                .unwrap();
        });
        let signed = signed.recv_timeout(Duration::from_secs(3));
        held.release();
        signing.join().unwrap();
        submitting.join().unwrap().unwrap();
        signed.expect("signing waited for the send").unwrap();
    });
}

/// Nor does a refusal free the UTXOs of a spend that is being sent with
/// another blockhash: that send may reach the chain.
#[test]
fn a_refusal_keeps_the_utxos_of_a_spend_being_sent_with_another_blockhash() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let original = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared.chain.expire_blockhashes();
    let refreshed = wallet.refresh(&original).unwrap();
    // The refreshed one never reaches the chain and its response is lost,
    // after the original was refused.
    shared.chain.script(&[chain::Fate::Dropped]);
    let held = shared.chain.hold("sendTransaction");
    thread::scope(|scope| {
        let sending = scope.spawn(|| wallet.submit(&refreshed, shared.signatures(&refreshed)));
        held.reached();
        let refused = wallet.submit(&original, shared.signatures(&original));
        held.release();
        assert!(
            matches!(refused, Err(WalletError::Client { .. })),
            "{refused:?}"
        );
        assert!(matches!(
            sending.join().unwrap(),
            Err(WalletError::TransactionOutcomeUnknown { .. })
        ));
    });
    assert_eq!(shared.reservations(), 1);
    assert!(wallet.spendable_utxos().unwrap().is_empty());
}

/// A refusal of the spend a refresh came from leaves the refreshed one its
/// UTXOs: it is the one to send. Its own refusal frees them.
#[test]
fn a_refusal_of_the_spend_refreshed_from_keeps_the_utxos_of_the_refreshed_one() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let refused = |pending: &PreparedTransaction| {
        let outcome = wallet.submit(pending, shared.signatures(pending));
        assert!(
            matches!(outcome, Err(WalletError::Client { .. })),
            "{outcome:?}"
        );
        shared.reservations()
    };
    let original = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared.chain.expire_blockhashes();
    let refreshed = wallet.refresh(&original).unwrap();
    assert_eq!(refused(&original), 1);
    shared.chain.expire_blockhashes();
    assert_eq!(refused(&refreshed), 0);
}

/// A spend the chain refused in simulation is sent again: it holds its
/// UTXOs again, as that send may land.
#[test]
fn a_spend_sent_again_after_a_refusal_holds_its_utxos_again() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let pending = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    // The second send never reaches the chain and its response is lost.
    shared
        .chain
        .script(&[chain::Fate::Refused, chain::Fate::Dropped]);
    let refused = wallet.submit(&pending, shared.signatures(&pending));
    assert!(
        matches!(&refused, Err(WalletError::Client { message }) if message.contains(chain::UNFUNDED)),
        "{refused:?}"
    );
    assert_eq!(shared.reservations(), 0);
    assert!(matches!(
        wallet.submit(&pending, shared.signatures(&pending)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(shared.reservations(), 1);
    assert!(matches!(
        prepare_spend(wallet, Mint::SOL.asset, 1),
        Err(WalletError::UtxosReserved { .. })
    ));

    // It lands after all, and has its outcome.
    assert!(shared.chain.send(&VersionedTransaction {
        message: pending.message.clone(),
        signatures: vec![shared.signature(&pending)],
    }));
    let signature = shared.signature(&pending).to_string();
    wallet.confirm(&pending, signature).unwrap();
    assert_eq!(shared.reservations(), 0);
}

/// So does one the application sent itself after the refusal, once the
/// wallet is asked what became of it.
#[test]
fn a_spend_the_application_sent_after_a_refusal_holds_its_utxos_again() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let pending = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared.chain.script(&[chain::Fate::Refused]);
    assert!(wallet
        .submit(&pending, shared.signatures(&pending))
        .is_err());
    assert_eq!(shared.reservations(), 0);
    let signature = shared.signature(&pending).to_string();
    assert!(matches!(
        wallet.confirm(&pending, signature),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(shared.reservations(), 1);
}

/// A refused spend is not sent again once another spend holds its UTXOs.
#[test]
fn a_refused_spend_is_not_sent_again_over_the_utxos_of_another() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let pending = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared.chain.script(&[chain::Fate::Refused]);
    assert!(wallet
        .submit(&pending, shared.signatures(&pending))
        .is_err());
    let other = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    assert_eq!(other.spends, pending.spends);
    let sends = shared.chain.asked(Some("sendTransaction"));
    let again = wallet.submit(&pending, shared.signatures(&pending));
    assert!(
        matches!(&again, Err(WalletError::Client { message }) if message.contains("another prepared")),
        "{again:?}"
    );
    assert_eq!(shared.chain.asked(Some("sendTransaction")), sends);
    assert!(!shared.chain.landed(&shared.signature(&pending)));

    // The other one is sent with them.
    wallet.submit(&other, shared.signatures(&other)).unwrap();
}

/// One that may have gone out is sent again whatever holds its UTXOs by
/// now: it may land anyway, and holds them until its outcome is known.
#[test]
fn a_spend_that_may_have_gone_out_is_sent_again_over_the_utxos_of_another() {
    let shared = Shared::funded(1, Faults::default(), config(), 1);
    let wallet = shared.read();
    let pending = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    shared
        .chain
        .script(&[chain::Fate::Dropped, chain::Fate::Dropped]);
    let unknown = |outcome| matches!(outcome, Err(WalletError::TransactionOutcomeUnknown { .. }));
    assert!(unknown(
        wallet.submit(&pending, shared.signatures(&pending))
    ));
    wallet.release(&pending);
    let other = prepare_spend(wallet, Mint::SOL.asset, 1).unwrap();
    assert_eq!(other.spends, pending.spends);
    assert!(unknown(
        wallet.submit(&pending, shared.signatures(&pending))
    ));
    assert_eq!(shared.reservations(), 2);
}

/// Restoring a spend that was refreshed since leaves the refreshed one the
/// later of the two: the chain's refusal of the restored one keeps its UTXOs.
#[test]
fn a_refusal_of_a_spend_restored_after_its_refresh_keeps_the_utxos_of_the_refreshed_one() {
    use serde_json::json;
    let signer = Keypair::new();
    let hashes = AtomicU64::new(1);
    let (wallet, _) = rpc_wallet_with(&signer, reusing(), move |method| match method {
        "getLatestBlockhash" => {
            let n = hashes.fetch_add(1, Ordering::SeqCst);
            let blockhash = Pubkey::new_from_array([n as u8; 32]).to_string();
            json!({"result":{"context":{"slot":n},"value":{
                "blockhash":blockhash,"lastValidBlockHeight":100+n
            }}})
        }
        "getBlockHeight" => json!({"result": 5}),
        // The chain ran it and refused it.
        "getSignatureStatuses" => {
            let mut failed = status(true);
            let error = json!({"InstructionError":[0,{"Custom":42}]});
            failed["result"]["value"][0]["err"] = error.clone();
            failed["result"]["value"][0]["status"] = json!({"Err":error});
            failed
        }
        _ => panic!("unexpected request {method}"),
    });
    plant(&wallet, vec![planted(1)]);
    let original = prepare_spend(&wallet, Mint::SOL.asset, 1).unwrap();
    let saved = wallet.export_prepared_transaction(&original).unwrap();
    let refreshed = wallet.refresh(&original).unwrap();
    assert_ne!(original.message(), refreshed.message());
    let restored = wallet.restore_prepared_transaction(saved).unwrap();
    assert_eq!(restored.message(), original.message());
    let signature = signer.sign_message(&restored.message()).to_string();
    let refused = wallet.confirm(&restored, signature);
    assert!(
        matches!(refused, Err(WalletError::Client { .. })),
        "{refused:?}"
    );
    assert!(wallet.reserved().unwrap().contains(&refreshed.spends[0]));
}

//! One wallet shared by many threads, on a network that loses responses,
//! refuses sends and lags.

use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
};

use spr_transaction::SOL_MINT;

use super::{chain::Fate, *};

/// The work of one run.
#[derive(Clone, Copy)]
struct Load {
    threads: usize,
    /// Calls per thread.
    steps: usize,
    utxos: u64,
    seed: u64,
    faults: Faults,
}

/// The most prepared spends a thread keeps at once.
const KEPT: usize = 3;

/// What the wallet must respect, as the test keeps it.
#[derive(Default)]
struct Ledger {
    next_owner: u64,
    /// The prepared spend that holds each UTXO, and the last block height it
    /// holds it at.
    holds: HashMap<[u8; 32], (u64, u64)>,
    /// The UTXOs of the sends the wallet reported landed.
    settled: HashSet<[u8; 32]>,
}

impl Ledger {
    /// `spend` holds its UTXOs from now on. Another spend may have held one
    /// only up to a height the chain is past.
    fn hold(&mut self, spend: &Spend, height: u64) {
        for utxo in &spend.pending.spends {
            if let Some((owner, until)) = self.holds.insert(*utxo, (spend.owner, spend.until)) {
                assert!(
                    owner == spend.owner || until < height,
                    "two live prepared spends hold one UTXO"
                );
            }
        }
    }

    fn release(&mut self, spend: &Spend) {
        self.holds.retain(|_, (owner, _)| *owner != spend.owner);
    }
}

/// A prepared spend a thread keeps.
struct Spend {
    owner: u64,
    /// The last block height its reservation holds at.
    until: u64,
    /// Restored: it may have gone out with the blockhash it had.
    restored: bool,
    /// Whether the wallet holds its UTXOs: not since the chain refused it,
    /// until it is refreshed or sent again.
    held: bool,
    pending: PreparedTransaction,
}

/// What a thread did.
#[derive(Default, Debug)]
struct Tally {
    prepared: usize,
    refreshed: usize,
    landed: usize,
    refused: usize,
    unknown: usize,
    released: usize,
    reads: usize,
}

struct Worker {
    shared: Arc<Shared>,
    ledger: Arc<Mutex<Ledger>>,
    load: Load,
    rng: Rng,
    /// Prepared and not sent.
    kept: Vec<Spend>,
    /// Sent, with an unknown outcome.
    unknown: Vec<Spend>,
    tally: Tally,
}

impl Worker {
    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One of the kept spends, taken out.
    fn take(&mut self) -> Option<Spend> {
        let count = self.kept.len() as u64;
        (count > 0).then(|| self.kept.swap_remove(self.rng.below(count) as usize))
    }

    /// `result`'s value, or `None` for a failure the network's faults explain.
    fn expect<T>(&self, result: Result<T, WalletError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(WalletError::Client { .. } | WalletError::IndexerBehind { .. })
                if self.load.faults.fails > 0 =>
            {
                None
            }
            Err(failure) => panic!("a call failed on a working network: {failure:?}"),
        }
    }

    fn step(&mut self) {
        match self.rng.below(20) {
            0..=5 => self.prepare(),
            6..=7 => self.refresh(),
            8..=10 => self.submit(),
            11 => self.send_and_confirm(),
            12 => self.release(),
            13 => self.resolve(),
            14..=18 => self.read(),
            _ => self.disturb(),
        }
    }

    /// Prepare a spend, as the one call that runs alone.
    fn prepare(&mut self) {
        if self.kept.len() + self.unknown.len() >= KEPT {
            return;
        }
        let mint = if self.rng.one_in(4) { MINT } else { SOL_MINT };
        let amount = 1 + self.rng.below(16);
        let wallet = self.shared.read();
        let pending = match prepare_spend(wallet, mint, amount) {
            Err(
                WalletError::InsufficientPrivateBalance { .. } | WalletError::UtxosReserved { .. },
            ) => return,
            prepared => match self.expect(prepared) {
                Some(pending) => pending,
                None => return,
            },
        };
        let mut until = pending.last_valid_block_height;
        // Saved and restored, as across a restart: it then holds until released.
        let restored = self.rng.one_in(8);
        let pending = if restored {
            until = u64::MAX;
            let saved = wallet.export_prepared_transaction(&pending).unwrap();
            wallet.restore_prepared_transaction(saved).unwrap()
        } else {
            pending
        };
        let mut ledger = self.ledger();
        assert!(
            pending
                .spends
                .iter()
                .all(|utxo| !ledger.settled.contains(utxo)),
            "a spend selected a UTXO a settled send spent"
        );
        ledger.next_owner += 1;
        let spend = Spend {
            owner: ledger.next_owner,
            until,
            restored,
            held: true,
            pending,
        };
        ledger.hold(&spend, self.shared.chain.height());
        drop(ledger);
        self.kept.push(spend);
        self.tally.prepared += 1;
    }

    fn refresh(&mut self) {
        let Some(mut spend) = self.take() else { return };
        let wallet = self.shared.read();
        match wallet.refresh(&spend.pending) {
            Ok(refreshed) => {
                assert!(holds(wallet, &refreshed), "a refreshed spend holds nothing");
                spend.until = spend.until.max(refreshed.last_valid_block_height);
                spend.pending = refreshed;
                spend.held = true;
                self.ledger().hold(&spend, self.shared.chain.height());
                self.tally.refreshed += 1;
            }
            Err(WalletError::Client { message }) if message.contains("another prepared") => {
                assert!(
                    !spend.held || spend.until < self.shared.chain.height(),
                    "a live spend lost its UTXOs to another"
                );
                self.ledger().release(&spend);
                return;
            }
            Err(failure) => {
                self.expect::<()>(Err(failure));
            }
        }
        self.kept.push(spend);
    }

    fn submit(&mut self) {
        if let Some(spend) = self.take() {
            self.send(spend);
        }
    }

    /// The wallet sends `spend`. One the chain refused holds its UTXOs again,
    /// unless a spend prepared since holds one: then nothing is sent.
    fn send(&mut self, mut spend: Spend) {
        let shared = Arc::clone(&self.shared);
        let wallet = shared.read();
        let again = !spend.held && !spend.pending.sent.is_sent();
        let outcome = match wallet.submit(&spend.pending, shared.signatures(&spend.pending)) {
            Err(WalletError::Client { message }) if message.contains("another prepared") => {
                assert!(
                    again || spend.until < shared.chain.height(),
                    "a live spend lost its UTXOs to another"
                );
                self.ledger().release(&spend);
                return;
            }
            // Nothing was sent: the wallet could not ask who holds its UTXOs.
            Err(WalletError::Client { message }) if !refused_in_simulation(&message) => {
                self.expect::<()>(Err(WalletError::Client { message }));
                return self.kept.push(spend);
            }
            outcome => outcome,
        };
        // It was sent: it took its UTXOs from no live spend.
        let sent = matches!(
            outcome,
            Ok(_)
                | Err(WalletError::TransactionOutcomeUnknown { .. }
                    | WalletError::TransactionNotIndexed { .. })
        );
        if again && sent {
            spend.until = spend.pending.last_valid_block_height;
            spend.held = true;
            let height = shared.chain.height();
            if spend.until >= height {
                self.ledger().hold(&spend, height);
            }
        }
        self.settle(wallet, spend, outcome.map(drop));
    }

    /// The application sends the spend itself, or fails to, and asks the
    /// wallet what became of it.
    fn send_and_confirm(&mut self) {
        let Some(spend) = self.take() else { return };
        let shared = Arc::clone(&self.shared);
        let signature = shared.signature(&spend.pending);
        if !self.rng.one_in(4) {
            shared.chain.send(&VersionedTransaction {
                signatures: vec![signature],
                message: spend.pending.message.clone(),
            });
        }
        let wallet = shared.read();
        let outcome = wallet.confirm(&spend.pending, signature.to_string());
        self.settle(wallet, spend, outcome);
    }

    /// A send with an unknown outcome is sent again, or looked up and given up.
    fn resolve(&mut self) {
        let Some(spend) = self.unknown.pop() else {
            return;
        };
        if self.rng.one_in(2) {
            return self.send(spend);
        }
        let shared = Arc::clone(&self.shared);
        let wallet = shared.read();
        let signature = shared.signature(&spend.pending).to_string();
        match wallet.confirm(&spend.pending, signature) {
            Err(WalletError::TransactionOutcomeUnknown { .. }) => self.give_up(wallet, spend),
            outcome => self.settle(wallet, spend, outcome),
        }
    }

    fn release(&mut self) {
        let Some(spend) = self.take() else { return };
        let shared = Arc::clone(&self.shared);
        self.give_up(shared.read(), spend);
    }

    fn give_up(&mut self, wallet: &Wallet, spend: Spend) {
        wallet.release(&spend.pending);
        assert!(
            !holds(wallet, &spend.pending),
            "a released spend holds UTXOs"
        );
        self.ledger().release(&spend);
        self.tally.released += 1;
    }

    /// What `outcome` of a send must mean on the chain and in the wallet.
    fn settle(&mut self, wallet: &Wallet, mut spend: Spend, outcome: Result<(), WalletError>) {
        let chain = &self.shared.chain;
        let landed = chain.landed(&self.shared.signature(&spend.pending));
        let expired = spend.pending.last_valid_block_height < chain.height();
        match outcome {
            Ok(()) | Err(WalletError::TransactionNotIndexed { .. }) => {
                assert!(landed, "a send the chain does not have was reported landed");
                self.ledger().settled.extend(&spend.pending.spends);
                self.tally.landed += 1;
            }
            Err(WalletError::TransactionOutcomeUnknown { .. }) => {
                self.tally.unknown += 1;
                return self.unknown.push(spend);
            }
            Err(WalletError::UtxosAlreadySpent) => {
                assert!(!landed, "a send that landed was reported refused");
                self.tally.refused += 1;
            }
            // Refused in simulation: it can be sent again, and a refresh may
            // still save one refused for its blockhash.
            Err(WalletError::Client { message }) if refused_in_simulation(&message) => {
                assert!(!landed, "a send that landed was reported refused");
                assert!(
                    expired || !message.contains("Blockhash"),
                    "a send was refused for its blockhash before it expired"
                );
                // The one it was restored as may still land: only a refresh
                // of that one is refused here.
                assert_eq!(
                    holds(wallet, &spend.pending),
                    spend.restored,
                    "only a refused spend that may land with another blockhash holds UTXOs"
                );
                if !spend.restored {
                    self.ledger().release(&spend);
                    spend.held = false;
                }
                self.tally.refused += 1;
                return self.kept.push(spend);
            }
            Err(failure) => panic!("a send failed as no send should: {failure:?}"),
        }
        assert!(
            !holds(wallet, &spend.pending),
            "a settled spend holds UTXOs"
        );
        self.ledger().release(&spend);
    }

    /// A read, checked against what the chain had while it ran.
    fn read(&mut self) {
        let chain = &self.shared.chain;
        let wallet = self.shared.read();
        let version = chain.version();
        let spent = chain.spent_ids();
        let total =
            |balances: &[TokenBalance]| balances.iter().map(|held| held.amount).sum::<u64>();
        let mut totals: Vec<u64> = Vec::new();
        match self.rng.below(6) {
            0 => totals.extend(self.expect(wallet.balances()).map(|read| total(&read))),
            1 => {
                self.expect(wallet.private_balance(None));
                self.expect(wallet.private_balance(Some(MINT.to_string())));
            }
            2 => {
                if let Some(overview) = self.expect(wallet.overview()) {
                    assert!(overview
                        .activity
                        .is_sorted_by_key(|entry| Reverse(entry.slot)));
                    totals.push(total(&overview.balances));
                }
            }
            3 => {
                if let Some(listed) = self.expect(wallet.spendable_utxos()) {
                    assert!(
                        listed.iter().all(|utxo| !spent.contains(&utxo.id)),
                        "a read listed a UTXO spent before it began"
                    );
                }
            }
            4 => {
                if let Some(activity) = self.expect(wallet.activity()) {
                    assert!(activity.is_sorted_by_key(|entry| Reverse(entry.slot)));
                }
            }
            _ => {
                let signature = Signature::from([self.rng.below(8) as u8; 64]).to_string();
                if let Some(lookup) = self.expect(wallet.transaction(signature, Vec::new())) {
                    assert_eq!(lookup.status, crate::LookupStatus::NotFound);
                }
            }
        }
        if let Some(total) = totals.pop() {
            assert!(
                chain.totals_since(version).contains(&total),
                "a read reported a balance the chain never had while it ran"
            );
        }
        self.check(wallet);
        self.tally.reads += 1;
    }

    /// What the wallet keeps: no read from before a settled send, and no more
    /// reservations than the threads' prepared spends.
    fn check(&self, wallet: &Wallet) {
        let settled = self.ledger().settled.clone();
        if let Some((_, read)) = &wallet.recent().utxos {
            assert!(
                read.utxos().all(|utxo| !settled.contains(&utxo.nullifier)),
                "a read begun before a send settled is kept after it"
            );
        }
        // A refresh holds its old and its new reservation for a moment.
        let bound = self.load.threads * (KEPT + 1);
        assert!(wallet.reservations().reserved.len() <= bound);
        assert!(wallet.block_times().slots.len() <= self.shared.chain.version());
    }

    /// The world moves: the reuse ends, the blockhashes expire, or another
    /// client spends a UTXO a kept spend holds.
    fn disturb(&mut self) {
        match self.rng.below(4) {
            0 => self.shared.chain.expire_blockhashes(),
            1 => {
                if let Some(spend) = self.kept.first() {
                    self.shared.chain.spend(&spend.pending.spends[..1]);
                }
            }
            _ => self.shared.read().recent().forget(),
        }
    }

    /// Every spend still kept is released.
    fn finish(mut self) -> Tally {
        let wallet = self.shared.read();
        for spend in self.kept.drain(..).chain(self.unknown.drain(..)) {
            wallet.release(&spend.pending);
            self.ledger
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .release(&spend);
        }
        self.tally
    }
}

/// Whether `message` is the chain's refusal of a send in simulation.
fn refused_in_simulation(message: &str) -> bool {
    message.contains("Blockhash") || message.contains(chain::UNFUNDED)
}

/// Whether `pending`'s reservation is in the wallet.
fn holds(wallet: &Wallet, pending: &PreparedTransaction) -> bool {
    wallet.reservations().reserved.contains_key(&pending.key())
}

/// `load` on one wallet, every invariant checked as it runs and at its end.
fn run(load: Load) -> Tally {
    let shared = Shared::funded(load.seed, load.faults, reusing(), load.utxos);
    let ledger = Arc::new(Mutex::new(Ledger::default()));
    let (workers, records) = (Arc::clone(&shared), Arc::clone(&ledger));
    // Five seconds a call, and a minute: more is a call that does not return.
    let limit = Duration::from_secs(60 + 5 * load.steps as u64);
    let tallies = on_threads(load.threads, limit, move |index| {
        let mut worker = Worker {
            shared: Arc::clone(&workers),
            ledger: Arc::clone(&records),
            load,
            rng: Rng::new(load.seed * 1_000 + index as u64),
            kept: Vec::new(),
            unknown: Vec::new(),
            tally: Tally::default(),
        };
        for _ in 0..load.steps {
            worker.step();
        }
        worker.finish()
    });
    assert_eq!(shared.reservations(), 0, "every spend settled or released");
    assert!(ledger.lock().unwrap().holds.is_empty());
    // The wallet ends where the chain is.
    let wallet = shared.read();
    let spendable = (0..50)
        .find_map(|_| wallet.spendable().ok())
        .expect("a read succeeds");
    assert!(spendable
        .utxos()
        .all(|utxo| !shared.chain.is_spent(&utxo.nullifier)));
    let total: u64 = spendable.utxos().map(|utxo| utxo.utxo.amount).sum();
    assert_eq!(shared.chain.totals_since(shared.chain.version()), [total]);
    tallies
        .into_iter()
        .fold(Tally::default(), |sum, tally| Tally {
            prepared: sum.prepared + tally.prepared,
            refreshed: sum.refreshed + tally.refreshed,
            landed: sum.landed + tally.landed,
            refused: sum.refused + tally.refused,
            unknown: sum.unknown + tally.unknown,
            released: sum.released + tally.released,
            reads: sum.reads + tally.reads,
        })
}

/// A network that delays, loses and refuses, without failing a request.
fn rough(latency: Duration) -> Faults {
    Faults {
        latency,
        fails: 0,
        late: 9,
        lost: 6,
        dropped: 8,
        refused: 7,
        lags: 25,
    }
}

#[test]
fn concurrent_calls_keep_every_utxo_with_one_spend_and_every_read_true() {
    let tally = run(Load {
        threads: 4,
        steps: 24,
        utxos: 12,
        seed: 1,
        faults: rough(Duration::from_micros(200)),
    });
    assert!(tally.prepared > 0 && tally.reads > 0);
}

#[test]
fn concurrent_calls_survive_a_failing_transport() {
    let tally = run(Load {
        threads: 4,
        steps: 24,
        utxos: 12,
        seed: 2,
        faults: Faults {
            fails: 15,
            ..rough(Duration::from_micros(200))
        },
    });
    assert!(tally.prepared > 0 && tally.reads > 0);
}

#[test]
#[ignore = "heavy: STRESS_THREADS x STRESS_STEPS calls per seed, STRESS_SEEDS seeds"]
fn concurrent_calls_keep_the_wallet_consistent_under_load() {
    let threads = size("STRESS_THREADS", 16) as usize;
    let steps = size("STRESS_STEPS", 200) as usize;
    for seed in 1..=size("STRESS_SEEDS", 2) {
        let began = Instant::now();
        let tally = run(Load {
            threads,
            steps,
            utxos: (2 * KEPT * threads) as u64,
            seed,
            faults: Faults {
                fails: if seed % 2 == 0 { 40 } else { 0 },
                ..rough(Duration::from_millis(1))
            },
        });
        println!("seed {seed}: {tally:?} in {:?}", began.elapsed());
    }
}

/// Calls that prepare at the same time take different UTXOs, and hold them
/// only for as long as they prepare.
#[test]
fn spends_prepared_at_the_same_time_take_different_utxos() {
    const SPENDS: usize = 16;
    let shared = Shared::new(6, Faults::default(), reusing());
    plant(shared.read(), (0..SPENDS as u64).map(planted).collect());
    // Every call still holds its selection when the last one selects.
    let selected = Arc::new(std::sync::Barrier::new(SPENDS));
    let preparing = Arc::clone(&shared);
    let taken = on_threads(SPENDS, Duration::from_secs(30), move |_| {
        let (inputs, _held) = preparing
            .read()
            .select(|utxos, reserved| {
                Ok(select_spend_excluding(
                    utxos.utxos(),
                    SOL_MINT,
                    10,
                    reserved,
                )?)
            })
            .unwrap();
        selected.wait();
        nullifiers(&inputs)
    });
    let distinct: HashSet<_> = taken.iter().flatten().collect();
    assert_eq!((taken.concat().len(), distinct.len()), (SPENDS, SPENDS));
    assert_eq!(shared.reservations(), 0, "none became a prepared spend");
}

/// A spend prepared and settled while another call reads for its own: that
/// read holds what the spend took, without a reservation left to say so.
#[test]
fn a_spend_settled_during_another_spends_read_is_not_selected_from_it() {
    let shared = Shared::funded(7, Faults::default(), config(), 2);
    let held = shared.chain.hold("getShieldedTransactionsByNullifiers");
    let other = Arc::clone(&shared);
    let late = thread::spawn(move || prepare_spend(other.read(), SOL_MINT, 1).unwrap());
    held.reached();
    let settled = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    shared
        .read()
        .submit(&settled, shared.signatures(&settled))
        .unwrap();
    held.release();
    let late = late.join().unwrap();
    assert!(late
        .spends
        .iter()
        .all(|utxo| !settled.spends.contains(utxo)));
}

/// A read that began before a send settled may hold the UTXOs the send
/// spent: a spend after the send reads again instead of selecting from it.
#[test]
fn a_read_begun_before_a_send_settled_is_not_reused_after_it() {
    let shared = Shared::funded(3, Faults::default(), reusing(), 4);
    let pending = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    // The read has its UTXOs, the spent ones too, when the send lands.
    let held = shared.chain.hold("getShieldedTransactionsByNullifiers");
    let reader = Arc::clone(&shared);
    let read = thread::spawn(move || reader.read().balances().unwrap());
    held.reached();
    let before = shared.chain.totals_since(shared.chain.version())[0];
    shared
        .read()
        .submit(&pending, shared.signatures(&pending))
        .unwrap();
    held.release();
    let stale: u64 = read.join().unwrap().iter().map(|held| held.amount).sum();
    assert_eq!(stale, before, "the read counted the UTXOs the send spent");

    let reads = shared.chain.asked(Some("getSlot"));
    let next = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    assert_eq!(shared.chain.asked(Some("getSlot")), reads + 1, "read again");
    assert!(next
        .spends
        .iter()
        .all(|utxo| !pending.spends.contains(utxo)));
}

/// Two submits of one spend, as a double tap makes them: both report that
/// it landed, and its UTXOs are free of it once.
#[test]
fn two_submits_of_one_spend_both_report_it_landed() {
    let shared = Shared::funded(4, Faults::default(), config(), 2);
    let pending = Arc::new(prepare_spend(shared.read(), SOL_MINT, 1).unwrap());
    let (sender, sent) = (Arc::clone(&shared), Arc::clone(&pending));
    let outcomes = on_threads(2, Duration::from_secs(30), move |_| {
        sender.read().submit(&sent, sender.signatures(&sent))
    });
    let signature = shared.signature(&pending).to_string();
    assert_eq!(outcomes, [Ok(signature.clone()), Ok(signature)]);
    assert_eq!(shared.reservations(), 0);
    assert_eq!(shared.read().spendable_utxos().unwrap().len(), 1);
}

/// A send whose response is lost is looked up: found when it landed, and
/// unknown, its UTXOs still held, when it never reached the chain.
#[test]
fn a_lost_response_is_looked_up_before_the_utxos_are_free() {
    let shared = Shared::funded(5, Faults::default(), config(), 2);
    shared.chain.script(&[Fate::Lost, Fate::Dropped]);
    let landed = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    let wallet = shared.read();
    wallet
        .submit(&landed, shared.signatures(&landed))
        .expect("found by the lookup");
    let dropped = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    assert!(dropped
        .spends
        .iter()
        .all(|utxo| !landed.spends.contains(utxo)));
    let wallet = shared.read();
    assert!(matches!(
        wallet.submit(&dropped, shared.signatures(&dropped)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(
        wallet.reserved().unwrap(),
        dropped.spends.iter().copied().collect()
    );
}

/// Two spends past their last valid block height that held the same UTXO in
/// turn are refreshed at once: one of them keeps it.
#[test]
fn concurrent_refreshes_do_not_share_a_utxo() {
    for seed in 0..20 {
        let shared = Shared::funded(seed, Faults::default(), config(), 1);
        let utxo = shared
            .read()
            .spendable()
            .unwrap()
            .utxos()
            .next()
            .unwrap()
            .nullifier;
        let expired: Vec<_> = (0..2)
            .map(|_| {
                let spend = spend_of(shared.read(), vec![utxo]).unwrap();
                shared.chain.expire_blockhashes();
                Arc::new(spend)
            })
            .collect();
        let racing = Arc::clone(&shared);
        let refreshed = on_threads(2, Duration::from_secs(30), move |index| {
            racing.read().refresh(&expired[index]).is_ok()
        });
        assert_eq!(
            refreshed.iter().filter(|refreshed| **refreshed).count(),
            1,
            "seed {seed}"
        );
        assert_eq!(shared.reservations(), 1);
    }
}

/// Reads hold no lock across the network: eight at once take far less than
/// eight in turn.
#[test]
fn reads_run_beside_each_other() {
    let faults = Faults {
        latency: Duration::from_millis(3),
        ..Faults::default()
    };
    let shared = Shared::funded(6, faults, config(), 2);
    let read = |shared: &Shared| shared.read().balances().unwrap();
    read(&shared);
    let began = Instant::now();
    (0..8).for_each(|_| drop(read(&shared)));
    let in_turn = began.elapsed();
    let readers = Arc::clone(&shared);
    let began = Instant::now();
    on_threads(8, Duration::from_secs(60), move |_| read(&readers));
    let at_once = began.elapsed();
    assert!(
        at_once * 2 < in_turn,
        "{at_once:?} at once, {in_turn:?} in turn"
    );
}

/// What `read` returns when the send of a prepared spend lands and settles
/// while it runs: the read has the indexer's answer from before the send.
/// The wallet holds three UTXOs and the spend one of them.
fn read_across_a_send<T: Send + 'static>(
    seed: u64,
    read: impl FnOnce(&Wallet) -> T + Send + 'static,
) -> T {
    let shared = Shared::funded(seed, Faults::default(), config(), 3);
    let pending = prepare_spend(shared.read(), SOL_MINT, 1).unwrap();
    let held = shared.chain.hold("getShieldedTransactionsByNullifiers");
    let reader = Arc::clone(&shared);
    let reading = thread::spawn(move || read(reader.read()));
    held.reached();
    shared
        .read()
        .submit(&pending, shared.signatures(&pending))
        .unwrap();
    held.release();
    reading.join().unwrap()
}

/// A UTXO that a spend held when a listing began and that the spend's send
/// took while it ran was free at no time: the listing leaves it out.
#[test]
fn a_listing_leaves_out_a_utxo_a_send_spent_while_it_ran() {
    let listed = read_across_a_send(7, |wallet| wallet.spendable_utxos().unwrap());
    assert_eq!(listed.len(), 2);
}

/// The same UTXO is in no limit of a balance read across the send: it
/// counts as reserved, as it was when the read began.
#[test]
fn a_balance_counts_no_utxo_as_free_that_a_send_spent_while_it_ran() {
    let balances = read_across_a_send(8, |wallet| wallet.balances().unwrap());
    let sol = &balances[0];
    assert_eq!(sol.utxos, 3);
    assert!(sol.reserved > 0);
    assert_eq!(limits(sol)[0].1, sol.amount - sol.reserved);
}

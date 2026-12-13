//! Reads, selection and reservations as the wallet and its history grow.
//! The times are of the build the tests run in: a debug build hashes about
//! ten times slower than a release one. `--no-capture` prints them.

use spr_transaction::SOL_MINT;

use super::*;

/// Ten times the size takes at most this many times as long. A quadratic
/// cost takes a hundred.
const GROWTH: u32 = 40;

/// A read's requests besides its pages: the slot and two empty pages.
const BESIDES: usize = 3;

/// The block times a read of the activity asks for at most.
const BLOCK_TIMES: usize = 32;

/// The calls a mean time is taken over.
const CALLS: u32 = 20;

/// A read, and whether it reads block times.
type Read = (&'static str, fn(&Wallet), bool);

const READS: [Read; 5] = [
    ("balances", |wallet| drop(wallet.balances().unwrap()), false),
    ("overview", |wallet| drop(wallet.overview().unwrap()), true),
    (
        "private_balance",
        |wallet| assert!(wallet.private_balance(None).is_ok()),
        false,
    ),
    (
        "spendable_utxos",
        |wallet| drop(wallet.spendable_utxos().unwrap()),
        false,
    ),
    ("activity", |wallet| drop(wallet.activity().unwrap()), true),
];

/// A wallet with `utxos` UTXOs and a history of `utxos + 2 * spent` events:
/// `spent` more deposits, each spent by a transaction of its own.
struct History {
    shared: Arc<Shared>,
    utxos: u64,
    spent: u64,
    /// The most transactions the indexer serves in a page.
    page: u64,
}

impl History {
    fn new(utxos: u64, spent: u64, page: u64) -> Self {
        let shared = Shared::new(utxos + spent, Faults::default(), config());
        shared.chain.serve_pages_of(page as usize);
        for nullifier in shared.deposit(spent) {
            shared.chain.spend(&[nullifier]);
        }
        shared.deposit(utxos);
        Self {
            shared,
            utxos,
            spent,
            page,
        }
    }

    fn events(&self) -> u64 {
        self.utxos + 2 * self.spent
    }

    /// The pages a read takes at most: of the deposits, of their nullifiers
    /// a thousand at a time, and of the spends found.
    fn pages(&self) -> usize {
        let deposits = self.utxos + self.spent;
        let pages = deposits.div_ceil(self.page)
            + deposits.div_ceil(1_000)
            + self.spent.div_ceil(self.page);
        pages as usize
    }

    /// The time of each of `reads`, after a read that checks what it reads.
    /// None asks for more than its pages and a constant.
    fn time(&self, reads: &[Read]) -> Vec<Duration> {
        let chain = &self.shared.chain;
        let wallet = self.shared.read();
        let overview = wallet.overview().unwrap();
        assert_eq!(overview.activity.len() as u64, self.events());
        let held: u64 = overview.balances.iter().map(|held| held.amount).sum();
        assert_eq!(chain.totals_since(chain.version()), [held]);
        reads
            .iter()
            .map(|(name, read, block_times)| {
                let (asked, began) = (chain.asked(None), Instant::now());
                read(&wallet);
                let time = began.elapsed();
                let requests = chain.asked(None) - asked;
                println!(
                    "{name:<16} {:>6} UTXOs {:>6} events {time:>10.1?} {requests:>3} requests",
                    self.utxos,
                    self.events()
                );
                let most = self.pages() + BESIDES + usize::from(*block_times) * BLOCK_TIMES;
                assert!(
                    requests <= most,
                    "{name}: {requests} requests, {most} at most"
                );
                time
            })
            .collect()
    }
}

/// `large` is the time of ten times the size `small` is of.
fn assert_in_step(name: &str, small: Duration, large: Duration) {
    // The timer's grain stays out of the ratio.
    let small = small.max(Duration::from_millis(1));
    assert!(
        large <= small * GROWTH,
        "{name}: {large:?} at ten times the size of {small:?}"
    );
}

/// The `reads` of `histories`, each ten times the size of the one before:
/// their time grows with the size, not with its square.
fn assert_reads_in_step(histories: &[History], reads: &[Read]) {
    let times: Vec<_> = histories
        .iter()
        .map(|history| history.time(reads))
        .collect();
    for sizes in times.windows(2) {
        for (index, (name, ..)) in reads.iter().enumerate() {
            assert_in_step(name, sizes[0][index], sizes[1][index]);
        }
    }
}

/// The mean time a spend takes to select and reserve its UTXOs in a wallet
/// of `utxos`, with `held` prepared spends holding one each.
fn selection(utxos: u64, held: u64) -> Duration {
    let shared = Shared::new(utxos, Faults::default(), reusing());
    let mut wallet = shared.write();
    plant(&wallet, (0..utxos).map(planted).collect());
    for _ in 0..held {
        prepare_spend(&mut wallet, SOL_MINT, 1).unwrap();
    }
    let began = Instant::now();
    for _ in 0..CALLS {
        prepare_spend(&mut wallet, SOL_MINT, 25).unwrap();
    }
    let time = began.elapsed() / CALLS;
    // Three UTXOs to a spend of 25, and none of them twice.
    let reserved = wallet.reserved().unwrap().len() as u64;
    assert_eq!(reserved, held + 3 * u64::from(CALLS));
    println!("selection        {utxos:>6} UTXOs {held:>6} held   {time:>10.1?}");
    time
}

/// The mean times of a reservation, of a read of what is reserved and of a
/// release, with `held` prepared spends holding a UTXO each.
fn bookkeeping(held: u64) -> [Duration; 3] {
    let shared = Shared::new(held, Faults::default(), config());
    let wallet = shared.read();
    let hold = |index| spend_of(&wallet, vec![planted(index).nullifier]).unwrap();
    let spends: Vec<_> = (0..held).map(hold).collect();
    let began = Instant::now();
    let more: Vec<_> = (held..held + u64::from(CALLS)).map(hold).collect();
    let reserve = began.elapsed() / CALLS;
    let began = Instant::now();
    for _ in 0..CALLS {
        assert_eq!(wallet.reserved().unwrap().len(), spends.len() + more.len());
    }
    let read = began.elapsed() / CALLS;
    let began = Instant::now();
    more.iter().for_each(|spend| wallet.release(spend));
    let release = began.elapsed() / CALLS;
    spends.iter().for_each(|spend| wallet.release(spend));
    assert!(wallet.reservations().reserved.is_empty());
    println!(
        "reservations     {held:>6} held   reserve {reserve:>10.1?} read {read:>10.1?} release {release:>10.1?}"
    );
    [reserve, read, release]
}

/// Selection and the reservations at `held` prepared spends and at ten
/// times as many: a call's time grows with them, not with their square.
fn assert_spends_in_step(held: u64, prepared: u64) {
    assert_in_step(
        "selection",
        selection(10 * held, held),
        selection(100 * held, 10 * held),
    );
    let (few, many) = (bookkeeping(prepared), bookkeeping(10 * prepared));
    for (index, name) in ["reserve", "reserved", "release"].iter().enumerate() {
        assert_in_step(name, few[index], many[index]);
    }
}

#[test]
fn reads_grow_with_the_utxos_and_not_with_their_square() {
    assert_reads_in_step(&[History::new(3, 0, 8), History::new(30, 0, 8)], &READS);
}

#[test]
fn reads_grow_with_the_history_and_not_with_its_square() {
    let histories = [History::new(0, 3, 8), History::new(0, 30, 8)];
    assert_reads_in_step(&histories, &READS[..2]);
}

#[test]
fn a_spend_grows_with_the_prepared_spends_and_not_with_their_square() {
    assert_spends_in_step(20, 100);
}

#[test]
#[ignore = "heavy: wallets of up to STRESS_UTXOS UTXOs, minutes in a debug build"]
fn reads_of_large_wallets_grow_with_their_utxos() {
    let most = size("STRESS_UTXOS", 10_000);
    let histories = [most / 100, most / 10, most].map(|utxos| History::new(utxos, 0, 1_000));
    assert_reads_in_step(&histories, &READS);
}

#[test]
#[ignore = "heavy: histories of up to STRESS_EVENTS events, minutes in a debug build"]
fn reads_of_long_histories_grow_with_their_events() {
    let most = size("STRESS_EVENTS", 10_000);
    let histories = [most / 10, most].map(|events| History::new(0, events / 2, 1_000));
    assert_reads_in_step(&histories, &READS);
}

#[test]
#[ignore = "heavy: STRESS_HELD reservations at selection, STRESS_PREPARED prepared spends"]
fn spends_among_thousands_of_prepared_spends_grow_with_them() {
    assert_spends_in_step(
        size("STRESS_HELD", 1_000) / 10,
        size("STRESS_PREPARED", 10_000) / 10,
    );
}

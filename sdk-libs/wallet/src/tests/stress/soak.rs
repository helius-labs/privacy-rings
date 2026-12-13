//! One wallet over thousands of calls, on a network that fails requests and
//! answers some from another thread: what the wallet keeps, and the threads
//! it started, end where they began.

use std::process::Command;

use futures::{executor::block_on, future};
use spr_transaction::SOL_MINT;

use super::*;
use crate::transport::within;

/// The UTXOs the wallet of [`spends`] holds.
const HELD: u64 = 32;

/// A network that fails a request in twelve and loses the answer of a send.
fn failing() -> Faults {
    Faults {
        fails: 12,
        late: 3,
        lost: 8,
        dropped: 8,
        ..Faults::default()
    }
}

/// How many threads the process has, where the system tells.
fn threads() -> Option<usize> {
    if cfg!(target_os = "linux") {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let threads = status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"));
        threads?.trim().parse().ok()
    } else if cfg!(target_os = "macos") {
        let process = std::process::id().to_string();
        let listed = Command::new("/bin/ps")
            .args(["-M", "-p", &process])
            .output()
            .ok()?;
        let lines = String::from_utf8_lossy(&listed.stdout).lines().count();
        listed.status.success().then_some(lines)
    } else {
        None
    }
}

/// `work`, and no thread it started still running after it. Counted in a
/// process of the test's own, as nextest runs it.
fn leaving_no_thread(work: impl FnOnce()) {
    let before = std::env::var_os("NEXTEST").and_then(|_| threads());
    work();
    let Some(before) = before else {
        return println!("threads not counted: nextest on Linux or macOS counts them");
    };
    // A request's timer ends a moment after its answer.
    let deadline = Instant::now() + Duration::from_secs(10);
    while threads().is_some_and(|running| running > before) {
        assert!(Instant::now() < deadline, "a thread is left running");
        sleep(Duration::from_millis(10));
    }
}

/// `count` spends, each prepared, refreshed, and released or sent. The
/// wallet holds nothing for a spend that is done with.
fn spends(count: u64) {
    let shared = Shared::new(count, failing(), reusing());
    let mut wallet = shared.write();
    let mut rng = Rng::new(count);
    let mut utxos: Vec<_> = (0..HELD).map(planted).collect();
    let mut next = HELD;
    let mut landed = 0;
    for _ in 0..count {
        // The read a spend selects from, with no UTXO a send took.
        plant(&wallet, utxos.clone());
        let Ok(mut pending) = prepare_spend(&mut wallet, SOL_MINT, 1 + rng.below(30)) else {
            continue;
        };
        if rng.one_in(3) {
            shared.chain.expire_blockhashes();
        }
        if let Ok(refreshed) = wallet.refresh(&pending) {
            pending = refreshed;
        }
        if rng.one_in(3) {
            wallet.release(&pending);
        } else {
            match wallet.submit(&pending, shared.signatures(&pending)) {
                Ok(_) => assert!(wallet.recent().utxos.is_none(), "the read is forgotten"),
                // Unknown, or refused for its blockhash: given up.
                Err(_) => wallet.release(&pending),
            }
            if shared.chain.landed(&shared.signature(&pending)) {
                landed += 1;
                utxos.retain(|utxo| !pending.spends.contains(&utxo.nullifier));
                utxos.extend((next..).take(pending.spends.len()).map(planted));
                next += pending.spends.len() as u64;
            }
        }
        assert!(wallet.reservations().reserved.is_empty());
    }
    assert!(landed > 0);
    assert!(wallet.block_times().slots.is_empty());
    println!("{count} spends, {landed} landed");
}

/// `count` reads of a wallet with three UTXOs and one spent. It keeps a
/// block time per slot of its history at most.
fn reads(count: u64) {
    let shared = Shared::new(count, failing(), reusing());
    shared.chain.spend(&shared.deposit(4)[..1]);
    let wallet = shared.read();
    let mut rng = Rng::new(count);
    let mut answered = 0;
    for _ in 0..count {
        let read = match rng.below(6) {
            0 => wallet.balances().map(drop),
            1 => wallet.overview().map(drop),
            2 => wallet.private_balance(Some(MINT.to_string())).map(drop),
            3 => wallet.spendable_utxos().map(drop),
            4 => wallet.activity().map(drop),
            _ => {
                let signature = Signature::from([rng.below(8) as u8; 64]).to_string();
                wallet.transaction(signature, Vec::new()).map(drop)
            }
        };
        match read {
            Ok(()) => answered += 1,
            Err(WalletError::Client { .. }) => {}
            Err(failure) => panic!("a read failed as no read should: {failure:?}"),
        }
    }
    assert!(answered > 0);
    assert!(wallet.block_times().slots.len() <= 5);
    assert!(wallet.reservations().reserved.is_empty());
    println!("{count} reads, {answered} answered");
}

/// `count` requests, half of them without an answer within their limit.
fn requests(count: u64) {
    for request in 0..count {
        if request % 2 == 0 {
            let unanswered = within(Duration::from_millis(1), future::pending::<()>());
            assert_eq!(block_on(unanswered), None);
        } else {
            let answered = within(Duration::from_secs(600), future::ready(request));
            assert_eq!(block_on(answered), Some(request));
        }
    }
}

#[test]
fn spends_done_with_leave_nothing_in_the_wallet() {
    leaving_no_thread(|| spends(60));
}

#[test]
fn reads_on_a_failing_network_leave_no_more_than_the_history_has() {
    leaving_no_thread(|| reads(30));
}

#[test]
fn a_request_leaves_no_timer_whether_answered_or_given_up() {
    leaving_no_thread(|| requests(40));
}

#[test]
#[ignore = "heavy: STRESS_SPENDS spends, STRESS_READS reads, STRESS_REQUESTS requests"]
fn thousands_of_calls_leave_the_wallet_as_it_began() {
    leaving_no_thread(|| {
        spends(size("STRESS_SPENDS", 5_000));
        reads(size("STRESS_READS", 2_000));
        requests(size("STRESS_REQUESTS", 2_000));
    });
}

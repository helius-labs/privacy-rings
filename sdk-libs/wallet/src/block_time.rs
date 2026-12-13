//! The block times of the wallet's activity: read a few slots at a time and
//! kept, so a long history does not hold up a read.

use std::{
    collections::{BTreeSet, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use solana_rpc_client_api::request::RpcRequest;
use spr_client::{SolanaRpc, SprClient};

use crate::{activity::ActivityEntry, wallet::Wallet};

/// Concurrent `getBlockTime` reads.
const BLOCK_TIME_CONCURRENCY: usize = 8;
/// Slots read per activity call, newest first. Older rows stay without a
/// time until a later read, so a long history does not hold up balances.
const BLOCK_TIME_READS: usize = 32;
/// The wait before a slot without a time is asked for again. It doubles on
/// every further miss, up to [`BLOCK_TIME_RETRY_MAX`]: a non-archival RPC
/// has no time for slots past its retention, on every read.
const BLOCK_TIME_RETRY: Duration = Duration::from_secs(30);
const BLOCK_TIME_RETRY_MAX: Duration = Duration::from_hours(1);

/// What the RPC said about a slot's time.
pub(crate) enum BlockTime {
    Known(i64),
    /// No time, or the read failed; not asked again before `retry_at`.
    Missing {
        retry_at: Instant,
        wait: Duration,
    },
}

impl BlockTime {
    /// A slot the RPC had no time for, after `previous`: the wait doubles
    /// with every miss.
    fn missed(previous: Option<&Self>) -> Self {
        let wait = match previous {
            Some(Self::Missing { wait, .. }) => (*wait * 2).min(BLOCK_TIME_RETRY_MAX),
            _ => BLOCK_TIME_RETRY,
        };
        Self::Missing {
            retry_at: Instant::now() + wait,
            wait,
        }
    }

    fn known(&self) -> Option<i64> {
        match self {
            Self::Known(time) => Some(*time),
            Self::Missing { .. } => None,
        }
    }
}

/// What the RPC said about each slot's time.
#[derive(Default)]
pub(crate) struct BlockTimes {
    pub(crate) slots: HashMap<u64, BlockTime>,
}

impl BlockTimes {
    /// Keep the time a read learned for `slot`.
    pub(crate) fn remember(&mut self, slot: u64, time: i64) {
        self.slots.insert(slot, BlockTime::Known(time));
    }

    /// Keep what `getBlockTime` said of `slot`: its time, or one more miss
    /// unless another read learned the time meanwhile.
    pub(crate) fn record(&mut self, slot: u64, time: Option<i64>) {
        let previous = self.slots.get(&slot);
        let time = match (time, previous) {
            (Some(time), _) => BlockTime::Known(time),
            (None, Some(BlockTime::Known(_))) => return,
            (None, previous) => BlockTime::missed(previous),
        };
        self.slots.insert(slot, time);
    }

    pub(crate) fn known(&self, slot: u64) -> Option<i64> {
        self.slots.get(&slot).and_then(BlockTime::known)
    }

    /// The newest of `slots` without a time, up to [`BLOCK_TIME_READS`],
    /// those asked too recently left out.
    fn to_read(&self, slots: impl Iterator<Item = u64>) -> Vec<u64> {
        let now = Instant::now();
        slots
            .collect::<BTreeSet<_>>()
            .into_iter()
            .rev()
            .filter(|slot| match self.slots.get(slot) {
                None => true,
                Some(BlockTime::Known(_)) => false,
                Some(BlockTime::Missing { retry_at, .. }) => *retry_at <= now,
            })
            .take(BLOCK_TIME_READS)
            .collect()
    }
}

impl Wallet {
    /// Give `entries` the block times the wallet has or can read now.
    pub(crate) fn set_block_times(&self, entries: &mut [ActivityEntry]) {
        let slots = self
            .block_times()
            .to_read(entries.iter().map(|entry| entry.slot));
        let read = read_block_times(&self.client, &slots);
        let mut times = self.block_times();
        for (slot, time) in read {
            times.record(slot, time);
        }
        for entry in entries {
            entry.block_time = times.known(entry.slot);
        }
    }
}

/// `getBlockTime` of each slot, [`BLOCK_TIME_CONCURRENCY`] at a time. A
/// failed read is a slot without a time.
fn read_block_times(client: &SprClient<SolanaRpc>, slots: &[u64]) -> Vec<(u64, Option<i64>)> {
    let read = |slot: u64| {
        client
            .rpc()
            .client()
            .send::<Option<i64>>(RpcRequest::GetBlockTime, serde_json::json!([slot]))
            .ok()
            .flatten()
    };
    // A fixed pool of readers taking the next slot each, rather than
    // chunks that respawn and wait for their slowest read.
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        let readers: Vec<_> = (0..BLOCK_TIME_CONCURRENCY.min(slots.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut times = Vec::new();
                    while let Some(&slot) = slots.get(next.fetch_add(1, Ordering::Relaxed)) {
                        times.push((slot, read(slot)));
                    }
                    times
                })
            })
            .collect();
        readers
            .into_iter()
            .flat_map(|reader| reader.join().expect("block-time reader panicked"))
            .collect()
    })
}

//! The block times of the wallet's activity: read a few slots at a time and
//! kept, so a long history does not hold up a read.

use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use solana_rpc_client_api::request::RpcRequest;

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

/// What the RPC said about a slot's time, shared by activity and lookup.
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

impl Wallet {
    /// Give `entries` the block times the wallet has or can read now.
    pub(crate) fn set_block_times(&self, entries: &mut [ActivityEntry]) {
        let fetched = self.read_block_times(&self.slots_to_read(entries));
        let mut times = self.block_times();
        for (slot, time) in fetched {
            let time = time.map_or_else(|| BlockTime::missed(times.get(&slot)), BlockTime::Known);
            times.insert(slot, time);
        }
        for entry in entries {
            entry.block_time = times.get(&entry.slot).and_then(BlockTime::known);
        }
    }

    /// Keep the block time another read learned for `slot`.
    pub(crate) fn remember_block_time(&self, slot: u64, time: i64) {
        self.block_times().insert(slot, BlockTime::Known(time));
    }

    /// The newest slots of `entries` without a time, up to
    /// [`BLOCK_TIME_READS`], those asked too recently left out.
    fn slots_to_read(&self, entries: &[ActivityEntry]) -> Vec<u64> {
        let now = Instant::now();
        let times = self.block_times();
        entries
            .iter()
            .map(|entry| entry.slot)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .rev()
            .filter(|slot| match times.get(slot) {
                None => true,
                Some(BlockTime::Known(_)) => false,
                Some(BlockTime::Missing { retry_at, .. }) => *retry_at <= now,
            })
            .take(BLOCK_TIME_READS)
            .collect()
    }

    /// `getBlockTime` of each slot, [`BLOCK_TIME_CONCURRENCY`] at a time. A
    /// failed read is a slot without a time.
    fn read_block_times(&self, slots: &[u64]) -> Vec<(u64, Option<i64>)> {
        let read = |slot: u64| {
            self.client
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
}

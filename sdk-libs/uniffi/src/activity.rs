//! The wallet's history as the SDK reads and classifies it, in the records
//! the bindings carry, with the block time of each entry's slot.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, PoisonError,
    },
    thread,
    time::{Duration, Instant},
};

use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_rpc_client_api::request::RpcRequest;
use spr_interface::event::OutputDataEncoding;
use spr_transaction::{
    AssetRegistry, EncryptedScheme, History, HistoryKind, OutputSlot, ShieldedTransaction, SOL_MINT,
};

use crate::{
    error::WalletError,
    types::{ActivityEntry, ActivityKind},
};

/// Concurrent `getBlockTime` reads.
const BLOCK_TIME_CONCURRENCY: usize = 8;
/// Slots read per call, newest first. Older entries stay without a time
/// until a later read, so a long history does not hold up the balances.
const BLOCK_TIME_READS: usize = 32;
/// The wait before a slot without a time is asked for again. It doubles on
/// every further miss, up to [`BLOCK_TIME_RETRY_MAX`]: a non-archival RPC
/// has no time for slots past its retention, on every read.
const BLOCK_TIME_RETRY: Duration = Duration::from_secs(30);
const BLOCK_TIME_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// What the RPC said about a slot's time.
pub(crate) enum BlockTime {
    Known(i64),
    /// No time, or the read failed; not asked again before `retry_at`. The
    /// next miss waits twice `wait`.
    Missing {
        retry_at: Instant,
        wait: Duration,
    },
}

/// `None` for SOL, the base58 mint otherwise.
pub(crate) fn mint_name(mint: &Pubkey) -> Option<String> {
    (*mint != SOL_MINT).then(|| mint.to_string())
}

/// `history` newest first: one entry per asset a transaction moved, without
/// block times.
pub(crate) fn entries(
    history: &History,
    assets: &AssetRegistry,
) -> Result<Vec<ActivityEntry>, WalletError> {
    let owned: HashSet<_> = history.utxos.iter().map(|utxo| utxo.utxo_hash).collect();
    let mut recipients = HashMap::<_, BTreeSet<_>>::new();
    for transaction in &history.transactions {
        recipients
            .entry(transaction.tx_signature)
            .or_default()
            .extend(self::recipients(transaction, |slot| {
                history.view_tags.contains(&slot.view_tag)
                    || owned.contains(&slot.output_context.hash)
            }));
    }
    history
        .entries()
        .into_iter()
        .map(|entry| {
            let kind = match entry.kind {
                HistoryKind::Deposit => ActivityKind::Deposit,
                HistoryKind::Received => ActivityKind::Received,
                HistoryKind::Sent => ActivityKind::Sent,
                HistoryKind::Withdrawal => ActivityKind::Withdrawal,
                HistoryKind::SelfTransfer => ActivityKind::SelfTransfer,
            };
            let outgoing = matches!(kind, ActivityKind::Sent | ActivityKind::Withdrawal);
            Ok(ActivityEntry {
                kind,
                mint: mint_name(&entry.mint),
                amount: entry.amount,
                signature: entry.tx_signature.to_string(),
                slot: entry.slot,
                block_time: None,
                recipients: recipients
                    .get(&entry.tx_signature)
                    .filter(|_| outgoing)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect(),
                asset_id: assets.asset_id(&entry.mint)?,
            })
        })
        .collect()
}

/// The private addresses `transaction`'s output tags name, `own` outputs
/// excluded. Ring discovery tags are not recipient Solana addresses.
fn recipients<'a>(
    transaction: &'a ShieldedTransaction,
    own: impl Fn(&OutputSlot) -> bool + 'a,
) -> impl Iterator<Item = String> + 'a {
    let ring = transaction.ring_config.is_some() || transaction.ring_program_id.is_some();
    transaction
        .output_slots
        .iter()
        .filter(move |slot| {
            !ring
                && !own(slot)
                && matches!(slot.output_data(), Some(OutputDataEncoding::Encrypted(blob))
                    if blob.first() == Some(&EncryptedScheme::Confidential.as_byte()))
        })
        .map(|slot| Pubkey::new_from_array(slot.view_tag).to_string())
}

/// Fills in each entry's block time from `times`, reading from `rpc` the
/// newest [`BLOCK_TIME_READS`] slots it has no answer for. A time the RPC
/// does not have stays `None` and never fails the read. `times` is not held
/// while the RPC is asked, so a slow answer holds up no other read.
pub(crate) fn add_block_times(
    entries: &mut [ActivityEntry],
    times: &Mutex<HashMap<u64, BlockTime>>,
    rpc: &RpcClient,
) {
    let lock = || times.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let missing: Vec<u64> = {
        let times = lock();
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
    };
    let fetched = if missing.is_empty() {
        Vec::new()
    } else {
        let next = AtomicUsize::new(0);
        // Each reader takes the next slot, rather than chunks that respawn
        // and wait for their slowest read.
        let reader = || {
            let mut answers = Vec::new();
            while let Some(&slot) = missing.get(next.fetch_add(1, Ordering::Relaxed)) {
                let time =
                    rpc.send::<Option<i64>>(RpcRequest::GetBlockTime, serde_json::json!([slot]));
                answers.push((slot, time.ok()));
            }
            answers
        };
        thread::scope(|scope| {
            // This thread reads too: the slots are read even when no other
            // thread can be started.
            let helpers: Vec<_> = (1..BLOCK_TIME_CONCURRENCY.min(missing.len()))
                .filter_map(|_| thread::Builder::new().spawn_scoped(scope, reader).ok())
                .collect();
            let mut answers = reader();
            for helper in helpers {
                answers.extend(helper.join().unwrap_or_default());
            }
            answers
        })
    };
    let mut times = lock();
    for (slot, answer) in fetched {
        let time = match (answer, times.get(&slot)) {
            (Some(Some(time)), _) => BlockTime::Known(time),
            // Another read learned the time while this one was asking, or
            // recorded the same miss: one miss lengthens the wait once.
            (_, Some(BlockTime::Known(_))) => continue,
            (_, Some(BlockTime::Missing { retry_at, .. })) if *retry_at > now => continue,
            // The RPC has no time for the slot: wait longer each time.
            (Some(None), earlier) => {
                let wait = match earlier {
                    Some(BlockTime::Missing { wait, .. }) => (*wait * 2).min(BLOCK_TIME_RETRY_MAX),
                    _ => BLOCK_TIME_RETRY,
                };
                BlockTime::Missing {
                    retry_at: Instant::now() + wait,
                    wait,
                }
            }
            // The request failed, which says nothing of the slot: ask again
            // after the first wait, without lengthening the next one.
            (None, earlier) => BlockTime::Missing {
                retry_at: Instant::now() + BLOCK_TIME_RETRY,
                wait: match earlier {
                    Some(BlockTime::Missing { wait, .. }) => *wait,
                    _ => BLOCK_TIME_RETRY / 2,
                },
            },
        };
        times.insert(slot, time);
    }
    for entry in entries {
        entry.block_time = match times.get(&entry.slot) {
            Some(BlockTime::Known(time)) => Some(*time),
            _ => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, sync::Arc};

    use solana_rpc_client::{
        rpc_client::RpcClientConfig,
        rpc_sender::{RpcSender, RpcTransportStats},
    };
    use solana_rpc_client_api::request::RpcError;
    use solana_signature::Signature;
    use spr_keypair::{ShieldedKeypair, SigningKey};
    use spr_transaction::{Data, Mint, OutputContext, Utxo, WalletUtxo};

    use super::*;

    const TREE: u16 = 1;
    /// The tag the wallet reads its transactions by.
    const WALLET_TAG: [u8; 32] = [0xa5; 32];
    /// Another wallet's tag.
    const OTHER_TAG: [u8; 32] = [0x0b; 32];

    fn keypair(seed: u8) -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
    }

    /// A SOL note of `owner` with a consistent commitment and nullifier.
    fn note(owner: &ShieldedKeypair, amount: u64, nonce: u8) -> WalletUtxo {
        let mut blinding = [0; 32];
        blinding[31] = nonce;
        let utxo = Utxo {
            owner: owner.signing_pubkey(),
            asset: Mint::SOL,
            amount,
            blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        let nullifier_pubkey = owner.shielded_address().unwrap().nullifier_pubkey;
        let utxo_hash = utxo
            .hash(&nullifier_pubkey, &[0; 32], &[0; 32], TREE)
            .unwrap();
        WalletUtxo {
            nullifier: owner.nullifier(&utxo_hash, &blinding).unwrap(),
            utxo,
            nullifier_pubkey,
            utxo_hash,
            tx_viewing_key: None,
            data_hash: None,
            ring_data_hash: None,
            tree_id: TREE,
            leaf_index: u64::from(nonce),
            latest_tree_id: None,
            slot: u64::from(nonce),
            tx_signature: Signature::from([nonce; 64]),
            slot_index: 0,
        }
    }

    /// Borsh of `OutputDataEncoding::Encrypted` holding a confidential blob,
    /// and of `OutputDataEncoding::Plaintext`.
    fn confidential() -> Vec<u8> {
        vec![1, 2, 0, 0, 0, EncryptedScheme::Confidential.as_byte(), 0]
    }
    fn plaintext() -> Vec<u8> {
        vec![0, 1, 0, 0, 0, 0]
    }

    fn output(utxo: &WalletUtxo, view_tag: [u8; 32], payload: Vec<u8>) -> OutputSlot {
        OutputSlot {
            view_tag,
            output_context: OutputContext {
                hash: utxo.utxo_hash,
                tree_id: utxo.tree_id,
                leaf_index: utxo.leaf_index,
            },
            payload,
        }
    }

    fn transaction(
        signature: u8,
        slot: u64,
        inputs: &[&WalletUtxo],
        output_slots: Vec<OutputSlot>,
    ) -> ShieldedTransaction {
        ShieldedTransaction {
            slot,
            tx_signature: Signature::from([signature; 64]),
            event_index: Some(0),
            tx_viewing_pk: None,
            salt: None,
            output_slots,
            messages: Vec::new(),
            nullifiers: inputs.iter().map(|utxo| utxo.nullifier).collect(),
            proofless: false,
            ring_config: None,
            ring_program_id: None,
        }
    }

    #[test]
    fn entries_name_the_recipients_of_outgoing_transfers_only() {
        let (owner, other) = (keypair(1), keypair(2));

        let deposited = note(&owner, 50, 1);
        let deposit = ShieldedTransaction {
            event_index: None,
            proofless: true,
            ..transaction(1, 1, &[], vec![output(&deposited, WALLET_TAG, plaintext())])
        };

        // A payment from another wallet, with that wallet's change.
        let (paid, their_change) = (note(&owner, 7, 2), note(&other, 3, 3));
        let received = transaction(
            2,
            2,
            &[],
            vec![
                output(&paid, WALLET_TAG, confidential()),
                output(&their_change, OTHER_TAG, confidential()),
            ],
        );

        // A payment to another wallet, with this wallet's change, a dummy
        // output under its own tag and an output that is not confidential.
        let (input, change, payment) = (
            note(&owner, 30, 4),
            note(&owner, 20, 5),
            note(&other, 10, 6),
        );
        let mut sent = transaction(
            3,
            3,
            &[&input],
            vec![
                output(&payment, OTHER_TAG, confidential()),
                output(&change, WALLET_TAG, confidential()),
                output(&note(&other, 0, 7), [0x0c; 32], plaintext()),
            ],
        );
        sent.output_slots.push(OutputSlot {
            view_tag: WALLET_TAG,
            output_context: OutputContext {
                hash: [0xd0; 32],
                tree_id: TREE,
                leaf_index: 9,
            },
            payload: confidential(),
        });

        let history = History {
            transactions: vec![deposit, received, sent],
            utxos: vec![deposited, paid, input, change],
            view_tags: BTreeSet::from([WALLET_TAG]),
            ..History::default()
        };
        let entries = entries(&history, &AssetRegistry::default()).unwrap();

        let seen: Vec<_> = entries
            .iter()
            .map(|entry| {
                (
                    entry.kind,
                    entry.amount,
                    entry.slot,
                    entry.recipients.clone(),
                )
            })
            .collect();
        let other_address = Pubkey::new_from_array(OTHER_TAG).to_string();
        assert_eq!(
            seen,
            [
                (ActivityKind::Sent, 10, 3, vec![other_address]),
                (ActivityKind::Received, 7, 2, vec![]),
                (ActivityKind::Deposit, 50, 1, vec![]),
            ]
        );
        for entry in &entries {
            assert_eq!((entry.mint.as_deref(), entry.asset_id), (None, 1));
            assert_eq!(entry.block_time, None);
        }
        assert_eq!(entries[0].signature, Signature::from([3; 64]).to_string());
    }

    /// An RPC that knows the time of every slot but `unknown`, and fails
    /// every request for `failing`.
    struct Clock {
        unknown: u64,
        failing: u64,
        asked: Arc<Mutex<Vec<u64>>>,
    }

    #[async_trait::async_trait]
    impl RpcSender for Clock {
        async fn send(
            &self,
            request: RpcRequest,
            params: serde_json::Value,
        ) -> solana_rpc_client_api::client_error::Result<serde_json::Value> {
            assert_eq!(request, RpcRequest::GetBlockTime);
            let slot = params[0].as_u64().unwrap();
            self.asked.lock().unwrap().push(slot);
            if slot == self.failing {
                return Err(RpcError::ForUser("the node is down".to_string()).into());
            }
            Ok(if slot == self.unknown {
                serde_json::Value::Null
            } else {
                serde_json::json!(1_000 + slot)
            })
        }

        fn get_transport_stats(&self) -> RpcTransportStats {
            RpcTransportStats::default()
        }

        fn url(&self) -> String {
            "clock".to_string()
        }
    }

    fn entry(slot: u64) -> ActivityEntry {
        ActivityEntry {
            kind: ActivityKind::Deposit,
            mint: None,
            amount: 1,
            signature: String::new(),
            slot,
            block_time: None,
            recipients: Vec::new(),
            asset_id: 1,
        }
    }

    #[test]
    fn block_times_are_read_newest_first_once_and_a_missing_one_waits() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let rpc = RpcClient::new_sender(
            Clock {
                unknown: 40,
                failing: 39,
                asked: Arc::clone(&asked),
            },
            RpcClientConfig::default(),
        );
        let take = || {
            let mut slots = std::mem::take(&mut *asked.lock().unwrap());
            slots.sort_unstable();
            slots
        };
        let times = Mutex::default();
        // Two entries share slot 5: one read serves both.
        let mut entries: Vec<_> = (1..=40).chain([5]).map(entry).collect();
        let known = |slot: u64| 1_000 + slot as i64;

        add_block_times(&mut entries, &times, &rpc);
        assert_eq!(take(), (9..=40).collect::<Vec<_>>(), "the newest 32 slots");
        for entry in &entries {
            let expected = (9..39).contains(&entry.slot).then(|| known(entry.slot));
            assert_eq!(entry.block_time, expected, "slot {}", entry.slot);
        }

        add_block_times(&mut entries, &times, &rpc);
        assert_eq!(
            take(),
            (1..=8).collect::<Vec<_>>(),
            "then the rest, and no miss again"
        );
        for entry in &entries {
            let expected = (entry.slot < 39).then(|| known(entry.slot));
            assert_eq!(entry.block_time, expected, "slot {}", entry.slot);
        }

        add_block_times(&mut entries, &times, &rpc);
        assert!(take().is_empty(), "every answer is kept");

        // Once their waits are over, both are asked again. The slot the RPC
        // has no time for then waits twice as long; the one whose request
        // failed does not.
        let waits = |times: &Mutex<HashMap<u64, BlockTime>>| {
            let times = times.lock().unwrap();
            [39, 40].map(|slot| match times.get(&slot) {
                Some(BlockTime::Missing { wait, .. }) => *wait,
                _ => panic!("slot {slot} has a time"),
            })
        };
        assert_eq!(waits(&times), [BLOCK_TIME_RETRY / 2, BLOCK_TIME_RETRY]);
        for time in times.lock().unwrap().values_mut() {
            if let BlockTime::Missing { retry_at, .. } = time {
                *retry_at = Instant::now();
            }
        }
        add_block_times(&mut entries, &times, &rpc);
        assert_eq!(take(), [39, 40]);
        assert_eq!(waits(&times), [BLOCK_TIME_RETRY / 2, BLOCK_TIME_RETRY * 2]);
    }
}

use std::time::{Duration, Instant};

use serde_json::json;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_client::rpc::{OutputContext, OutputSlot};
use spr_interface::{
    event::{EventKind, GeneralEvent, OutputUtxo},
    instruction::tag,
    pda,
};
use spr_transaction::{Mint, Utxo};

use super::{config, lookup::fixture::*, rpc_wallet_asked};
use crate::{
    activity,
    block_time::{BlockTime, BlockTimes},
    ActivityKind, TransactionLookupStatus as Status, Wallet,
};

#[test]
fn activity_times_are_cached_per_slot_and_lookup_seeds_the_same_cache() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let fixture = Fixture::spend(
        &signer,
        &recipient,
        20,
        0,
        &[Mint::SOL, Mint::new(Pubkey::new_unique(), 7)],
    );
    let scan = fixture.scan(&owner);
    let (reader, asked) = rpc_wallet_asked(&signer, config(), |method, params| {
        assert_eq!(method, "getBlockTime");
        assert_eq!(params, &json!([10]));
        json!({"result": 1_800_000_000})
    });
    for _ in 0..2 {
        let entries = reader.activity_of(&scan).unwrap();
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert_eq!(entry.block_time, Some(1_800_000_000));
            assert_eq!(entry.recipients, vec![recipient.owner.to_string()]);
        }
    }
    assert_eq!(*asked.lock().unwrap(), vec!["getBlockTime"]);

    let signature = fixture.signature.to_string();
    let (reader, asked) = fixture.open(&signer);
    let result = reader.transaction(signature, Vec::new()).unwrap();
    assert_eq!(result.status, Status::Ready);
    let entries = reader.activity_of(&scan).unwrap();
    assert_eq!(entries, result.entries);
    assert!(!asked
        .lock()
        .unwrap()
        .iter()
        .any(|method| method == "getBlockTime"));
}

#[test]
fn activity_timestamps_follow_slots_rather_than_transaction_order() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let fixture = Fixture::spend(&signer, &recipient, 20, 0, &[Mint::SOL]);
    let mut scan = fixture.scan(&owner);
    let first = scan.history.transactions[0].clone();
    scan.history.transactions = [12, 10, 12, 11]
        .into_iter()
        .enumerate()
        .map(|(i, slot)| {
            let mut tx = first.clone();
            tx.slot = slot;
            tx.tx_signature = Signature::from([i as u8; 64]);
            tx
        })
        .collect();
    let (reader, asked) = rpc_wallet_asked(&signer, config(), |method, params| {
        assert_eq!(method, "getBlockTime");
        json!({"result": 1_800_000_000 + params[0].as_i64().unwrap()})
    });
    let entries = reader.activity_of(&scan).unwrap();
    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert_eq!(entry.block_time, Some(1_800_000_000 + entry.slot as i64));
    }
    assert_eq!(
        asked.lock().unwrap().len(),
        3,
        "one request per distinct slot"
    );
}

#[test]
fn unavailable_activity_times_preserve_rows_and_are_retried_after_a_growing_wait() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let fixture = Fixture::spend(&signer, &recipient, 20, 0, &[Mint::SOL]);
    let scan = fixture.scan(&owner);
    for miss in [
        json!({"result": null}),
        json!({"error": {"code": -32009, "message": "slot unavailable"}}),
    ] {
        let calls = AtomicUsize::new(0);
        let (reader, asked) = rpc_wallet_asked(&signer, config(), move |method, _| {
            assert_eq!(method, "getBlockTime");
            if calls.fetch_add(1, Ordering::SeqCst) < 2 {
                miss.clone()
            } else {
                json!({"result": 1_800_000_000})
            }
        });
        let entries = reader.activity_of(&scan).unwrap();
        assert_eq!(entries[0].block_time, None);
        assert_eq!(entries[0].amount, 20);
        assert_eq!(entries[0].recipients, vec![recipient.owner.to_string()]);
        // A miss is remembered: the next read does not ask again.
        let entries = reader.activity_of(&scan).unwrap();
        assert_eq!(entries[0].block_time, None);
        assert_eq!(asked.lock().unwrap().len(), 1);
        let wait_after = |reader: &Wallet, misses: u32| {
            let mut times = reader.block_times();
            let Some(BlockTime::Missing { retry_at, wait }) = times.slots.get_mut(&10) else {
                panic!("the miss is cached");
            };
            assert_eq!(
                *wait,
                Duration::from_secs(30) * misses,
                "after {misses} misses"
            );
            *retry_at = Instant::now();
        };
        // Once the wait is over, it asks again; another miss doubles the wait.
        wait_after(&reader, 1);
        let entries = reader.activity_of(&scan).unwrap();
        assert_eq!(entries[0].block_time, None);
        assert_eq!(asked.lock().unwrap().len(), 2);
        wait_after(&reader, 2);
        let entries = reader.activity_of(&scan).unwrap();
        assert_eq!(entries[0].block_time, Some(1_800_000_000));
        assert_eq!(asked.lock().unwrap().len(), 3);
    }
}

/// Two reads may ask for one slot: the one that fails keeps the other's time.
#[test]
fn a_failed_time_read_keeps_a_time_another_read_learned() {
    let mut times = BlockTimes::default();
    times.record(10, None);
    times.record(10, Some(1_800_000_000));
    times.record(10, None);
    assert_eq!(times.known(10), Some(1_800_000_000));
}

#[test]
fn activity_time_reads_are_bounded_per_call_newest_first() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let fixture = Fixture::spend(&signer, &recipient, 20, 0, &[Mint::SOL]);
    let mut scan = fixture.scan(&owner);
    let first = scan.history.transactions[0].clone();
    scan.history.transactions = (1..=40)
        .map(|slot| {
            let mut tx = first.clone();
            tx.slot = slot;
            tx.tx_signature = Signature::from([slot as u8; 64]);
            tx
        })
        .collect();
    let (reader, asked) = rpc_wallet_asked(&signer, config(), |method, params| {
        assert_eq!(method, "getBlockTime");
        json!({"result": 1_800_000_000 + params[0].as_i64().unwrap()})
    });
    let entries = reader.activity_of(&scan).unwrap();
    assert_eq!(entries.len(), 40);
    for entry in &entries {
        let expected = (entry.slot > 8).then_some(1_800_000_000 + entry.slot as i64);
        assert_eq!(entry.block_time, expected, "slot {}", entry.slot);
    }
    assert_eq!(asked.lock().unwrap().len(), 32, "newest slots first");
    let entries = reader.activity_of(&scan).unwrap();
    assert!(entries.iter().all(|entry| entry.block_time.is_some()));
    assert_eq!(asked.lock().unwrap().len(), 40, "the rest on a later read");
}

#[test]
fn activity_recipient_tags_exclude_own_utxos_and_deduplicate_across_events() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let collector = identity(&Keypair::new());
    let mut fixture = Fixture::spend_legs(
        &signer,
        &[(
            Mint::SOL,
            &[(&recipient, 20), (&collector, 5), (&recipient, 3)],
            &[],
        )],
        false,
    );
    fixture.events.push(fixture.events[0].clone());
    let scan = fixture.scan(&owner);
    let entries = activity::entries(&scan.history, &scan.asset_registry).unwrap();
    let mut expected = vec![recipient.owner.to_string(), collector.owner.to_string()];
    expected.sort();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].recipients, expected);
    assert_eq!(entries[0].amount, 28);
    // Do not present a ring's opaque discovery tags as Solana recipients.
    let mut history = scan.history;
    for tx in &mut history.transactions {
        tx.ring_config = Some(Pubkey::new_unique());
    }
    let entries = activity::entries(&history, &scan.asset_registry).unwrap();
    assert!(entries[0].recipients.is_empty());
}

#[test]
fn deposit_events_are_aggregated_deduplicated_and_have_stable_asset_ids() {
    use spr_transaction::serialization::{OwnerCx, Proofless, ProoflessEncode, UtxoSerialization};
    let signer = Keypair::new();
    let owner = identity(&signer);
    let token = Mint::new(Pubkey::new_unique(), 7);
    let mut fixture = Fixture::spend(&signer, &owner, 20, 0, &[Mint::SOL, token]);
    let tag = owner
        .keys
        .address
        .signing_pubkey
        .confidential_view_tag()
        .unwrap();
    let mut slots = Vec::new();
    for (index, asset) in [Mint::SOL, token].iter().enumerate() {
        let utxo = Utxo {
            owner: owner.keys.address.signing_pubkey,
            asset: *asset,
            amount: 5 + index as u64,
            blinding: [index as u8; 32],
            ring_program_id: None,
            data: Default::default(),
        };
        let hash = utxo
            .hash(&owner.keys.address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
            .unwrap();
        let encoded = Proofless::encode(
            &[utxo],
            &OwnerCx {
                owner: owner.keys.address.signing_pubkey,
                assets: &fixture.registry,
                ring_program_id: None,
                first_nullifier: None,
            },
            tag,
            &ProoflessEncode {
                owner_hash: owner.keys.address.owner_hash().unwrap(),
                data_hash: None,
                ring_data_hash: None,
            },
        )
        .unwrap();
        slots.push(OutputSlot {
            view_tag: tag,
            output_context: OutputContext {
                hash,
                tree_id: 0,
                leaf_index: 100 + index as u64,
            },
            payload: encoded.data,
        });
    }
    let deposit = GeneralEvent {
        inputs: Vec::new(),
        outputs: slots
            .iter()
            .map(|slot| OutputUtxo {
                view_tag: slot.view_tag,
                utxo_hash: slot.output_context.hash,
                data: slot.payload.clone(),
            })
            .collect(),
        messages: Vec::new(),
        tx_viewing_pk: [0; 33],
        salt: [0; 16],
        first_output_leaf_index: 100,
        output_tree: pda::tree(0).to_bytes(),
        spl_transfers: Vec::new(),
    };
    fixture.events[0].output_slots = slots;
    fixture.events[0].proofless = true;
    fixture.events[0].tx_viewing_pk = None;
    fixture.events[0].salt = None;
    fixture.events[0].nullifiers.clear();
    fixture.land(
        &signer,
        &pool_instruction(vec![tag::DEPOSIT]),
        EventKind::Deposit,
        &deposit,
    );
    let mut duplicate = fixture.events[0].clone();
    duplicate.event_index = Some(1);
    fixture.events.push(duplicate);
    let result = fixture.read(&signer);
    assert_eq!(result.status, Status::Ready);
    assert_eq!(result.entries.len(), 2);
    assert_eq!(
        result
            .entries
            .iter()
            .map(|entry| (entry.index, entry.amount))
            .collect::<Vec<_>>(),
        vec![(1, 5), (7, 6)]
    );
    assert!(result
        .entries
        .iter()
        .all(|entry| entry.kind == ActivityKind::Deposit));
}

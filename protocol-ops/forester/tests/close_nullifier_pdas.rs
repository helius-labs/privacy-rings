use std::time::Duration;

use anyhow::anyhow;
use forester::close_nullifier_pdas::{
    collect_queued_pages, error_backoff, next_lookback, oneshot_should_continue, plan_batches,
    retain_open_accounts, scan_start, watch_delay, CloseNullifierPdasBatch, CloseTreeState,
    ForesterSmartAccount, PassSummary, CLOSES_PER_TRANSACTION, CLOSE_COMPUTE_BUDGET,
    MAX_ERROR_BACKOFF_SECS, SCAN_WINDOW_SIZE,
};
use solana_account::Account;
use solana_message::{
    v1::{MAX_ADDRESSES, MAX_TRANSACTION_SIZE},
    VersionedMessage,
};
// `forester::photon::Hash` below is a queue element's hash, not a blockhash.
use forester::photon::{Hash, NullifierQueueElement, PAGE_LIMIT};
use forester::transaction::compile_message;
use solana_hash::Hash as Blockhash;
use solana_pubkey::Pubkey;
use spr_interface::{pda, NullifierPda, NULLIFIER_PDA_SIZE};
use spr_protocol_instructions::{CloseNullifierPdas, CLOSE_NULLIFIER_PDAS_HEAP_SIZE};
use spr_smart_account_client::SMART_ACCOUNT_PROGRAM_ID;

fn forester() -> ForesterSmartAccount {
    ForesterSmartAccount {
        settings: Pubkey::new_unique(),
        account_index: 0,
        member: Pubkey::new_unique(),
    }
}

fn nullifier(seq: u64) -> [u8; 32] {
    let mut value = [0u8; 32];
    value[24..].copy_from_slice(&seq.to_be_bytes());
    value
}

fn element(seq: u64) -> NullifierQueueElement {
    NullifierQueueElement {
        seq,
        value: Hash(nullifier(seq)),
    }
}

#[test]
fn plan_fills_each_transaction_up_to_the_account_limit() {
    let tree = Pubkey::new_unique();
    let forester = forester();
    let nullifiers: Vec<[u8; 32]> = (0..100).map(nullifier).collect();

    let batches = plan_batches(tree, forester, &nullifiers).unwrap();
    let nullifier_pdas_per_transaction = batches.first().unwrap().nullifiers.len();

    for batch in &batches {
        assert!(!batch.nullifiers.is_empty());
        assert!(batch.fits().unwrap());
        let message = batch.compile_message(Blockhash::default()).unwrap();
        let VersionedMessage::V1(ref v1) = message else {
            panic!("close batch must compile as v1");
        };
        assert_eq!(v1.config.heap_size, Some(CLOSE_NULLIFIER_PDAS_HEAP_SIZE));
        message
            .sanitize()
            .expect("every planned batch must sanitize");
    }
    for pair in batches.windows(2) {
        let [full, next] = pair else {
            unreachable!("windows(2) yields pairs")
        };
        let mut overfilled = full.nullifiers.clone();
        overfilled.extend(next.nullifiers.first().copied());
        let overfilled = CloseNullifierPdasBatch {
            tree,
            forester,
            nullifiers: overfilled,
        };
        assert!(!overfilled.fits().unwrap());
        assert_eq!(full.nullifiers.len(), nullifier_pdas_per_transaction);
    }

    let replanned: Vec<[u8; 32]> = batches
        .iter()
        .flat_map(|batch| batch.nullifiers.iter().copied())
        .collect();
    assert_eq!(replanned, nullifiers);
    assert_eq!(
        batches.len(),
        100_usize.div_ceil(nullifier_pdas_per_transaction)
    );
}

#[test]
fn plan_of_nothing_is_empty() {
    let batches = plan_batches(Pubkey::new_unique(), forester(), &[]).unwrap();
    assert!(batches.is_empty());
}

#[test]
fn batch_instruction_matches_the_interface_builder() {
    let tree = Pubkey::new_unique();
    let forester = forester();
    // Exercise multiple batches with the full account list in each instruction.
    let nullifiers: Vec<[u8; 32]> = (0..200).map(nullifier).collect();

    let batches = plan_batches(tree, forester, &nullifiers).unwrap();

    assert!(batches.len() > 1);
    for batch in &batches {
        let expected = CloseNullifierPdas {
            authority: forester.vault(),
            tree,
            reimbursement_recipient: forester.member,
            nullifiers: batch.nullifiers.clone(),
        }
        .instruction();
        assert_eq!(batch.inner_instruction(), expected);
        assert_eq!(
            expected
                .accounts
                .first()
                .map(|meta| (meta.pubkey, meta.is_signer)),
            Some((forester.vault(), true))
        );
        assert_eq!(
            expected
                .accounts
                .get(3)
                .map(|meta| (meta.pubkey, meta.is_writable)),
            Some((forester.member, true))
        );

        let execute = batch.instruction();
        assert_eq!(execute.program_id, SMART_ACCOUNT_PROGRAM_ID);
        assert_eq!(
            execute.accounts.first().map(|meta| meta.pubkey),
            Some(forester.settings)
        );
        assert!(execute
            .accounts
            .iter()
            .any(|meta| meta.pubkey == forester.member && meta.is_signer));
        assert!(!execute
            .accounts
            .iter()
            .any(|meta| meta.pubkey == forester.vault() && meta.is_signer));

        // A v1 message carries its compute and heap ceilings in the header, so
        // the close is the only instruction.
        let message = batch
            .compile_message(Blockhash::default())
            .expect("compile the close batch");
        assert!(matches!(message, VersionedMessage::V1(_)));
        assert_eq!(
            message.static_account_keys().first(),
            Some(&forester.member)
        );
        assert_eq!(message.header().num_required_signatures, 1);
        assert_eq!(message.instructions().len(), 1);
    }
}

#[test]
fn retain_open_accounts_requires_program_owner_and_nullifier_pda_record() {
    let nullifiers: Vec<[u8; 32]> = (0..6).map(nullifier).collect();
    let record = NullifierPda {
        queue_index: 1,
        tree_id: 0,
    }
    .to_account_data()
    .to_vec();
    let accounts = vec![
        Some(Account {
            owner: pda::shielded_pool_program_id(),
            data: record.clone(),
            ..Account::default()
        }),
        None,
        Some(Account {
            owner: Pubkey::default(),
            data: record,
            ..Account::default()
        }),
        Some(Account {
            owner: pda::shielded_pool_program_id(),
            data: vec![0; NULLIFIER_PDA_SIZE],
            ..Account::default()
        }),
        Some(Account {
            owner: pda::shielded_pool_program_id(),
            data: vec![0; NULLIFIER_PDA_SIZE - 1],
            ..Account::default()
        }),
        Some(Account {
            lamports: 890_880,
            owner: Pubkey::default(),
            ..Account::default()
        }),
    ];

    let open = retain_open_accounts(&nullifiers, &accounts).unwrap();
    assert_eq!(open, vec![nullifier(0)]);

    let short = vec![Some(Account::default())];
    assert!(retain_open_accounts(&nullifiers, &short).is_err());
}

#[test]
fn queued_pages_stop_at_close_before_index() {
    let start = 3u64;
    let end = PAGE_LIMIT + 10;
    let mut requests = Vec::new();

    let elements = collect_queued_pages(start, end, |start_seq, limit| {
        requests.push((start_seq, limit));
        Ok((start_seq..start_seq + limit).map(element).collect())
    })
    .unwrap();

    assert_eq!(requests, vec![(3, PAGE_LIMIT), (PAGE_LIMIT + 3, 7)]);
    assert_eq!(elements.first().map(|element| element.seq), Some(3));
    assert_eq!(elements.last().map(|element| element.seq), Some(end - 1));
    assert_eq!(elements.len(), usize::try_from(end - start).unwrap());
}

#[test]
fn queued_pages_return_the_indexed_prefix_when_photon_lags() {
    let elements = collect_queued_pages(0, 50, |start_seq, _| {
        Ok((start_seq..start_seq + 20).map(element).collect())
    })
    .unwrap();
    assert_eq!(elements.len(), 20);

    assert!(
        collect_queued_pages(0, 0, |_, _| Err(anyhow!("must not be called")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn queued_pages_reject_a_sequence_gap() {
    let err = collect_queued_pages(0, 10, |_, _| Ok(vec![element(0), element(2)])).unwrap_err();
    assert!(err.to_string().contains("sequence gap"));
}

#[test]
fn close_capacity_stops_before_message_sanitization_fails() {
    let tree = Pubkey::new_unique();
    let forester = forester();
    let nullifiers: Vec<[u8; 32]> = (0..400).map(nullifier).collect();

    let batches = plan_batches(tree, forester, &nullifiers).unwrap();

    let full = batches.first().unwrap();
    assert_eq!(full.nullifiers.len(), 57);
    assert_eq!(full.size().unwrap().addresses, usize::from(MAX_ADDRESSES));
    let mut overfilled = CloseNullifierPdasBatch {
        tree,
        forester,
        nullifiers: full.nullifiers.clone(),
    };
    overfilled.nullifiers.push(nullifier(57));
    let size = overfilled.size().unwrap();
    assert!(size.bytes < MAX_TRANSACTION_SIZE);
    assert_eq!(size.addresses, usize::from(MAX_ADDRESSES) + 1);
    assert!(!overfilled.fits().unwrap());
    let message = compile_message(
        &forester.member,
        &[overfilled.instruction()],
        Blockhash::default(),
        CLOSE_COMPUTE_BUDGET,
    )
    .unwrap();
    assert!(message.sanitize().is_err());
}

#[test]
fn closable_open_pdas_tracks_close_before_index_and_live_counts() {
    assert_eq!(
        CloseTreeState {
            close_before_index: 0,
            queue_next_index: 1,
            live_nullifier_pdas: 0,
            paused: false,
        }
        .closable_open_pdas(),
        0
    );
    assert_eq!(
        CloseTreeState {
            close_before_index: 1,
            queue_next_index: 499_901,
            live_nullifier_pdas: 499_900,
            paused: false,
        }
        .closable_open_pdas(),
        0
    );
    assert_eq!(
        CloseTreeState {
            close_before_index: 499_901,
            queue_next_index: 999_801,
            live_nullifier_pdas: 999_800,
            paused: false,
        }
        .closable_open_pdas(),
        499_900
    );
    assert_eq!(
        CloseTreeState {
            close_before_index: 499_901,
            queue_next_index: 1_099_801,
            live_nullifier_pdas: 899_800,
            paused: false,
        }
        .closable_open_pdas(),
        299_900
    );
    assert_eq!(
        CloseTreeState {
            close_before_index: 499_901,
            queue_next_index: 1_099_801,
            live_nullifier_pdas: 599_900,
            paused: false,
        }
        .closable_open_pdas(),
        0
    );
    assert_eq!(
        CloseTreeState {
            close_before_index: 1,
            queue_next_index: 50,
            live_nullifier_pdas: 10,
            paused: false,
        }
        .closable_open_pdas(),
        0
    );
}

#[test]
fn scan_start_uses_suffix_and_honors_valid_resume_cursor() {
    // Oldest-first steady state: open PDAs occupy `[end - closable, end)`.
    assert_eq!(scan_start(499_901, 499_900, 0, None), 1);
    assert_eq!(scan_start(499_901, 100_000, 0, None), 399_901);

    // Saved resume cursor skips past a failing head within `[natural, end)`.
    assert_eq!(scan_start(499_901, 100_000, 0, Some(401_839)), 401_839);
    // Preserved widened lookback keeps an earlier resume cursor valid.
    assert_eq!(
        scan_start(499_901, 100_000, 300_000, Some(250_000)),
        250_000
    );
    // Stale resume cursors outside `[natural, end)` fall back to `natural`.
    assert_eq!(scan_start(499_901, 100_000, 0, Some(100)), 399_901);
    assert_eq!(scan_start(499_901, 100_000, 0, Some(499_901)), 399_901);
}

#[test]
fn next_lookback_doubles_across_empty_or_failed_passes_and_resets_on_progress() {
    let end = 101;
    let closable = 10;
    let mut lookback = 0;
    assert_eq!(scan_start(end, closable, lookback, None), 91);
    lookback = next_lookback(end, closable, lookback, 0);
    assert_eq!(lookback, 20);
    assert_eq!(scan_start(end, closable, lookback, None), 81);
    lookback = next_lookback(end, closable, lookback, 0);
    assert_eq!(lookback, 40);
    lookback = next_lookback(end, closable, lookback, 0);
    assert_eq!(lookback, 80);
    lookback = next_lookback(end, closable, lookback, 0);
    assert_eq!(lookback, 160);
    assert_eq!(scan_start(end, closable, lookback, None), 1);
    assert_eq!(next_lookback(end, closable, lookback, 0), 0);

    // Closing any PDA resets lookback to 0; a failing pass with 0 closed still
    // widens so an older open PDA behind a failing tail window is discovered.
    assert_eq!(next_lookback(end, closable, 40, 1), 0);
    assert_eq!(next_lookback(1939, 2, 0, 0), 4);
    assert_eq!(next_lookback(1939, 2, 4, 0), 8);
}

#[test]
fn oneshot_should_continue_handles_close_before_index_advance_vs_stalled_full_scan() {
    let scanned_58 = PassSummary {
        closed: 0,
        failed: false,
        paused: false,
        full_range_scanned: true,
        scanned_before_index: 58,
    };

    // `close_before_index` advanced from 58 -> 115 while scanning: continue
    // closing newly unlocked PDAs.
    let advanced = CloseTreeState {
        close_before_index: 115,
        queue_next_index: 115,
        live_nullifier_pdas: 57,
        paused: false,
    };
    assert!(oneshot_should_continue(scanned_58, advanced, 0).unwrap());

    // `close_before_index` still 58 with 57 PDAs open after a full-range scan:
    // fail loudly.
    let unchanged = CloseTreeState {
        close_before_index: 58,
        queue_next_index: 58,
        live_nullifier_pdas: 57,
        paused: false,
    };
    assert!(oneshot_should_continue(scanned_58, unchanged, 0).is_err());

    // Zero closable remaining: stop cleanly.
    let done = CloseTreeState {
        close_before_index: 58,
        queue_next_index: 115,
        live_nullifier_pdas: 57,
        paused: false,
    };
    assert!(!oneshot_should_continue(scanned_58, done, 0).unwrap());
}

#[test]
fn watch_delay_escalates_across_widening_and_resets_on_progress() {
    let poll = Duration::from_secs(10);
    let mut stuck = 0;
    let failed_pass = PassSummary {
        failed: true,
        ..Default::default()
    };
    let empty_pass = PassSummary::default();
    let full_empty_pass = PassSummary {
        full_range_scanned: true,
        ..Default::default()
    };
    let progress_pass = PassSummary {
        closed: 57,
        ..Default::default()
    };

    // failed -> empty widening -> failed must keep escalating backoff.
    assert_eq!(
        watch_delay(failed_pass, 0, poll, &mut stuck),
        Duration::from_secs(10)
    );
    assert_eq!(stuck, 1);
    assert_eq!(
        watch_delay(empty_pass, 20, poll, &mut stuck),
        Duration::ZERO
    );
    assert_eq!(stuck, 1, "widening pass must preserve stuck counter");
    assert_eq!(
        watch_delay(failed_pass, 0, poll, &mut stuck),
        Duration::from_secs(20)
    );
    assert_eq!(stuck, 2);
    assert_eq!(
        watch_delay(full_empty_pass, 0, poll, &mut stuck),
        Duration::from_secs(40)
    );
    assert_eq!(stuck, 3);
    assert_eq!(
        watch_delay(progress_pass, 0, poll, &mut stuck),
        Duration::ZERO
    );
    assert_eq!(stuck, 0);

    // Idle pass (nothing closable, lookback == 0) waits poll_interval and clears stuck.
    stuck = 4;
    assert_eq!(watch_delay(empty_pass, 0, poll, &mut stuck), poll);
    assert_eq!(stuck, 0);
}

#[test]
fn error_backoff_caps_at_max() {
    let poll = Duration::from_secs(10);
    assert_eq!(error_backoff(poll, 0), Duration::from_secs(10));
    assert_eq!(error_backoff(poll, 1), Duration::from_secs(10));
    assert_eq!(error_backoff(poll, 2), Duration::from_secs(20));
    assert_eq!(error_backoff(poll, 5), Duration::from_secs(160));
    assert_eq!(
        error_backoff(poll, 6),
        Duration::from_secs(MAX_ERROR_BACKOFF_SECS)
    );
}

#[test]
fn scan_window_preserves_at_cost_reimbursement_for_full_batch() {
    let tree = Pubkey::new_unique();
    let forester = forester();
    let window = SCAN_WINDOW_SIZE as usize;
    assert_eq!(window, 17 * CLOSES_PER_TRANSACTION as usize);

    let full_window: Vec<[u8; 32]> = (1..=SCAN_WINDOW_SIZE).map(nullifier).collect();
    let per_window = plan_batches(tree, forester, &full_window).unwrap();
    assert_eq!(per_window.len(), 17);
    assert!(per_window
        .iter()
        .all(|batch| batch.nullifiers.len() == CLOSES_PER_TRANSACTION as usize));

    let batch_size = 499_900usize;
    let remainder = batch_size % window;
    let remainder_nullifiers: Vec<[u8; 32]> = (1..=remainder as u64).map(nullifier).collect();
    let remainder_txs = plan_batches(tree, forester, &remainder_nullifiers)
        .unwrap()
        .len();
    let total_txs = (batch_size / window) * per_window.len() + remainder_txs;
    assert_eq!(
        total_txs,
        batch_size.div_ceil(CLOSES_PER_TRANSACTION as usize)
    );
    assert!(total_txs * 5_000 <= batch_size * 88);
}

#[test]
fn watch_widens_past_failing_tail_window_and_closes_older_pda() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use forester::close_nullifier_pdas::CloseRunner;
    use forester::photon::PhotonClient;
    use serde_json::{json, Value};
    use solana_keypair::Keypair;
    use solana_signature::Signature;
    use solana_signer::Signer;
    use spr_interface::state::{
        default_tree_fees, discriminator::TREE_ACCOUNT_DISCRIMINATOR, nullifier_tree_params,
    };
    use spr_tree::{TreeAccount, UTXO_TREE_HEIGHT};
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::mpsc,
        thread,
        time::Instant,
    };

    let payer = Keypair::new();
    let tree = Pubkey::new_unique();
    let settings = Pubkey::new_unique();
    let pool = pda::shielded_pool_program_id();
    let close_before_index = 1939u64;
    let pda_1 = pda::nullifier_pda(&tree, &nullifier(1)).0;
    let pda_1938 = pda::nullifier_pda(&tree, &nullifier(1938)).0;

    let mut open = BTreeSet::from([1u64, 1938u64]);
    let mut tail_short_pages = 0usize;
    let mut closed_txs = 0usize;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();

    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let mut stop_tx = Some(stop_tx);
    let worker_url = url.clone();
    let handle = thread::spawn(move || {
        let photon = PhotonClient::new(worker_url.clone()).unwrap();
        let runner = CloseRunner {
            rpc_url: &worker_url,
            photon: &photon,
            member: &payer,
            forester: ForesterSmartAccount {
                settings,
                account_index: 0,
                member: payer.pubkey(),
            },
            tree,
            poll_secs: 0,
        };
        runner.watch(&stop_rx);
    });

    let started = Instant::now();
    while !handle.is_finished() {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "watch did not close PDA 1 and exit in time"
        );
        let Ok((mut stream, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(2));
            continue;
        };
        stream.set_nonblocking(false).unwrap();
        let mut reader = BufReader::new(&stream);
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                content_length = size.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        let req: Value = serde_json::from_slice(&body).unwrap();
        let method = req["method"].as_str().unwrap();
        let params = &req["params"];

        let resp = match method {
            "getAccountInfo" => {
                let mut data = vec![0u8; TreeAccount::account_size()];
                {
                    let mut parsed = TreeAccount::init(
                        &mut data,
                        TREE_ACCOUNT_DISCRIMINATOR,
                        UTXO_TREE_HEIGHT as u8,
                        tree.to_bytes(),
                        0,
                        nullifier_tree_params(),
                        default_tree_fees(),
                    )
                    .unwrap();
                    parsed.nullifier_tree().close_before_index = close_before_index;
                    parsed.nullifier_tree().queue_next_index = close_before_index;
                    parsed.record_nullifier_pdas_created(open.len() as u64);
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "context": { "slot": 1 },
                        "value": {
                            "lamports": 10_000_000_000u64,
                            "owner": pool.to_string(),
                            "executable": false,
                            "rentEpoch": 0,
                            "data": [STANDARD.encode(&data), "base64"],
                            "space": data.len(),
                        }
                    }
                })
            }
            "getNullifierQueueElements" => {
                let start_seq = params["startSeq"].as_u64().unwrap();
                let limit = params["limit"].as_u64().unwrap();
                // Tail page is always short: sequence 1938 is never returned.
                let requested_end = start_seq.saturating_add(limit);
                if requested_end > 1938 {
                    tail_short_pages += 1;
                }
                let actual_end = requested_end.min(1938);
                let elements: Vec<Value> = (start_seq..actual_end)
                    .map(|seq| {
                        json!({
                            "seq": seq,
                            "value": bs58::encode(nullifier(seq)).into_string(),
                        })
                    })
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": { "context": { "slot": 1 }, "elements": elements }
                })
            }
            "getMultipleAccounts" => {
                let values: Vec<Value> = params[0]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|key| {
                        let key = key.as_str().unwrap().parse::<Pubkey>().unwrap();
                        let open_seq = if key == pda_1 && open.contains(&1) {
                            Some(1)
                        } else if key == pda_1938 && open.contains(&1938) {
                            Some(1938)
                        } else {
                            None
                        };
                        if let Some(queue_index) = open_seq {
                            let pda_data = NullifierPda {
                                queue_index,
                                tree_id: 0,
                            }
                            .to_account_data();
                            json!({
                                "lamports": 1_000_000u64,
                                "owner": pool.to_string(),
                                "executable": false,
                                "rentEpoch": 0,
                                "data": [STANDARD.encode(pda_data), "base64"],
                                "space": pda_data.len(),
                            })
                        } else {
                            Value::Null
                        }
                    })
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": { "context": { "slot": 1 }, "value": values }
                })
            }
            "getLatestBlockhash" => json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "context": { "slot": 1 },
                    "value": {
                        "blockhash": Blockhash::new_from_array([7u8; 32]).to_string(),
                        "lastValidBlockHeight": 999,
                    }
                }
            }),
            "sendTransaction" => {
                let tx_bytes = STANDARD.decode(params[0].as_str().unwrap()).unwrap();
                assert!(
                    tx_bytes.windows(32).any(|w| w == pda_1.as_ref()),
                    "close transaction must target PDA at seq 1"
                );
                assert!(
                    !tx_bytes.windows(32).any(|w| w == pda_1938.as_ref()),
                    "short tail page must prevent submitting PDA at seq 1938"
                );
                assert!(open.remove(&1), "PDA at seq 1 should only be closed once");
                closed_txs += 1;
                // Transaction v1 serializes its single 64-byte signature at the tail.
                let sig = Signature::try_from(&tx_bytes[tx_bytes.len() - 64..]).unwrap();
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": sig.to_string()
                })
            }
            "getSignatureStatuses" => {
                stop_tx.take();
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "context": { "slot": 1 },
                        "value": [{
                            "slot": 1,
                            "confirmations": 1,
                            "err": null,
                            "status": { "Ok": null },
                            "confirmationStatus": "confirmed",
                        }]
                    }
                })
            }
            "getBlockHeight" => json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": 1
            }),
            "isBlockhashValid" => json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": { "context": { "slot": 1 }, "value": true }
            }),
            other => panic!("unexpected RPC method: {other}"),
        };

        let body = resp.to_string();
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
    }

    handle.join().unwrap();
    assert!(
        tail_short_pages > 0,
        "expected failing tail window before widening reached seq 1"
    );
    assert_eq!(closed_txs, 1);
    assert!(!open.contains(&1), "PDA at seq 1 must be closed");
    assert!(
        open.contains(&1938),
        "tail PDA at seq 1938 should remain open"
    );
}

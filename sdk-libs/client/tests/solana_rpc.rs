#![cfg(feature = "solana-rpc")]

use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use solana_address::Address;
use solana_commitment_config::CommitmentConfig;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::{Keypair, Signer};
use solana_pubkey::Pubkey;
use solana_rpc_client::{
    nonblocking::rpc_client::RpcClient as NonblockingRpcClient,
    rpc_client::{Mocks, RpcClient},
};
use solana_rpc_client_api::{
    config::{RpcSendTransactionConfig, UiAccountEncoding},
    filter::{Memcmp, MemcmpEncodedBytes, RpcFilterType},
    request::RpcRequest,
};
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::{
    rpc::{compile_message, sign_transaction, ComputeBudgetConfig},
    AddressSignature, AsyncRpc, AsyncSolanaRpc, ClientError, ConfirmedInstructionGroups,
    ProgramAccountsFilter, Rpc, SolanaRpc,
};

#[test]
fn get_account_returns_none_for_missing_account() {
    let rpc = SolanaRpc::with_client(RpcClient::new_mock("succeeds".to_owned()));
    let address = Address::new_from_array(Pubkey::new_unique().to_bytes());

    let account = rpc.get_account(address).expect("get_account");

    assert!(account.is_none());
}

#[test]
fn get_program_accounts_wraps_the_underlying_client() {
    // The mock client returns an empty program-accounts set; this exercises the
    // wrapper + Pubkey->Address mapping end-to-end (used by the lazy registry
    // backfill in sync_wallet).
    let rpc = SolanaRpc::with_client(RpcClient::new_mock("succeeds".to_owned()));
    let program = Address::new_from_array(Pubkey::new_unique().to_bytes());

    // The wrapper must execute and map the underlying Vec<(Pubkey, Account)>
    // into Vec<(Address, Account)> without panicking; the mock's exact contents
    // are not the subject under test.
    let _accounts = rpc
        .get_program_accounts(program)
        .expect("get_program_accounts");
}

#[test]
fn latest_blockhash_preserves_last_valid_block_height() {
    let rpc = SolanaRpc::with_client(RpcClient::new_mock("succeeds".to_owned()));

    let (_blockhash, last_valid_block_height) =
        rpc.get_latest_blockhash().expect("get_latest_blockhash");

    assert_ne!(last_valid_block_height, 0);
}

#[test]
fn common_chain_state_methods_are_supported() {
    let rpc = SolanaRpc::with_client(RpcClient::new_mock("succeeds".to_owned()));
    let address = Address::new_from_array(Pubkey::new_unique().to_bytes());

    rpc.get_balance(address).expect("get_balance");
    rpc.get_block_height().expect("get_block_height");
    rpc.get_slot().expect("get_slot");
}

const DATA_SIZE: usize = 68;
const DISCRIMINATOR: u8 = 4;

fn keyed_account(address: &Address, owner: &Address, data: &[u8]) -> Value {
    json!({
        "pubkey": address.to_string(),
        "account": {
            "lamports": 1_000_000u64,
            "data": [STANDARD.encode(data), "base64"],
            "owner": owner.to_string(),
            "executable": false,
            "rentEpoch": 0u64,
            "space": data.len(),
        }
    })
}

fn program_accounts_mocks(accounts: Vec<Value>) -> Mocks {
    [(RpcRequest::GetProgramAccounts, Value::Array(accounts))]
        .into_iter()
        .collect()
}

fn account_data(discriminator: u8) -> Vec<u8> {
    let mut data = vec![0xAB; DATA_SIZE];
    data[0] = discriminator;
    data
}

fn filter() -> ProgramAccountsFilter {
    ProgramAccountsFilter::new(DATA_SIZE).with_memcmp(0, [DISCRIMINATOR])
}

#[test]
fn filter_maps_to_data_size_and_base64_memcmp() {
    let config = filter()
        .with_memcmp(1, vec![7, 8])
        .with_min_context_slot(42)
        .rpc_config();

    assert_eq!(
        config.filters,
        Some(vec![
            RpcFilterType::DataSize(DATA_SIZE as u64),
            RpcFilterType::Memcmp(Memcmp::new(0, MemcmpEncodedBytes::Base64("BA==".into()))),
            RpcFilterType::Memcmp(Memcmp::new(1, MemcmpEncodedBytes::Base64("Bwg=".into()))),
        ])
    );
    assert_eq!(
        config.account_config.encoding,
        Some(UiAccountEncoding::Base64)
    );
    assert_eq!(
        config.account_config.commitment,
        Some(CommitmentConfig::confirmed())
    );
    assert_eq!(config.account_config.min_context_slot, Some(42));
    assert_eq!(filter().rpc_config().account_config.min_context_slot, None);
}

#[test]
fn filter_matches_size_and_every_window() {
    let filter = ProgramAccountsFilter::new(4).with_memcmp(1, [2u8, 3]);

    assert!(filter.matches(&[9, 2, 3, 9]));
    assert!(!filter.matches(&[9, 2, 3]));
    assert!(!filter.matches(&[9, 2, 4, 9]));
    assert!(!ProgramAccountsFilter::new(2)
        .with_memcmp(3, [1u8])
        .matches(&[1, 1]));
}

#[test]
fn filtered_query_decodes_matching_accounts() {
    let program = Address::new_unique();
    let pubkey = Address::new_unique();
    let data = account_data(DISCRIMINATOR);
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        program_accounts_mocks(vec![keyed_account(&pubkey, &program, &data)]),
    ));

    let accounts =
        Rpc::get_program_accounts_filtered(&rpc, program, &filter()).expect("filtered query");

    let [(address, account)] = accounts.as_slice() else {
        panic!("expected one account, got {}", accounts.len());
    };
    assert_eq!(*address, pubkey);
    assert_eq!(account.data, data);
    assert_eq!(account.owner, program);
}

#[test]
fn filtered_query_rejects_an_account_outside_the_filter() {
    let program = Address::new_unique();
    let matching = keyed_account(
        &Address::new_unique(),
        &program,
        &account_data(DISCRIMINATOR),
    );
    let other = keyed_account(
        &Address::new_unique(),
        &program,
        &account_data(DISCRIMINATOR + 1),
    );
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        program_accounts_mocks(vec![matching, other]),
    ));

    let err = rpc
        .get_program_accounts_filtered(program, &filter())
        .expect_err("account outside the filter");

    assert!(
        matches!(&err, ClientError::Rpc(message) if message.contains("outside the filter")),
        "{err}"
    );
}

#[tokio::test]
async fn async_filtered_query_decodes_matching_accounts() {
    let program = Address::new_unique();
    let pubkey = Address::new_unique();
    let data = account_data(DISCRIMINATOR);
    let rpc = AsyncSolanaRpc::with_client(NonblockingRpcClient::new_mock_with_mocks(
        "succeeds".to_owned(),
        program_accounts_mocks(vec![keyed_account(&pubkey, &program, &data)]),
    ));

    let accounts = AsyncRpc::get_program_accounts_filtered(&rpc, program, &filter())
        .await
        .expect("filtered query");

    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].0, pubkey);
    assert_eq!(accounts[0].1.data, data);
}

/// A version 1 transaction of one instruction, signed by its fee payer.
fn version_1_transaction() -> VersionedTransaction {
    let payer = Keypair::new();
    let instruction = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[1, 2, 3],
        vec![AccountMeta::new(payer.pubkey(), true)],
    );
    let message = compile_message(
        &payer.pubkey(),
        core::slice::from_ref(&instruction),
        Hash::new_from_array([7; 32]),
        ComputeBudgetConfig::new(200_000).with_priority_fee(5_000),
    )
    .expect("compile");
    sign_transaction(message, &[&payer]).expect("sign")
}

/// What `getTransaction` answers in the base64 encoding: the wire bytes.
fn fetched(transaction: &VersionedTransaction, version: Value) -> Value {
    let wire = wincode::serialize(transaction).expect("wire bytes");
    json!({
        "slot": 7,
        "blockTime": null,
        "transaction": [STANDARD.encode(wire), "base64"],
        "meta": null,
        "version": version,
    })
}

fn one_answer(request: RpcRequest, answer: Value) -> Mocks {
    let mut mocks = Mocks::default();
    mocks.insert(request, answer);
    mocks
}

#[test]
fn a_transactions_message_is_read_back_as_it_was_signed() {
    let transaction = version_1_transaction();
    let signature = transaction.signatures[0];
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        one_answer(RpcRequest::GetTransaction, fetched(&transaction, json!(1))),
    ));

    let message = Rpc::get_transaction_message(&rpc, signature).expect("fetched");

    assert_eq!(message.as_ref(), Some(&transaction.message));
    assert_eq!(
        message.map(|message| message.serialize()),
        Some(transaction.message.serialize())
    );
}

#[test]
fn a_legacy_transactions_message_is_read_too() {
    // An address's history holds transactions of every version, and a caller
    // looking for one of its own compares against each.
    let payer = Keypair::new();
    let legacy = solana_message::Message::new(&[], Some(&payer.pubkey()));
    let transaction =
        VersionedTransaction::try_new(solana_message::VersionedMessage::Legacy(legacy), &[&payer])
            .expect("sign");
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        one_answer(
            RpcRequest::GetTransaction,
            fetched(&transaction, json!("legacy")),
        ),
    ));

    let message = Rpc::get_transaction_message(&rpc, transaction.signatures[0]).expect("fetched");

    assert_eq!(message, Some(transaction.message));
}

#[test]
fn a_signature_the_rpc_has_no_transaction_under_is_none() {
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        one_answer(RpcRequest::GetTransaction, Value::Null),
    ));

    assert_eq!(
        Rpc::get_transaction_message(&rpc, Signature::from([9; 64])).expect("asked"),
        None
    );
}

#[test]
fn a_transaction_in_another_encoding_or_damaged_is_an_error() {
    let transaction = version_1_transaction();
    let signature = transaction.signatures[0];
    let mut damaged = fetched(&transaction, json!(1));
    damaged["transaction"][0] = json!(STANDARD.encode([0x81, 0xff, 0xff]));
    let mut not_base64 = fetched(&transaction, json!(1));
    not_base64["transaction"][1] = json!("base58");

    for answer in [damaged, not_base64] {
        let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
            "succeeds",
            one_answer(RpcRequest::GetTransaction, answer),
        ));
        let error = Rpc::get_transaction_message(&rpc, signature).expect_err("refused");
        assert!(
            matches!(&error, ClientError::Rpc(message) if message.contains("get_transaction")),
            "{error}"
        );
    }
}

/// What `getSignaturesForAddress` answers for one transaction.
fn listed(signature: &Signature, slot: u64, err: Value) -> Value {
    json!({
        "signature": signature.to_string(),
        "slot": slot,
        "err": err,
        "memo": null,
        "blockTime": null,
        "confirmationStatus": "confirmed",
    })
}

#[test]
fn an_addresss_transactions_are_listed_newest_first_with_their_outcome() {
    let landed = Signature::from([1; 64]);
    let failed = Signature::from([2; 64]);
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        one_answer(
            RpcRequest::GetSignaturesForAddress,
            json!([
                listed(&landed, 12, Value::Null),
                listed(
                    &failed,
                    9,
                    json!({ "InstructionError": [0, { "Custom": 6 }] })
                ),
            ]),
        ),
    ));

    let signatures =
        Rpc::get_signatures_for_address(&rpc, Address::new_unique(), None, 1_000, None)
            .expect("listed");

    assert_eq!(
        signatures,
        [
            AddressSignature {
                signature: landed,
                slot: 12,
                failed: false,
            },
            AddressSignature {
                signature: failed,
                slot: 9,
                failed: true,
            },
        ]
    );
}

#[test]
fn a_listed_signature_that_is_not_one_is_an_error() {
    let mut entry = listed(&Signature::from([1; 64]), 12, Value::Null);
    entry["signature"] = json!("not a signature");
    let rpc = SolanaRpc::with_client(RpcClient::new_mock_with_mocks(
        "succeeds",
        one_answer(RpcRequest::GetSignaturesForAddress, json!([entry])),
    ));

    let error = Rpc::get_signatures_for_address(&rpc, Address::new_unique(), None, 10, None)
        .expect_err("refused");

    assert!(
        matches!(&error, ClientError::Rpc(message) if message.contains("get_signatures_for_address")),
        "{error}"
    );
}

#[tokio::test]
async fn the_async_rpc_reads_a_message_and_lists_an_address_the_same() {
    let transaction = version_1_transaction();
    let signature = transaction.signatures[0];
    let mut mocks = one_answer(RpcRequest::GetTransaction, fetched(&transaction, json!(1)));
    mocks.insert(
        RpcRequest::GetSignaturesForAddress,
        json!([listed(&signature, 12, Value::Null)]),
    );
    let rpc = AsyncSolanaRpc::with_client(NonblockingRpcClient::new_mock_with_mocks(
        "succeeds".to_owned(),
        mocks,
    ));

    assert_eq!(
        AsyncRpc::get_transaction_message(&rpc, signature)
            .await
            .expect("fetched"),
        Some(transaction.message)
    );
    assert_eq!(
        AsyncRpc::get_signatures_for_address(&rpc, Address::new_unique(), None, 10, Some(4))
            .await
            .expect("listed"),
        [AddressSignature {
            signature,
            slot: 12,
            failed: false,
        }]
    );
}

/// A confirmed transaction with one inner instruction, as `getTransaction`
/// returns it. `err` and the inner `stackHeight` are the fields under test.
fn confirmed_transaction(
    err: serde_json::Value,
    inner_stack_height: serde_json::Value,
) -> EncodedConfirmedTransactionWithStatusMeta {
    let payer = Pubkey::new_unique();
    let program = Pubkey::new_unique();
    let status = if err.is_null() {
        serde_json::json!({ "Ok": null })
    } else {
        serde_json::json!({ "Err": err })
    };
    let json = serde_json::json!({
        "slot": 7,
        "blockTime": null,
        "transaction": {
            "signatures": [Signature::from([6u8; 64]).to_string()],
            "message": {
                "header": {
                    "numRequiredSignatures": 1,
                    "numReadonlySignedAccounts": 0,
                    "numReadonlyUnsignedAccounts": 1
                },
                "accountKeys": [payer.to_string(), program.to_string()],
                "recentBlockhash": Pubkey::default().to_string(),
                "instructions": [
                    { "programIdIndex": 1, "accounts": [0], "data": "", "stackHeight": null }
                ]
            }
        },
        "meta": {
            "err": err,
            "status": status,
            "fee": 5000,
            "preBalances": [1, 0],
            "postBalances": [0, 0],
            "innerInstructions": [
                {
                    "index": 0,
                    "instructions": [
                        { "programIdIndex": 1, "accounts": [0], "data": "", "stackHeight": inner_stack_height }
                    ]
                }
            ]
        },
        "version": "legacy"
    });
    serde_json::from_value(json).expect("rpc shape")
}

/// A transaction can record an event and then fail, rolling back its state, so
/// its instruction groups must not reach an indexer.
#[test]
fn failed_transaction_yields_no_instruction_groups() {
    let err = serde_json::json!({ "InstructionError": [0, { "Custom": 7000 }] });

    assert!(matches!(
        ConfirmedInstructionGroups::try_from(confirmed_transaction(err, serde_json::json!(2))),
        Err(ClientError::TransactionFailed(_))
    ));
}

/// Event discovery resolves an event's parent by stack height, so an inner
/// instruction without one cannot be placed.
#[test]
fn inner_instruction_without_stack_height_is_rejected() {
    let successful = serde_json::Value::Null;

    assert!(matches!(
        ConfirmedInstructionGroups::try_from(confirmed_transaction(
            successful.clone(),
            serde_json::Value::Null
        )),
        Err(ClientError::Rpc(_))
    ));
    let groups = ConfirmedInstructionGroups::try_from(confirmed_transaction(
        successful,
        serde_json::json!(2),
    ))
    .expect("complete metadata");
    assert_eq!(
        groups
            .groups
            .iter()
            .flat_map(|group| &group.inner)
            .map(|inner| inner.stack_height)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

/// The bytes `sendTransaction` receives must be the v1 wire format: message
/// first, then a raw signature array. serde field order (signatures, then
/// message) is rejected on read with "invalid transaction config mask", which
/// is what solana-rpc-client 4.1 sent for every v1 transaction.
#[test]
fn a_v1_send_encodes_the_message_ahead_of_its_signatures() {
    let payer = Keypair::new();
    let instruction = Instruction::new_with_bytes(
        Pubkey::new_unique(),
        &[1, 2, 3],
        vec![AccountMeta::new(payer.pubkey(), true)],
    );
    let message = compile_message(
        &payer.pubkey(),
        core::slice::from_ref(&instruction),
        Hash::default(),
        ComputeBudgetConfig::new(200_000).with_priority_fee(5_000),
    )
    .expect("compile");
    let transaction = sign_transaction(message, &[&payer]).expect("sign");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("local address");
    let signature = transaction
        .signatures
        .first()
        .copied()
        .expect("signed transaction");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut payload = read_send_transaction(&listener);
        sender.send(payload.encoded).expect("test still listening");
        let body = json!({
            "jsonrpc": "2.0",
            "result": signature.to_string(),
            "id": payload.id,
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        payload
            .stream
            .write_all(response.as_bytes())
            .expect("write response");
    });

    let rpc = SolanaRpc::new(format!("http://{address}"));
    rpc.send_transaction_with_config(&transaction, RpcSendTransactionConfig::default())
        .expect("send");

    let encoded = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("sendTransaction body");
    let bytes = STANDARD
        .decode(encoded)
        .expect("sendTransaction transaction is base64");
    let decoded: VersionedTransaction =
        wincode::deserialize(&bytes).expect("v1 wire bytes deserialize");
    assert_eq!(decoded, transaction);
}

#[test]
fn a_legacy_transaction_is_not_sent() {
    use solana_message::{Message, VersionedMessage};
    use solana_transaction::versioned::VersionedTransaction;

    let payer = Keypair::new();
    let message = VersionedMessage::Legacy(Message::new(&[], Some(&payer.pubkey())));
    let transaction = VersionedTransaction::try_new(message, &[&payer]).expect("legacy signs");
    let rpc = SolanaRpc::new("http://127.0.0.1:1");

    let error = rpc
        .send_transaction_with_config(&transaction, RpcSendTransactionConfig::default())
        .expect_err("legacy send");
    assert!(matches!(error, ClientError::UnsupportedTransactionVersion));
}

struct SendTransactionRequest {
    stream: TcpStream,
    id: Value,
    encoded: String,
}

fn read_send_transaction(listener: &TcpListener) -> SendTransactionRequest {
    let started = Instant::now();
    listener.set_nonblocking(true).expect("nonblocking");
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "timed out waiting for sendTransaction"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept sendTransaction: {error}"),
        }
    };
    stream.set_nonblocking(false).expect("blocking");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk).expect("read request");
        assert!(read > 0, "client closed before sending a request");
        buf.extend_from_slice(&chunk[..read]);
        if let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let headers = std::str::from_utf8(&buf[..header_end]).expect("request headers");
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("content-length") {
                return None;
            }
            value.trim().parse::<usize>().ok()
        })
        .expect("content-length");
    let body_at = header_end + 4;
    while buf.len() < body_at + content_length {
        let read = stream.read(&mut chunk).expect("read body");
        assert!(read > 0, "truncated sendTransaction body");
        buf.extend_from_slice(&chunk[..read]);
    }
    let body: Value = serde_json::from_slice(&buf[body_at..body_at + content_length])
        .expect("sendTransaction json");
    assert_eq!(body["method"].as_str(), Some("sendTransaction"));
    let encoded = body["params"]
        .get(0)
        .and_then(Value::as_str)
        .expect("base64 transaction")
        .to_owned();
    SendTransactionRequest {
        stream,
        id: body["id"].clone(),
        encoded,
    }
}

//! The whole wallet flow against a live cluster, indexer and prover: register,
//! deposit, private transfer sent with a refreshed blockhash, the recipient's
//! balance, a spend that pays the sender's public account and the recipient's
//! wallet in one proof from a session opened before the transfer from the
//! sender's saved keys, with its network fee paid by another account, and two
//! transfers prepared before either is sent. Each step is the newest entry of
//! its wallets' history. Another test merges notes, and another
//! deposits, transfers and withdraws an SPL token: `ZOLANA_E2E_MINT`, a mint
//! the sender is the mint authority of, or a new mint whose first deposit
//! registers it with the shielded pool, on a cluster that allows that without
//! the protocol authority, as devnet does.
//!
//! Run against a localnet (`just` in this repository starts surfpool, Photon,
//! the prover and the programs), or any cluster that runs this revision's
//! programs:
//!
//! ```sh
//! ZOLANA_E2E_RPC_URL=http://127.0.0.1:8899 \
//! ZOLANA_E2E_INDEXER_URL=http://127.0.0.1:8784 \
//! ZOLANA_E2E_PROVER_URL=http://127.0.0.1:3001 \
//! cargo test -p spr-wallet --test wallet_flow -- --ignored --nocapture
//! ```
//!
//! Every proof comes from the prover at `ZOLANA_E2E_PROVER_URL`, such as
//! devnet's attested prover (`https://devnet.helius-rpc.com/v1/spr?api-key=...`),
//! asked through the test's transport. Unless it is loopback, set
//! `ZOLANA_E2E_TEE_NETWORK` (`mainnet` or `devnet`) for the signed policy the
//! SDK pins.
//!
//! `ZOLANA_E2E_ATTESTED=true` requires the prover's attestation in every
//! proved transaction, as a prover of wire version 2 signs it.
//!
//! `ZOLANA_E2E_PRIORITY_FEE` gives every transaction that priority fee, in
//! lamports.
//! `ZOLANA_E2E_SENDER_SEED` / `ZOLANA_E2E_RECIPIENT_SEED` (32-byte hex) reuse
//! funded accounts, such as the example's demo accounts, where airdrops are
//! rate limited; otherwise fresh accounts are airdropped.

use std::{
    env,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_rpc_client_api::request::RpcRequest;
use solana_signer::Signer;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::{ComputeBudgetConfig, Rpc, SolanaRpc};
use spr_interface::{
    instruction::{tag, MergeTransactIxData, TransactIxData},
    pda, PROGRAM_ID_PUBKEY, SPL_TOKEN_INITIALIZE_MINT2_DISCRIMINATOR, SPL_TOKEN_MINT_ACCOUNT_LEN,
    SPL_TOKEN_MINT_TO_DISCRIMINATOR, SPL_TOKEN_PROGRAM_ID,
};
use spr_program::instruction::CreateAssociatedTokenAccount;
use spr_wallet::{
    derivation_message, ActivityKind, MintConfig, Operation, Output, PreparedTransaction,
    RegistrationStatus, TransactionLookupStatus, Transport, TransportFailure, TransportOutcome,
    TransportRequest, TransportResponse, Wallet, WalletConfig, WalletError,
};

const FUNDING: u64 = 1_000_000_000;
const DEPOSIT: u64 = 50_000_000;
const TRANSFER: u64 = 20_000_000;
const WITHDRAWAL: u64 = 10_000_000;
/// The application's fee on the withdrawal: a private output to the
/// recipient, as to a registered collector.
const WITHDRAWAL_FEE: u64 = 500_000;
/// Each of two transfers prepared together, and the deposit that makes sure
/// the sender has a second note for them.
const SPLIT: u64 = 1_000_000;
const FEES: u64 = 20_000_000;
/// A prover the test's transport answers itself, with a real proof of another
/// transaction. A loopback host, so the wallet sends it plaintext.
const REPLAYING_PROVER: &str = "http://replaying-prover.localhost";

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn account(seed_var: &str) -> Keypair {
    let Ok(seed) = env::var(seed_var) else {
        return Keypair::new();
    };
    let bytes: Vec<u8> = (0..seed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seed[i..i + 2], 16).expect("hex seed"))
        .collect();
    Keypair::new_from_array(bytes.try_into().expect("32-byte seed"))
}

fn config() -> WalletConfig {
    WalletConfig {
        rpc_url: required("ZOLANA_E2E_RPC_URL"),
        indexer_url: required("ZOLANA_E2E_INDEXER_URL"),
        prover_url: required("ZOLANA_E2E_PROVER_URL"),
        prover_tee_network: env::var("ZOLANA_E2E_TEE_NETWORK").ok().map(|network| {
            match network.as_str() {
                "mainnet" => spr_wallet::ProverTeeNetwork::Mainnet,
                "devnet" => spr_wallet::ProverTeeNetwork::Devnet,
                _ => panic!("ZOLANA_E2E_TEE_NETWORK must be mainnet or devnet"),
            }
        }),
        prover_sync_only: env::var("ZOLANA_E2E_SYNC_ONLY").ok().map(|v| v == "true"),
        max_spend_inputs: None,
        reuse_notes_ms: None,
        mints: None,
        priority_fee_lamports: env::var("ZOLANA_E2E_PRIORITY_FEE")
            .ok()
            .map(|fee| fee.parse().expect("priority fee in lamports")),
    }
}

/// An application's transport: a blocking HTTP client, answering on its own
/// thread as the application's event loop does. The Solana RPC client calls
/// the transport inside its own async runtime, where a blocking client on the
/// same thread would panic. Proof requests to [`REPLAYING_PROVER`] get the
/// fixture proof.
fn transport() -> Transport {
    transport_traced(None)
}

fn transport_traced(calls: Option<Arc<Mutex<Vec<String>>>>) -> Transport {
    let http = reqwest::blocking::Client::builder()
        .timeout(None)
        .build()
        .expect("HTTP client");
    Transport::new(move |request| {
        if let Some(calls) = &calls {
            if let Ok(body) = serde_json::from_slice::<serde_json::Value>(&request.body) {
                if let Some(method) = body["method"].as_str() {
                    calls.lock().unwrap().push(method.to_string());
                }
            }
        }
        let http = http.clone();
        let outcome = match std::thread::spawn(move || send(&http, request))
            .join()
            .expect("transport thread")
        {
            Ok(response) => TransportOutcome {
                response: Some(response),
                failure: None,
            },
            Err(failure) => TransportOutcome {
                response: None,
                failure: Some(failure),
            },
        };
        Box::pin(async move { outcome })
    })
}

/// `error` and its causes: a timeout and a refused connection read the same
/// without them.
fn describe(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        message.push_str(": ");
        message.push_str(&inner.to_string());
        cause = inner.source();
    }
    message
}

fn send(
    http: &reqwest::blocking::Client,
    request: TransportRequest,
) -> Result<TransportResponse, TransportFailure> {
    if request.url.starts_with(REPLAYING_PROVER) {
        return Ok(TransportResponse {
            status: 200,
            headers: Default::default(),
            body: include_bytes!("fixtures/prove-response-2x2.json").to_vec(),
        });
    }
    let failed = |error: reqwest::Error, status| TransportFailure {
        message: describe(&error.without_url()),
        status,
    };
    let mut outgoing = http
        .request(
            reqwest::Method::from_bytes(request.method.as_bytes()).expect("HTTP method"),
            &request.url,
        )
        .body(request.body);
    for (name, value) in request.headers {
        outgoing = outgoing.header(name, value);
    }
    if let (Ok(base), Ok(token)) = (
        env::var("ZOLANA_E2E_PROVER_URL"),
        env::var("ZOLANA_E2E_PROVER_AUTH"),
    ) {
        if request
            .url
            .starts_with(&format!("{}/", base.trim_end_matches('/')))
        {
            outgoing = outgoing.header("x-sf-auth", token);
        }
    }
    if let Some(timeout) = request.timeout_ms {
        outgoing = outgoing.timeout(Duration::from_millis(timeout.into()));
    }
    let response = outgoing.send().map_err(|error| failed(error, None))?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
        .collect();
    Ok(TransportResponse {
        status,
        headers,
        body: response
            .bytes()
            .map_err(|error| failed(error, Some(status)))?
            .to_vec(),
    })
}

fn open(signer: &Keypair) -> Wallet {
    open_with(signer, config())
}

fn open_with(signer: &Keypair, config: WalletConfig) -> Wallet {
    let pubkey = signer.pubkey().to_string();
    let signature = signer.sign_message(&derivation_message(pubkey.clone()).unwrap());
    Wallet::open(config, pubkey, signature.as_ref().to_vec(), transport()).expect("open wallet")
}

/// Read-only recovery check for an old successful shielded transaction.
/// RPC providers differ in how long they retain recent statuses; unit tests
/// cover the cache miss independently of the provider's retention.
#[test]
#[ignore = "needs ZOLANA_E2E_HISTORICAL_SIGNATURE and a live RPC/indexer"]
fn recovers_a_historical_transaction() {
    let signature = required("ZOLANA_E2E_HISTORICAL_SIGNATURE").parse().unwrap();
    let rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    let recent = rpc.client().get_signature_statuses(&[signature]).unwrap();
    let history = rpc
        .client()
        .get_signature_statuses_with_history(&[signature])
        .unwrap();
    let status = history.value[0].as_ref().expect("historical status");
    assert!(status.err.is_none());
    assert!(status.satisfies_commitment(solana_commitment_config::CommitmentConfig::confirmed()));

    // An intentionally past height must not override evidence of success.
    let wallet = open(&account("ZOLANA_E2E_SENDER_SEED"));
    wallet
        .wait_for_transaction(signature.to_string(), Some(0))
        .unwrap();
    println!(
        "Recovered historical transaction {signature} at slot {}; recent lookup present: {}",
        status.slot,
        recent.value[0].is_some()
    );
}

/// Whether the message's transact or merge instruction carries the prover's
/// attestation; `None` without such an instruction.
fn attested(message: &[u8]) -> Option<bool> {
    let VersionedMessage::V1(message) = wincode::deserialize_exact(message).expect("message")
    else {
        panic!("expected a v1 message");
    };
    message.instructions.iter().find_map(|instruction| {
        let program = message.account_keys[usize::from(instruction.program_id_index)];
        let (tag, data) = instruction.data.split_first()?;
        if program.to_bytes() != PROGRAM_ID_PUBKEY.to_bytes() {
            return None;
        }
        match *tag {
            tag::TRANSACT => TransactIxData::deserialize(data)
                .ok()
                .map(|data| data.attestation.is_some()),
            tag::MERGE_TRANSACT => MergeTransactIxData::deserialize(data)
                .ok()
                .map(|data| data.attestation.is_some()),
            _ => None,
        }
    })
}

/// Sign as `signers`, which must be the required signers in order.
fn submit(wallet: &Wallet, signers: &[&Keypair], pending: PreparedTransaction) -> String {
    let expected: Vec<String> = signers.iter().map(|s| s.pubkey().to_string()).collect();
    assert_eq!(pending.signers(), expected);
    let signatures = signers
        .iter()
        .map(|s| s.sign_message(&pending.message()).as_ref().to_vec())
        .collect();
    let operation = pending.operation();
    println!("{operation:?}");
    if env::var("ZOLANA_E2E_ATTESTED").is_ok_and(|v| v == "true")
        && matches!(operation, Operation::Spend { .. } | Operation::Merge { .. })
    {
        assert_eq!(attested(&pending.message()), Some(true));
    }
    let signature = wallet.submit(&pending, signatures).expect("submit");
    if matches!(
        operation,
        Operation::Deposit { .. } | Operation::Spend { .. } | Operation::Merge { .. }
    ) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let address = spr_keypair::ShieldedAddress::from_str(&wallet.shielded_address()).unwrap();
        let owner = address.solana_address().unwrap();
        let cold = Wallet::open_with_keys(
            config(),
            owner.to_string(),
            wallet.export_keys(),
            transport_traced(Some(Arc::clone(&calls))),
        )
        .unwrap();
        let lookup = cold
            .transaction(signature.clone())
            .expect("cold signature lookup");
        // Published padding names a participant. Without change of the
        // sender's own, an exact-balance send tags its dummy with the
        // recipient, which a signature alone cannot authenticate as padding:
        // that lookup is incomplete, and the prepared spend's openings
        // resolve it.
        let outputs = pending.outputs();
        let own_key = address.signing_pubkey.as_bytes().to_vec();
        let padded = outputs
            .iter()
            .any(|output| output.owner_signing_key.is_none() && !output.compact)
            && !outputs
                .iter()
                .any(|output| output.owner_signing_key.as_ref() == Some(&own_key));
        let expected_status = if padded {
            TransactionLookupStatus::Incomplete
        } else {
            TransactionLookupStatus::Ready
        };
        assert_eq!(lookup.status, expected_status, "lookup after {operation:?}");
        assert_eq!(lookup.entries.is_empty(), padded);
        let lookup = if padded {
            let lookup = cold
                .transaction_with_prepared(signature.clone(), &pending)
                .expect("cold lookup with the prepared openings");
            assert_eq!(
                lookup.status,
                TransactionLookupStatus::Ready,
                "prepared lookup after {operation:?}"
            );
            lookup
        } else {
            lookup
        };
        let confirmed = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"))
            .client()
            .send::<EncodedConfirmedTransactionWithStatusMeta>(
                RpcRequest::GetTransaction,
                serde_json::json!([signature, {
                    "encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1
                }]),
            )
            .expect("independent confirmed metadata");
        assert_eq!(lookup.block_time, confirmed.block_time);
        assert!(
            lookup.block_time.is_some(),
            "fresh transactions have a block time"
        );
        assert_eq!(lookup.fee, confirmed.transaction.meta.map(|meta| meta.fee),);
        assert!(lookup.fee.is_some());
        assert!(lookup
            .entries
            .iter()
            .all(|entry| entry.block_time == lookup.block_time));
        let mut actual_outputs: Vec<_> = lookup
            .outputs
            .iter()
            .map(|output| {
                (
                    output.mint.clone(),
                    output.recipient.clone(),
                    output.amount,
                    output.is_public,
                )
            })
            .collect();
        let mut expected_outputs = Vec::new();
        if let Operation::Spend { mint, outputs, .. } = &operation {
            for output in outputs {
                let (recipient, amount, is_public) = match output {
                    Output::Private { recipient, amount } if recipient != &owner.to_string() => {
                        (recipient.clone(), *amount, false)
                    }
                    Output::Private { .. } => continue,
                    Output::Public { recipient, amount } => {
                        let recipient = mint.as_ref().map_or_else(
                            || recipient.clone(),
                            |mint| {
                                pda::associated_token_address_with_program(
                                    &recipient.parse().unwrap(),
                                    &mint.parse().unwrap(),
                                    &Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
                                )
                                .to_string()
                            },
                        );
                        (recipient, *amount, true)
                    }
                };
                expected_outputs.push((mint.clone(), recipient, amount, is_public));
            }
        }
        actual_outputs.sort();
        expected_outputs.sort();
        assert_eq!(
            actual_outputs, expected_outputs,
            "every outgoing payment survives lookup"
        );
        assert!(
            calls.lock().unwrap().iter().all(|method| ![
                "getShieldedTransactionsByTags",
                "getShieldedTransactionsByNullifiers",
                "getEncryptedUtxosByTags",
            ]
            .contains(&method.as_str())),
            "a lookup must not scan history"
        );
        let expected = cold
            .activity()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.signature == signature)
            .collect::<Vec<_>>();
        assert_eq!(
            lookup.entries, expected,
            "signature lookup agrees with history"
        );
        if matches!(operation, Operation::Spend { .. }) {
            let overview = cold.overview().expect("overview after spend");
            let expected = overview
                .activity
                .into_iter()
                .filter(|entry| entry.signature == signature)
                .collect::<Vec<_>>();
            assert_eq!(
                lookup.entries, expected,
                "overview carries the same timestamps and recipients"
            );
        }
        println!(
            "cold lookup {signature} returned {} rows, {} outputs, time {:?}, fee {:?} without history pages",
            lookup.entries.len(), lookup.outputs.len(), lookup.block_time, lookup.fee,
        );
    }
    signature
}

/// The private SOL balance, read from the indexer now.
fn private_sol(wallet: &Wallet) -> u64 {
    wallet.private_balance(None).unwrap()
}

/// The newest history entry is the transaction `signature`, moving `amount`
/// SOL as `kind`.
fn newest(wallet: &Wallet, signature: &str, kind: ActivityKind, amount: u64) {
    newest_of(wallet, signature, kind, None, amount);
}

/// As [`newest`], of `mint` (`None` for SOL).
fn newest_of(
    wallet: &Wallet,
    signature: &str,
    kind: ActivityKind,
    mint: Option<&str>,
    amount: u64,
) {
    let activity = wallet.activity().unwrap();
    let entry = activity.first().expect("an activity entry");
    assert_eq!(
        (
            entry.signature.as_str(),
            entry.kind,
            entry.mint.as_deref(),
            entry.amount
        ),
        (signature, kind, mint, amount)
    );
}

fn private(recipient: &Keypair, amount: u64) -> Output {
    Output::Private {
        recipient: recipient.pubkey().to_string(),
        amount,
    }
}

fn public(recipient: &Keypair, amount: u64) -> Output {
    Output::Public {
        recipient: recipient.pubkey().to_string(),
        amount,
    }
}

/// A private transfer of `amount` to `recipient`.
fn private_transfer(wallet: &mut Wallet, recipient: &Keypair, amount: u64) -> PreparedTransaction {
    wallet
        .prepare_spend(vec![private(recipient, amount)], None, None, None)
        .expect("prove transfer")
}

fn register(wallet: &Wallet, signer: &Keypair) {
    if let Some(pending) = wallet
        .prepare_registration(None, None)
        .expect("prepare registration")
    {
        submit(wallet, &[signer], pending);
    }
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered
    );
}

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn register_deposit_transfer_and_receive() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    // The sender pays the deposits and fees, the recipient registration and
    // the withdrawal fee.
    for (signer, needed) in [(&sender, DEPOSIT + SPLIT + FEES), (&recipient, FEES)] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < needed {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }

    let mut sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    // Reused accounts may already hold private balances from earlier runs.
    let sender_before = private_sol(&sender_wallet);
    let recipient_before = private_sol(&recipient_wallet);

    let pending = sender_wallet.prepare_deposit(None, DEPOSIT, None).unwrap();
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(private_sol(&sender_wallet), sender_before + DEPOSIT);
    newest(&sender_wallet, &deposit, ActivityKind::Deposit, DEPOSIT);

    // A second session of the sender, opened before the transfer spends its
    // notes from the keys the first one exported: the same account on another
    // device.
    let mut stale = Wallet::open_with_keys(
        config(),
        sender.pubkey().to_string(),
        sender_wallet.export_keys(),
        transport(),
    )
    .expect("open from saved keys");
    assert_eq!(stale.shielded_address(), sender_wallet.shielded_address());

    let started = std::time::Instant::now();
    let pending = private_transfer(&mut sender_wallet, &recipient, TRANSFER);
    println!("built and proved in {:?}", started.elapsed());
    // A slow approval: the same proof under a new blockhash.
    let refreshed = (0..40)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let refreshed = sender_wallet.refresh(&pending).expect("refresh");
            (refreshed.message() != pending.message()).then_some(refreshed)
        })
        .expect("a new blockhash");
    assert!(refreshed.last_valid_block_height() >= pending.last_valid_block_height());
    assert_eq!(refreshed.signers(), pending.signers());
    assert_eq!(refreshed.operation(), pending.operation());
    let transfer = submit(&sender_wallet, &[&sender], refreshed);

    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER
    );
    assert_eq!(private_sol(&recipient_wallet), recipient_before + TRANSFER);
    newest(&sender_wallet, &transfer, ActivityKind::Sent, TRANSFER);
    // After a restart the signature alone is enough to wait for one that
    // landed.
    recipient_wallet
        .wait_for_transaction(transfer.clone(), None)
        .expect("wait for a landed transaction");
    newest(
        &recipient_wallet,
        &transfer,
        ActivityKind::Received,
        TRANSFER,
    );

    // The other session must not pick a note the transfer already spent.
    // A withdrawal to the sender's public account and the application's fee
    // to the recipient's wallet, in one proof. The recipient pays the
    // network fee, so the sender receives the full amount.
    let public_before = rpc.get_balance(sender.pubkey()).unwrap();
    let recipient_before = private_sol(&recipient_wallet);
    let outputs = vec![
        public(&sender, WITHDRAWAL),
        private(&recipient, WITHDRAWAL_FEE),
    ];
    let pending = stale
        .prepare_spend(
            outputs.clone(),
            None,
            Some(recipient.pubkey().to_string()),
            None,
        )
        .expect("another session still builds a spendable withdrawal");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: None,
            outputs,
            created_token_accounts: Vec::new(),
        }
    );
    let withdrawal = submit(&stale, &[&recipient, &sender], pending);
    assert_eq!(
        rpc.get_balance(sender.pubkey()).unwrap(),
        public_before + WITHDRAWAL
    );
    assert_eq!(
        private_sol(&recipient_wallet),
        recipient_before + WITHDRAWAL_FEE
    );
    // A spend with a note for another wallet reads as sent, for the whole
    // total.
    newest(
        &stale,
        &withdrawal,
        ActivityKind::Sent,
        WITHDRAWAL + WITHDRAWAL_FEE,
    );
    assert_eq!(
        stale.private_balance(None).unwrap(),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE
    );

    // Two transfers prepared before either is sent take different notes, so
    // both land: the first reserves the notes it spends.
    let pending = sender_wallet.prepare_deposit(None, SPLIT, None).unwrap();
    submit(&sender_wallet, &[&sender], pending);
    let recipient_before = private_sol(&recipient_wallet);
    let first = private_transfer(&mut sender_wallet, &recipient, SPLIT);
    let second = private_transfer(&mut sender_wallet, &recipient, SPLIT);
    submit(&sender_wallet, &[&sender], first);
    submit(&sender_wallet, &[&sender], second);
    assert_eq!(private_sol(&recipient_wallet), recipient_before + 2 * SPLIT);
    assert_eq!(
        private_sol(&sender_wallet),
        sender_before + DEPOSIT - TRANSFER - WITHDRAWAL - WITHDRAWAL_FEE - SPLIT
    );

    // A proof the pinned verifying key rejects fails the spend before a
    // message is built: here a real proof of another transaction.
    let pubkey = sender.pubkey().to_string();
    let signature = sender.sign_message(&derivation_message(pubkey.clone()).unwrap());
    let replaying = WalletConfig {
        prover_url: REPLAYING_PROVER.to_string(),
        prover_tee_network: None,
        ..config()
    };
    let error = Wallet::open(replaying, pubkey, signature.as_ref().to_vec(), transport())
        .expect("open wallet")
        .prepare_spend(vec![private(&recipient, SPLIT)], None, None, None)
        .err();
    assert_eq!(error, Some(WalletError::ProofInvalid));
}

const TOKEN_DEPOSIT: u64 = 5_000_000;
const TOKEN_TRANSFER: u64 = 2_000_000;
const TOKEN_WITHDRAWAL: u64 = 1_000_000;
/// The application's fee on the token withdrawal: a private output to the
/// sender's wallet, as to a registered collector.
const TOKEN_FEE: u64 = 100_000;
/// Tokens sent publicly to an account without a token account, which the
/// spend creates.
const TOKEN_PUBLIC_SEND: u64 = 500_000;
/// The rent of an SPL Token account, which the fee payer of a spend that
/// creates one pays.
const TOKEN_ACCOUNT_RENT: u64 = 2_039_280;

fn send_instructions(
    rpc: &SolanaRpc,
    payer: &Keypair,
    signers: &[&dyn Signer],
    instructions: &[Instruction],
) {
    rpc.create_and_send_transaction(
        instructions,
        Address::new_from_array(payer.pubkey().to_bytes()),
        signers,
        ComputeBudgetConfig::for_instruction_count(instructions.len()),
    )
    .expect("send");
}

/// `ZOLANA_E2E_MINT`, an SPL Token mint `authority` mints, or a new one the
/// shielded pool has not registered yet: its first deposit registers it.
fn test_mint(rpc: &SolanaRpc, authority: &Keypair) -> Pubkey {
    if let Ok(mint) = env::var("ZOLANA_E2E_MINT") {
        return mint.parse().expect("ZOLANA_E2E_MINT is a base58 key");
    }
    let token_program = Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let mint = Keypair::new();
    let rent = rpc
        .get_minimum_balance_for_rent_exemption(SPL_TOKEN_MINT_ACCOUNT_LEN)
        .unwrap();
    // SystemInstruction::CreateAccount: tag, lamports, space, owner.
    let mut create = vec![0u8; 4];
    create.extend_from_slice(&rent.to_le_bytes());
    create.extend_from_slice(&(SPL_TOKEN_MINT_ACCOUNT_LEN as u64).to_le_bytes());
    create.extend_from_slice(&token_program.to_bytes());
    // InitializeMint2: six decimals, `authority` mints, no freeze authority.
    let mut initialize = vec![SPL_TOKEN_INITIALIZE_MINT2_DISCRIMINATOR, 6];
    initialize.extend_from_slice(&authority.pubkey().to_bytes());
    initialize.push(0);
    send_instructions(
        rpc,
        authority,
        &[authority, &mint],
        &[
            Instruction {
                program_id: Pubkey::default(),
                accounts: vec![
                    AccountMeta::new(authority.pubkey(), true),
                    AccountMeta::new(mint.pubkey(), true),
                ],
                data: create,
            },
            Instruction {
                program_id: token_program,
                accounts: vec![AccountMeta::new(mint.pubkey(), false)],
                data: initialize,
            },
        ],
    );
    println!("test mint {}, reuse it with ZOLANA_E2E_MINT", mint.pubkey());
    mint.pubkey()
}

/// `owner`'s associated token account of `mint`, created by `payer` if it
/// is missing.
fn token_account(rpc: &SolanaRpc, payer: &Keypair, owner: Pubkey, mint: Pubkey) -> Pubkey {
    let create = CreateAssociatedTokenAccount {
        payer: payer.pubkey(),
        owner,
        mint,
        token_program: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
    };
    let address = create.address();
    send_instructions(rpc, payer, &[payer], &[create.instruction()]);
    address
}

fn mint_to(rpc: &SolanaRpc, authority: &Keypair, mint: Pubkey, account: Pubkey, amount: u64) {
    let mut data = vec![SPL_TOKEN_MINT_TO_DISCRIMINATOR];
    data.extend_from_slice(&amount.to_le_bytes());
    send_instructions(
        rpc,
        authority,
        &[authority],
        &[Instruction {
            program_id: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(mint, false),
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(authority.pubkey(), true),
            ],
            data,
        }],
    );
}

/// The amount a token account holds: bytes 64..72 of its data.
fn public_tokens(rpc: &SolanaRpc, account: Pubkey) -> u64 {
    let data = rpc
        .get_account(Address::new_from_array(account.to_bytes()))
        .unwrap()
        .expect("token account")
        .data;
    u64::from_le_bytes(data[64..72].try_into().unwrap())
}

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn deposits_transfers_and_withdraws_an_spl_token() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    for (signer, needed) in [(&sender, FEES + TOKEN_ACCOUNT_RENT), (&recipient, FEES)] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < needed {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }
    let mint = test_mint(&rpc, &sender);
    // A mint the pool has not registered yet, a new one or the demo token on
    // a fresh pool, is registered by its first deposit.
    let new_mint = rpc
        .get_account(pda::spl_asset_registry(&mint))
        .unwrap()
        .is_none();
    let sender_tokens = token_account(&rpc, &sender, sender.pubkey(), mint);
    mint_to(&rpc, &sender, mint, sender_tokens, TOKEN_DEPOSIT);
    let recipient_tokens = token_account(&rpc, &sender, recipient.pubkey(), mint);

    let with_mint = || WalletConfig {
        mints: Some(vec![MintConfig {
            mint: mint.to_string(),
            token_program: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID).to_string(),
        }]),
        ..config()
    };
    let mut sender_wallet = open_with(&sender, with_mint());
    let mut recipient_wallet = open_with(&recipient, with_mint());
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    let name = mint.to_string();
    let private_tokens = |wallet: &Wallet| wallet.private_balance(Some(name.clone())).unwrap();
    let sender_before = private_tokens(&sender_wallet);
    let recipient_before = private_tokens(&recipient_wallet);

    let pending = sender_wallet
        .prepare_deposit(Some(name.clone()), TOKEN_DEPOSIT, None)
        .unwrap();
    assert_eq!(
        pending.operation(),
        Operation::Deposit {
            mint: Some(name.clone()),
            amount: TOKEN_DEPOSIT,
            creates_spl_interface: new_mint,
        }
    );
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT
    );
    newest_of(
        &sender_wallet,
        &deposit,
        ActivityKind::Deposit,
        Some(&name),
        TOKEN_DEPOSIT,
    );

    let pending = sender_wallet
        .prepare_spend(
            vec![private(&recipient, TOKEN_TRANSFER)],
            Some(name.clone()),
            None,
            None,
        )
        .expect("prove a token transfer");
    let transfer = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER
    );
    assert_eq!(
        private_tokens(&recipient_wallet),
        recipient_before + TOKEN_TRANSFER
    );
    newest_of(
        &recipient_wallet,
        &transfer,
        ActivityKind::Received,
        Some(&name),
        TOKEN_TRANSFER,
    );
    // A wallet given no mints learns the token from the notes it reads.
    let discovered = open_with(&recipient, config())
        .balances()
        .unwrap()
        .into_iter()
        .find(|balance| balance.mint.as_deref() == Some(name.as_str()))
        .expect("the received token is discovered");
    assert_eq!(discovered.amount, recipient_before + TOKEN_TRANSFER);

    // Tokens to the recipient's own token account and the application's fee
    // to the sender's wallet, in one proof.
    let public_before = public_tokens(&rpc, recipient_tokens);
    let pending = recipient_wallet
        .prepare_spend(
            vec![
                public(&recipient, TOKEN_WITHDRAWAL),
                private(&sender, TOKEN_FEE),
            ],
            Some(name.clone()),
            None,
            None,
        )
        .expect("prove a token withdrawal");
    let withdrawal = submit(&recipient_wallet, &[&recipient], pending);
    assert_eq!(
        public_tokens(&rpc, recipient_tokens),
        public_before + TOKEN_WITHDRAWAL
    );
    assert_eq!(
        private_tokens(&recipient_wallet),
        recipient_before + TOKEN_TRANSFER - TOKEN_WITHDRAWAL - TOKEN_FEE
    );
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE
    );
    newest_of(
        &recipient_wallet,
        &withdrawal,
        ActivityKind::Sent,
        Some(&name),
        TOKEN_WITHDRAWAL + TOKEN_FEE,
    );
    // Tokens to an account that has never held this mint: the spend creates
    // its token account, the sender paying the rent.
    let stranger = Keypair::new();
    let outputs = vec![public(&stranger, TOKEN_PUBLIC_SEND)];
    let pending = sender_wallet
        .prepare_spend(outputs.clone(), Some(name.clone()), None, None)
        .expect("prove a public token send to an account without a token account");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: Some(name.clone()),
            outputs,
            created_token_accounts: vec![stranger.pubkey().to_string()],
        }
    );
    submit(&sender_wallet, &[&sender], pending);
    let stranger_tokens = pda::associated_token_address_with_program(
        &stranger.pubkey(),
        &mint,
        &Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
    );
    assert_eq!(public_tokens(&rpc, stranger_tokens), TOKEN_PUBLIC_SEND);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE - TOKEN_PUBLIC_SEND
    );

    // The SOL balance is not touched by token flows.
    assert!(sender_wallet
        .balances()
        .unwrap()
        .iter()
        .any(|balance| balance.mint.as_deref() == Some(name.as_str())));
}

/// Two private outputs in one proof, as an application pays a recipient and
/// its own fee collector: here both go to the recipient, which is registered.
#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn pays_two_recipients_in_one_transfer() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    if private_sol(&sender_wallet) < SPLIT * 3 {
        let pending = sender_wallet.prepare_deposit(None, DEPOSIT, None).unwrap();
        submit(&sender_wallet, &[&sender], pending);
    }
    let sender_before = private_sol(&sender_wallet);
    let recipient_before = private_sol(&recipient_wallet);

    let outputs = vec![private(&recipient, SPLIT), private(&recipient, SPLIT / 4)];
    let pending = sender_wallet
        .prepare_spend(outputs.clone(), None, None, None)
        .expect("prove a transfer with two outputs");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: None,
            outputs,
            created_token_accounts: Vec::new(),
        }
    );
    let transfer = submit(&sender_wallet, &[&sender], pending);

    assert_eq!(
        private_sol(&sender_wallet),
        sender_before - SPLIT - SPLIT / 4
    );
    assert_eq!(
        private_sol(&recipient_wallet),
        recipient_before + SPLIT + SPLIT / 4
    );
    newest(
        &sender_wallet,
        &transfer,
        ActivityKind::Sent,
        SPLIT + SPLIT / 4,
    );
}

/// A merge needs no signature of its owner: the sender pays alone.
#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn merges_notes() {
    let owner = account("ZOLANA_E2E_RECIPIENT_SEED");
    let payer = account("ZOLANA_E2E_SENDER_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    for signer in [&owner, &payer] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < FEES + 2 * SPLIT {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }
    let mut wallet = open(&owner);
    register(&wallet, &owner);
    if let Some(pending) = wallet.prepare_merging(true, None).expect("prepare merging") {
        submit(&wallet, &[&owner], pending);
    }
    assert!(wallet.merging_enabled().unwrap());
    assert_eq!(
        wallet
            .prepare_merging(true, None)
            .unwrap()
            .map(|p| p.operation()),
        None
    );
    // Notes to merge on a fresh account too.
    for _ in 0..2 {
        let pending = wallet.prepare_deposit(None, SPLIT, None).unwrap();
        submit(&wallet, &[&owner], pending);
    }
    let before = private_sol(&wallet);
    let started = std::time::Instant::now();
    let pending = wallet
        .prepare_merge(None, Some(8), Some(payer.pubkey().to_string()), None)
        .expect("prepare merge");
    println!("merge proved in {:?}", started.elapsed());
    let Operation::Merge {
        mint: None,
        amount: merged,
    } = pending.operation()
    else {
        panic!("a SOL merge: {:?}", pending.operation());
    };
    let signature = submit(&wallet, &[&payer], pending);
    assert_eq!(private_sol(&wallet), before);
    newest(&wallet, &signature, ActivityKind::SelfTransfer, merged);
}

/// The example backend: sponsored cache merges, then the user's payment.
#[test]
#[ignore = "needs funded devnet demo accounts, indexer, TEE and example backend"]
fn sponsored_cache_rounds_restore_and_pay() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use spr_wallet::CacheTarget;
    let backend = required("ZOLANA_E2E_BACKEND_URL");
    let token = required("ZOLANA_E2E_PROVER_AUTH");
    let http = reqwest::blocking::Client::new();
    let owner = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut wallet = open(&owner);
    register(&wallet, &owner);
    let receiver = open(&recipient);
    register(&receiver, &recipient);
    if let Some(pending) = wallet.prepare_merging(true, None).unwrap() {
        submit(&wallet, &[&owner], pending);
    }
    let mut mints = vec![None];
    if let Ok(mint) = env::var("ZOLANA_E2E_MINT") {
        mints.push(Some(mint));
    }
    for mint in mints {
        for _ in 0..4 {
            let pending = wallet.prepare_deposit(mint.clone(), SPLIT, None).unwrap();
            submit(&wallet, &[&owner], pending);
        }
        let plan: Vec<_> = wallet
            .spendable_notes()
            .unwrap()
            .into_iter()
            .filter(|note| note.mint == mint && note.tree_id == 0 && note.mergeable)
            .take(4)
            .collect();
        assert_eq!(plan.len(), 4);
        let run: serde_json::Value = http
            .post(format!("{backend}/runs"))
            .header("x-sf-auth", &token)
            .json(&json!({"owner":owner.pubkey().to_string(),"treeId":0,"slots":2}))
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .unwrap();
        let target: CacheTarget = serde_json::from_value(run["target"].clone()).unwrap();
        let id = run["id"].as_str().unwrap();
        let mut snapshots = Vec::new();
        for slot in 0..2 {
            let target = CacheTarget {
                slot,
                ..target.clone()
            };
            let pending = wallet
                .prepare_cached_merge(
                    target,
                    None,
                    None,
                    Some(5_000),
                    Some(
                        plan[usize::from(slot) * 2..usize::from(slot) * 2 + 2]
                            .iter()
                            .map(|note| note.id.clone())
                            .collect(),
                    ),
                )
                .expect("prepare cached merge through authenticated TEE proxy");
            assert_eq!(pending.signers(), vec![pending.fee_payer()]);
            assert_eq!(pending.priority_fee_lamports(), 5_000);
            let snapshot = wallet.export_prepared_transaction(&pending).unwrap();
            let body = json!({"slot":slot,"message":STANDARD.encode(pending.message())});
            let relay = || {
                http.post(format!("{backend}/runs/{id}/merges"))
                    .header("x-sf-auth", &token)
                    .json(&body)
                    .send()
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json::<serde_json::Value>()
                    .unwrap()
            };
            let submitted = relay();
            assert_eq!(
                submitted["signature"],
                relay()["signature"],
                "relayer retries preserve signed bytes"
            );
            let output = pending.cached_output().unwrap();
            assert_eq!(
                output.amount(),
                plan[usize::from(slot) * 2..usize::from(slot) * 2 + 2]
                    .iter()
                    .map(|note| note.amount)
                    .sum::<u64>()
            );
            for attempt in 0..60 {
                match wallet.verify_cached_outputs(vec![output.clone()]) {
                    Ok(()) => break,
                    Err(error) if attempt == 59 => {
                        panic!("cache commitment not ready: {error:?}; relay response: {submitted}")
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(500)),
                }
            }
            snapshots.push(snapshot);
            // Reopen between rounds too: restore original-input and predicted
            // output reservations before discovering the next round's inputs.
            drop(wallet);
            wallet = open(&owner);
            for snapshot in &snapshots {
                wallet
                    .restore_prepared_transaction(snapshot.clone())
                    .unwrap();
            }
            if slot == 0 {
                // A smaller arrival and a fresh scan must not alter round two.
                let pending = wallet.prepare_deposit(mint.clone(), 1, None).unwrap();
                submit(&wallet, &[&owner], pending);
                let available = wallet.spendable_notes().unwrap();
                assert!(plan[2..]
                    .iter()
                    .all(|planned| available.iter().any(|note| note.id == planned.id)));
            }
        }
        drop(wallet);
        wallet = open(&owner);
        let restored: Vec<_> = snapshots
            .into_iter()
            .map(|snapshot| wallet.restore_prepared_transaction(snapshot).unwrap())
            .collect();
        let cached: Vec<_> = restored
            .iter()
            .map(|pending| pending.cached_output().unwrap())
            .collect();
        let total: u64 = cached.iter().map(|output| output.amount()).sum();
        let amount = total / 2;
        let outputs = vec![
            Output::Private {
                recipient: recipient.pubkey().to_string(),
                amount,
            },
            Output::Public {
                recipient: owner.pubkey().to_string(),
                amount: total - amount,
            },
        ];
        let payment = wallet
            .prepare_cached_spend(outputs, cached, mint.clone(), None, Some(5_000))
            .expect("cached send and withdrawal");
        assert_eq!(payment.signers(), vec![owner.pubkey().to_string()]);
        assert!(!payment.outputs().is_empty());
        let saved = wallet.export_prepared_transaction(&payment).unwrap();
        drop(wallet);
        wallet = open(&owner);
        let payment = wallet.restore_prepared_transaction(saved).unwrap();
        let before = wallet.private_balance(mint.clone()).unwrap();
        let receiver_before = receiver.private_balance(mint.clone()).unwrap();
        let signature = wallet
            .submit(
                &payment,
                vec![owner.sign_message(&payment.message()).as_ref().to_vec()],
            )
            .expect("submit exact-cache-balance payment");
        // A signature alone cannot authenticate recipient-tagged padding.
        let lookup = wallet.transaction(signature.clone()).unwrap();
        assert_eq!(lookup.status, TransactionLookupStatus::Incomplete);
        assert!(lookup.entries.is_empty());
        let lookup = wallet
            .transaction_with_prepared(signature.clone(), &payment)
            .unwrap();
        assert_eq!(lookup.status, TransactionLookupStatus::Ready);
        assert_eq!(lookup.entries.len(), 1);
        assert_eq!(lookup.entries[0].signature, signature);
        assert_eq!(lookup.entries[0].kind, ActivityKind::Sent);
        assert_eq!(lookup.entries[0].mint, mint);
        assert_eq!(lookup.entries[0].amount, total);
        assert_eq!(
            wallet.private_balance(mint.clone()).unwrap(),
            before - total
        );
        assert_eq!(
            receiver.private_balance(mint.clone()).unwrap(),
            receiver_before + amount
        );
        newest_of(
            &wallet,
            &signature,
            ActivityKind::Sent,
            mint.as_deref(),
            total,
        );
        println!(
            "cached send + withdrawal confirmed for {}: {signature}",
            mint.as_deref().unwrap_or("SOL")
        );
    }
}

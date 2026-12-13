//! What the flows share: the accounts, the transport and the checks every
//! submitted transaction goes through.

use std::{
    env,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_rpc_client_api::request::RpcRequest;
use solana_signer::Signer;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::SolanaRpc;
use spr_interface::{
    instruction::{tag, MergeTransactIxData, TransactIxData},
    pda, PROGRAM_ID_PUBKEY, SPL_TOKEN_PROGRAM_ID,
};
use spr_wallet::{
    derivation_message, ActivityEntry, ActivityKind, Operation, Payment, PreparedTransaction,
    ProverTeeNetwork, RegistrationStatus, TransactionLookupStatus, Transport, TransportFailure,
    TransportRequest, TransportResponse, Wallet, WalletConfig,
};

pub const FUNDING: u64 = 1_000_000_000;
pub const DEPOSIT: u64 = 50_000_000;
pub const TRANSFER: u64 = 20_000_000;
pub const WITHDRAWAL: u64 = 10_000_000;
/// The application's fee on the withdrawal: a private output to the
/// recipient, as to a registered collector.
pub const WITHDRAWAL_FEE: u64 = 500_000;
/// Each of two transfers prepared together, and the deposit that makes sure
/// the sender has a second UTXO for them.
pub const SPLIT: u64 = 1_000_000;
pub const FEES: u64 = 20_000_000;
/// A prover the test's transport answers itself, with a real proof of another
/// transaction. A loopback host, so the wallet sends it plaintext.
pub const REPLAYING_PROVER: &str = "http://replaying-prover.localhost";

pub fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

pub fn account(seed_var: &str) -> Keypair {
    let Ok(seed) = env::var(seed_var) else {
        return Keypair::new();
    };
    let bytes: Vec<u8> = (0..seed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seed[i..i + 2], 16).expect("hex seed"))
        .collect();
    Keypair::new_from_array(bytes.try_into().expect("32-byte seed"))
}

pub fn config() -> WalletConfig {
    WalletConfig {
        rpc_url: required("ZOLANA_E2E_RPC_URL"),
        indexer_url: required("ZOLANA_E2E_INDEXER_URL"),
        prover_url: required("ZOLANA_E2E_PROVER_URL"),
        prover_tee_network: env::var("ZOLANA_E2E_TEE_NETWORK").ok().map(|network| {
            match network.as_str() {
                "mainnet" => ProverTeeNetwork::Mainnet,
                "devnet" => ProverTeeNetwork::Devnet,
                _ => panic!("ZOLANA_E2E_TEE_NETWORK must be mainnet or devnet"),
            }
        }),
        prover_sync_only: env::var("ZOLANA_E2E_SYNC_ONLY").ok().map(|v| v == "true"),
        max_spend_inputs: None,
        reuse_utxos_ms: None,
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
pub fn transport() -> Transport {
    transport_traced(None)
}

pub fn transport_traced(calls: Option<Arc<Mutex<Vec<String>>>>) -> Transport {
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
        let answer = std::thread::spawn(move || send(&http, request))
            .join()
            .expect("transport thread");
        Box::pin(async move { answer })
    })
}

/// `error` and its causes: a timeout and a refused connection read the same
/// without them.
pub fn describe(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        message.push_str(": ");
        message.push_str(&inner.to_string());
        cause = inner.source();
    }
    message
}

pub fn send(
    http: &reqwest::blocking::Client,
    request: TransportRequest,
) -> Result<TransportResponse, TransportFailure> {
    // Without its wire v2 policy file the client asks over wire v1.
    if attested_proofs() == Some(false) && request.url.contains("/tee-policy/v2/") {
        return Ok(TransportResponse {
            status: 404,
            headers: Default::default(),
            body: Vec::new(),
        });
    }
    if request.url.starts_with(REPLAYING_PROVER) {
        return Ok(TransportResponse {
            status: 200,
            headers: Default::default(),
            body: include_bytes!("../fixtures/prove-response-2x2.json").to_vec(),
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
    let response = outgoing
        .timeout(Duration::from_millis(request.timeout_ms.into()))
        .send()
        .map_err(|error| failed(error, None))?;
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

pub fn open(signer: &Keypair) -> Wallet {
    open_with(signer, config())
}

pub fn open_with(signer: &Keypair, config: WalletConfig) -> Wallet {
    let pubkey = signer.pubkey().to_string();
    let signature = signer.sign_message(&derivation_message(pubkey.clone()).unwrap());
    Wallet::open(config, pubkey, signature.as_ref().to_vec(), transport()).expect("open wallet")
}

/// What `ZOLANA_E2E_ATTESTED` says of every proof, when set.
fn attested_proofs() -> Option<bool> {
    env::var("ZOLANA_E2E_ATTESTED").ok().map(|v| v == "true")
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

/// Sign as `signers`, which must be the required signers in order, send, and
/// check what a cold wallet reads of the transaction.
pub fn submit(wallet: &Wallet, signers: &[&Keypair], pending: PreparedTransaction) -> String {
    let expected: Vec<String> = signers.iter().map(|s| s.pubkey().to_string()).collect();
    assert_eq!(pending.signers(), expected);
    let signatures = signers
        .iter()
        .map(|s| s.sign_message(&pending.message()).as_ref().to_vec())
        .collect();
    let operation = pending.operation();
    println!("{operation:?}");
    let proved = matches!(operation, Operation::Spend { .. } | Operation::Merge { .. });
    if let (true, Some(expected)) = (proved, attested_proofs()) {
        assert_eq!(attested(&pending.message()), Some(expected));
    }
    let signature = wallet.submit(&pending, signatures).expect("submit");
    if proved || matches!(operation, Operation::Deposit { .. }) {
        check_lookup(wallet, &pending, &signature);
    }
    signature
}

/// A wallet opened from `wallet`'s keys alone reads `signature` without a
/// history scan, and reads what the chain, activity and overview say of it.
fn check_lookup(wallet: &Wallet, pending: &PreparedTransaction, signature: &str) {
    let operation = pending.operation();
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
        .transaction(signature.to_string(), Vec::new())
        .expect("cold signature lookup");
    // Published padding names a participant. Without change of the sender's
    // own, an exact-balance send tags its dummy with the recipient, which a
    // signature alone cannot authenticate as padding: that lookup is
    // incomplete, and the prepared spend's openings resolve it.
    let openings = pending.output_openings();
    let own_key = address.signing_pubkey.as_bytes().to_vec();
    let padded = openings
        .iter()
        .any(|opening| opening.owner_signing_key.is_none() && !opening.compact)
        && !openings
            .iter()
            .any(|opening| opening.owner_signing_key.as_ref() == Some(&own_key));
    let expected_status = if padded {
        TransactionLookupStatus::Incomplete
    } else {
        TransactionLookupStatus::Ready
    };
    assert_eq!(lookup.status, expected_status, "lookup after {operation:?}");
    assert_eq!(lookup.entries.is_empty(), padded);
    let lookup = if padded {
        let lookup = cold
            .transaction(signature.to_string(), openings)
            .expect("cold lookup with the prepared openings");
        assert_eq!(
            lookup.status,
            TransactionLookupStatus::Ready,
            "lookup with openings after {operation:?}"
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
    assert_eq!(lookup.fee, confirmed.transaction.meta.map(|meta| meta.fee));
    assert!(lookup.fee.is_some());
    assert!(lookup
        .entries
        .iter()
        .all(|entry| entry.block_time == lookup.block_time));
    let mut paid: Vec<_> = lookup
        .payments
        .iter()
        .map(|payment| {
            (
                payment.mint.clone(),
                payment.recipient.clone(),
                payment.amount,
                payment.is_public,
            )
        })
        .collect();
    let mut expected_paid = Vec::new();
    if let Operation::Spend { mint, payments, .. } = &operation {
        for payment in payments {
            let (recipient, amount, is_public) = match payment {
                Payment::Private { recipient, amount } if recipient != &owner.to_string() => {
                    (recipient.clone(), *amount, false)
                }
                Payment::Private { .. } => continue,
                Payment::Public { recipient, amount } => {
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
            expected_paid.push((mint.clone(), recipient, amount, is_public));
        }
    }
    paid.sort();
    expected_paid.sort();
    assert_eq!(
        paid, expected_paid,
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
    let of_signature = |entries: Vec<ActivityEntry>| -> Vec<ActivityEntry> {
        entries
            .into_iter()
            .filter(|entry| entry.signature == signature)
            .collect()
    };
    assert_eq!(
        lookup.entries,
        of_signature(cold.activity().unwrap()),
        "signature lookup agrees with history"
    );
    if matches!(operation, Operation::Spend { .. }) {
        let overview = cold.overview().expect("overview after spend");
        assert_eq!(
            lookup.entries,
            of_signature(overview.activity),
            "overview carries the same timestamps and recipients"
        );
    }
    println!(
        "cold lookup {signature} returned {} rows, {} payments, time {:?}, fee {:?} without history pages",
        lookup.entries.len(),
        lookup.payments.len(),
        lookup.block_time,
        lookup.fee,
    );
}

/// The private SOL balance, read from the indexer now.
pub fn private_sol(wallet: &Wallet) -> u64 {
    wallet.private_balance(None).unwrap()
}

/// The newest history entry is the transaction `signature`, moving `amount`
/// SOL as `kind`.
pub fn newest(wallet: &Wallet, signature: &str, kind: ActivityKind, amount: u64) {
    newest_of(wallet, signature, kind, None, amount);
}

/// As [`newest`], of `mint` (`None` for SOL).
pub fn newest_of(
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

pub fn private(recipient: &Keypair, amount: u64) -> Payment {
    Payment::Private {
        recipient: recipient.pubkey().to_string(),
        amount,
    }
}

pub fn public(recipient: &Keypair, amount: u64) -> Payment {
    Payment::Public {
        recipient: recipient.pubkey().to_string(),
        amount,
    }
}

/// A private transfer of `amount` to `recipient`.
pub fn private_transfer(
    wallet: &mut Wallet,
    recipient: &Keypair,
    amount: u64,
) -> PreparedTransaction {
    wallet
        .prepare_spend(vec![private(recipient, amount)], None, None, None)
        .expect("prove transfer")
}

pub fn register(wallet: &Wallet, signer: &Keypair) {
    if let Some(pending) = wallet
        .prepare_registration(false, None, None)
        .expect("prepare registration")
    {
        submit(wallet, &[signer], pending);
    }
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered
    );
}

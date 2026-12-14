use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use futures::{executor::block_on, future};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_api::{ApiError, BlockingHttpClient, HttpRequest};
use spr_client::{
    prover::{Delivery, ExpectedProvingKey, ProveRequest},
    Prover,
};

use super::{fake, ok, refused, unsigned};
use crate::{
    derivation_message,
    transport::{
        clients::{transport_deadline, Sender},
        within, ProverTeeNetwork, ProverWire, Transport, TransportFailure, TransportRequest,
        TransportResponse,
    },
    Operation, PreparedTransaction, Wallet, WalletConfig, WalletError,
};

#[test]
fn a_request_is_waited_for_until_its_bound_and_no_longer() {
    // One that answers is its answer, long before the bound.
    let started = Instant::now();
    let answered = block_on(within(Duration::from_secs(30), async { 7 }));
    assert_eq!(answered, Some(7));
    assert!(started.elapsed() < Duration::from_secs(5));

    // One that never does ends at the bound, and is dropped there.
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let held = Dropped(Arc::clone(&dropped));
    let never = async move {
        let _held = held;
        future::pending::<()>().await;
    };
    let started = Instant::now();
    let unanswered = block_on(within(Duration::from_millis(50), never));
    assert_eq!(unanswered, None);
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(dropped.load(Ordering::Relaxed));
}

const RPC_URL: &str = "https://rpc.example/?api-key=secret";
const INDEXER_URL: &str = "https://indexer.example/v1/spr?api-key=secret";

fn open(signer: &Keypair, transport: Transport) -> Wallet {
    let config = WalletConfig {
        rpc_url: RPC_URL.to_string(),
        indexer_url: INDEXER_URL.to_string(),
        prover_url: "http://localhost:1".to_string(),
        prover_tee_network: None,
        prover_wire: None,
        prover_sync_only: None,
        max_spend_inputs: None,
        reuse_utxos_ms: None,
        mints: None,
        priority_fee_lamports: None,
    };
    let pubkey = signer.pubkey().to_string();
    let signature = signer.sign_message(&derivation_message(pubkey.clone()).unwrap());
    Wallet::open(config, pubkey, signature.as_ref().to_vec(), transport).unwrap()
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}

fn json_content_type() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

#[test]
fn sends_rpc_and_indexer_requests_through_the_transport() {
    // An empty page of every indexer method the wallet reads.
    let (transport, requests) = fake(|request| {
        ok(
            if request.url == RPC_URL && json(&request.body)["method"] == "getSlot" {
                r#"{"jsonrpc":"2.0","id":0,"result":1}"#
            } else if request.url == RPC_URL {
                r#"{"jsonrpc":"2.0","id":0,"result":{"context":{"slot":1},"value":null}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":"test-account","result":{"context":{"blockTime":0,"slot":1},"data":[],"paginationToken":null}}"#
            },
        )
    });
    let wallet = open(&Keypair::new(), transport);

    assert_eq!(
        wallet.registration_status(),
        Ok(crate::RegistrationStatus::NotRegistered)
    );
    let rpc = requests.lock().unwrap().pop().unwrap();
    assert_eq!((rpc.method.as_str(), rpc.url.as_str()), ("POST", RPC_URL));
    assert_eq!(rpc.headers, json_content_type());
    assert_eq!((rpc.max_response_bytes, rpc.timeout_ms), (None, 29_000));
    assert_eq!(json(&rpc.body)["method"], "getAccountInfo");

    assert_eq!(wallet.private_balance(None), Ok(0));
    let mut indexer = std::mem::take(&mut *requests.lock().unwrap());
    let slot = indexer.remove(0);
    assert_eq!(
        (slot.url.as_str(), json(&slot.body)["method"].as_str()),
        (RPC_URL, Some("getSlot"))
    );
    assert!(!indexer.is_empty());
    for request in indexer {
        let method = json(&request.body)["method"].as_str().unwrap().to_string();
        assert_eq!(request.method, "POST");
        assert_eq!(
            request.url,
            format!("https://indexer.example/v1/spr/{method}?api-key=secret")
        );
        assert_eq!(request.headers, json_content_type());
    }
}

#[test]
fn sends_the_sdk_request_as_it_is() {
    let (transport, requests) = fake(|_| {
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::from([
                ("x-tee-encrypted".to_string(), "1".to_string()),
                ("bad header".to_string(), "dropped".to_string()),
            ]),
            body: b"{}".to_vec(),
        })
    });
    let request = HttpRequest::post_json("https://indexer.example/m", b"{}".to_vec())
        .with_header(
            "x-request".parse().unwrap(),
            reqwest::header::HeaderValue::from_static("1"),
        )
        .with_timeout(Duration::from_millis(2500));
    let response = Sender::once(&transport).send(request).unwrap();
    assert_eq!(
        (response.status.as_u16(), response.body.as_slice()),
        (200, &b"{}"[..])
    );
    // The response headers reach the SDK, without any that are not HTTP.
    assert_eq!(response.headers.len(), 1);
    assert_eq!(response.headers["x-tee-encrypted"], "1");
    let sent = requests.lock().unwrap().pop().unwrap();
    assert_eq!(
        (sent.method.as_str(), sent.url.as_str()),
        ("POST", "https://indexer.example/m")
    );
    let mut headers = json_content_type();
    headers.insert("x-request".into(), "1".into());
    assert_eq!(sent.headers, headers);
    assert_eq!(sent.body, b"{}");
    // A second inside the SDK's bound, so the transport reports first.
    assert_eq!((sent.max_response_bytes, sent.timeout_ms), (None, 1500));
    assert_eq!(
        transport_deadline(Duration::from_secs(600)),
        Duration::from_secs(599)
    );
    assert_eq!(
        transport_deadline(Duration::from_millis(1200)),
        Duration::from_millis(600)
    );
}

#[test]
fn a_failure_after_the_status_is_a_lost_response() {
    let send = |status| {
        let (transport, _) = fake(move |_| {
            Err(TransportFailure {
                message: "connection reset".to_string(),
                status,
            })
        });
        Sender::once(&transport).send(HttpRequest::get("https://prover.example/status"))
    };
    assert!(matches!(
        send(Some(200)),
        Err(ApiError::ResponseLost(error))
            if error.to_string() == "transport failed after status 200: connection reset"
    ));
    assert!(matches!(
        send(None),
        Err(ApiError::HttpClient(error))
            if error.to_string() == "transport failed: connection reset"
    ));
}

/// A read the transport fails is sent once more; the send of a transaction
/// is not.
#[test]
fn a_read_the_transport_fails_is_sent_once_more() {
    let method = |request: &TransportRequest| {
        let method = json(&request.body)["method"].as_str().unwrap().to_string();
        (request.url.clone(), method)
    };
    // Every request fails the first time it is made.
    let failed = Mutex::new(HashSet::new());
    let (transport, requests) = fake(move |request| {
        let (url, method) = method(request);
        if failed.lock().unwrap().insert((url.clone(), method.clone())) {
            return refused("connection reset".to_string());
        }
        ok(if url != RPC_URL {
            r#"{"jsonrpc":"2.0","id":"test-account","result":{"context":{"blockTime":0,"slot":1},"data":[],"paginationToken":null}}"#
        } else if method == "getSlot" {
            r#"{"jsonrpc":"2.0","id":0,"result":1}"#
        } else {
            r#"{"jsonrpc":"2.0","id":0,"result":{"context":{"slot":1},"value":null}}"#
        })
    });
    let wallet = open(&Keypair::new(), transport);
    assert_eq!(
        wallet.registration_status(),
        Ok(crate::RegistrationStatus::NotRegistered)
    );
    assert_eq!(wallet.private_balance(None), Ok(0));
    let mut sent = HashMap::new();
    for request in requests.lock().unwrap().iter() {
        *sent.entry(method(request)).or_insert(0) += 1;
    }
    assert!(sent.len() > 2 && sent.values().all(|times| *times == 2));

    let signer = Keypair::new();
    let (transport, requests) = fake(|request| {
        if json(&request.body)["method"] == "sendTransaction" {
            return refused("connection reset".to_string());
        }
        ok(
            r#"{"jsonrpc":"2.0","id":0,"result":{"context":{"slot":5},"value":[{"slot":5,"confirmations":null,"err":null,"status":{"Ok":null},"confirmationStatus":"finalized"}]}}"#,
        )
    });
    let wallet = open(&signer, transport);
    let pending = PreparedTransaction {
        operation: Operation::Registration,
        ..unsigned(&signer)
    };
    let signature = signer.sign_message(&pending.message()).as_ref().to_vec();
    wallet
        .submit(&pending, vec![signature])
        .expect("found by the lookup");
    let sends = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| json(&request.body)["method"] == "sendTransaction")
        .count();
    assert_eq!(sends, 1);
}

/// The second attempt has what is left of the bound, and there is none
/// after a failure late in the bound or once a response began.
#[test]
fn a_read_is_sent_again_only_early_in_its_bound_and_before_a_response() {
    let read = |wait: Duration, status| {
        let (transport, requests) = fake(move |_| {
            std::thread::sleep(wait);
            Err(TransportFailure {
                message: "connection reset".to_string(),
                status,
            })
        });
        let request = TransportRequest {
            method: "POST".to_string(),
            url: RPC_URL.to_string(),
            headers: HashMap::new(),
            body: Vec::new(),
            max_response_bytes: None,
            timeout_ms: 400,
        };
        assert!(block_on(transport.send_read(request)).is_err());
        let bounds: Vec<u32> = requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.timeout_ms)
            .collect();
        bounds
    };
    let early = read(Duration::from_millis(20), None);
    assert_eq!((early.len(), early[0]), (2, 400));
    assert!((200..=380).contains(&early[1]), "{early:?}");
    assert_eq!(read(Duration::from_millis(250), None), [400]);
    assert_eq!(read(Duration::ZERO, Some(502)), [400]);
}

#[test]
fn transport_failures_surface_without_secrets() {
    // The package hands over the exception message, which can name the URL.
    let (transport, _) = fake(|request| {
        refused(format!(
            "SocketException: connection refused ({})",
            request.url
        ))
    });
    let wallet = open(&Keypair::new(), transport);
    for error in [
        wallet.registration_status().unwrap_err(),
        wallet.private_balance(None).unwrap_err(),
    ] {
        let WalletError::Client { message: error } = error else {
            panic!("{error:?}");
        };
        assert!(
            error.contains("transport failed: SocketException"),
            "{error}"
        );
        assert!(error.contains("api-key=redacted"), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }

    let (transport, _) = fake(|_| {
        Ok(TransportResponse {
            status: 401,
            headers: Default::default(),
            body: b"unauthorized".to_vec(),
        })
    });
    let wallet = open(&Keypair::new(), transport);
    for error in [
        wallet.registration_status().unwrap_err(),
        wallet.private_balance(None).unwrap_err(),
    ] {
        let WalletError::Client { message: error } = error else {
            panic!("{error:?}");
        };
        assert!(error.contains("401"), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }
}

struct Merge;
impl ProveRequest for Merge {
    fn body(&self) -> Result<zeroize::Zeroizing<String>, spr_client::ClientError> {
        Ok("{}".to_owned().into())
    }
    fn proving_key(&self) -> Result<ExpectedProvingKey, spr_client::ClientError> {
        Ok(ExpectedProvingKey {
            name: "merge_8_1.key".into(),
            sha256: [0; 32],
        })
    }
    fn delivery(&self) -> Delivery {
        Delivery::InResponse
    }
}

#[test]
fn a_network_downloads_its_signed_policy_without_the_provers_credentials() {
    for (network, name) in [
        (ProverTeeNetwork::Mainnet, "mainnet"),
        (ProverTeeNetwork::Devnet, "devnet"),
    ] {
        let (transport, requests) = fake(|_| {
            Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: include_bytes!("../../tests/fixtures/tee-policy.json").to_vec(),
            })
        });
        let prover = transport
            .prover(
                "https://proxy.example/v1/spr?api-key=secret".into(),
                Some(network),
                ProverWire::V2,
                false,
            )
            .unwrap();
        assert!(prover.has_tee());
        // An unsigned policy fails before attestation or a proof request.
        assert!(prover.prove(&Merge).is_err());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(
            requests[0].url,
            format!("https://d3gbdb0egjwcw9.cloudfront.net/tee-policy/v2/{name}.json")
        );
        assert!(requests[0].body.is_empty());
    }
}

#[test]
fn only_a_loopback_prover_goes_without_a_policy() {
    let (transport, requests) = fake(|_| panic!("a missing policy sent HTTP"));
    for url in [
        "https://devnet.helius-rpc.com/v1/spr?api-key=secret",
        "https://proxy.example/zolana",
        "http://prover.example",
    ] {
        assert!(matches!(
            transport.prover(url.into(), None, ProverWire::V2, false),
            Err(WalletError::ProverPolicyMissing)
        ));
    }
    let local = transport
        .prover(
            "http://localhost:1234/v1/spr".into(),
            None,
            ProverWire::V2,
            false,
        )
        .unwrap();
    assert!(!local.has_tee());
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn a_queued_proof_is_not_polled_in_sync_only_mode() {
    for status in [200, 202] {
        let (transport, requests) = fake(move |_| {
            Ok(TransportResponse {
                status,
                headers: HashMap::new(),
                body: br#"{"jobId":"queued"}"#.to_vec(),
            })
        });
        let prover = transport
            .prover(
                "http://localhost:1234/v1/spr".into(),
                None,
                ProverWire::V2,
                true,
            )
            .unwrap();
        assert!(prover.prove(&Merge).is_err());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert!(requests[0].url.ends_with("/v1/spr/prove/merge_8_1"));
    }
}

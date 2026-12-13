//! The application's HTTP client, the wallet's only network path. Solana RPC
//! and indexer calls and proof requests all go through it; the wallet opens
//! no connection of its own.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

use futures::{channel::oneshot, future};

use reqwest::{
    header::{HeaderMap, RETRY_AFTER},
    StatusCode,
};
use reqwest_middleware::{ClientBuilder, Middleware, Next};
use solana_commitment_config::CommitmentConfig;
use solana_rpc_client::{
    http_sender::HttpSender,
    rpc_client::{RpcClient, RpcClientConfig},
};
use spr_api::{ApiError, BlockingHttpClient, BlockingSprApi, HttpRequest, HttpResponse};
use spr_client::{
    prover::tee::{SignedTeePolicy, TeeNetwork},
    ProverClient, SolanaRpc, SprIndexer,
};

use crate::error::{invalid, WalletError};

/// The network whose signed prover policy, and SDK-pinned signers, apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverTeeNetwork {
    Mainnet,
    Devnet,
}

/// One HTTP request of the wallet.
pub struct TransportRequest {
    /// `POST` for Solana RPC and indexer calls and proof requests, `GET` for
    /// the prover's policy and attestation and the status of a queued proof.
    pub method: String,
    pub url: String,
    /// The content type of a `POST` and the prover client's own headers on a
    /// proof request; nothing else.
    pub headers: HashMap<String, String>,
    /// Empty for a `GET`. A proof request's body is the transaction's
    /// witness, the wallet's nullifier secret included, encrypted to the
    /// attested prover unless the prover is loopback.
    pub body: Vec<u8>,
    /// The most bytes the response body may hold, when the caller bounds it.
    /// A transport stops reading and fails past it; the wallet refuses a
    /// longer body either way.
    pub max_response_bytes: Option<u32>,
    /// The bound on the request, in milliseconds: 599 s for a proof request,
    /// 29 s for any other. The wallet fails the request a second after it,
    /// whatever the transport does; stop it at the bound all the same.
    pub timeout_ms: u32,
}

/// The server's response, whatever its status.
pub struct TransportResponse {
    pub status: u16,
    /// The response's headers as they arrived. A prover inside a TEE says in
    /// them that its body is encrypted; a TEE call fails without them.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// What the application's transport answered: the server's response, or the
/// failure that left none.
pub struct TransportOutcome {
    pub response: Option<TransportResponse>,
    pub failure: Option<TransportFailure>,
}

/// Why the application's transport has no response.
#[derive(Debug)]
pub struct TransportFailure {
    pub message: String,
    /// The response's status, when it arrived and its body could not be read.
    /// The server got the request and may have acted on it, so the wallet does
    /// not send it again: a prover would prove the spend twice.
    pub status: Option<u16>,
}

/// The application's answer to one request, on whatever executor it runs.
pub type TransportFuture = Pin<Box<dyn Future<Output = TransportOutcome> + Send>>;

/// Sends the wallet's requests through the application.
#[derive(Clone)]
pub struct Transport {
    callback: Arc<dyn Fn(TransportRequest) -> TransportFuture + Send + Sync>,
}

impl Transport {
    /// `send` answers a request with the server's response, or with a failure
    /// when there is none. The wallet waits for it, so it must not call the
    /// wallet.
    pub fn new(send: impl Fn(TransportRequest) -> TransportFuture + Send + Sync + 'static) -> Self {
        Self {
            callback: Arc::new(send),
        }
    }

    /// The application's answer, or a failure once the request's bound and
    /// [`MARGIN`] have passed without one.
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportFailed> {
        let limit = Duration::from_millis(request.timeout_ms.into()) + MARGIN;
        let failed = |message| TransportFailure {
            message,
            status: None,
        };
        let outcome = within(limit, (self.callback)(request))
            .await
            .ok_or_else(|| failed(format!("no response within {} s", limit.as_secs())))
            .map_err(TransportFailed)?;
        outcome.response.ok_or_else(|| {
            TransportFailed(outcome.failure.unwrap_or_else(|| failed(String::new())))
        })
    }

    /// Blocks until the application answers. The wallet's methods run on a
    /// worker thread and the application answers on its own event loop, so
    /// waiting here never holds up the answer.
    pub(crate) fn send_blocking(
        &self,
        request: TransportRequest,
    ) -> Result<TransportResponse, TransportFailed> {
        futures::executor::block_on(self.send(request))
    }

    /// The Solana RPC client of `url`: solana-rpc-client's own sender, whose
    /// requests this transport answers, so its JSON-RPC parsing, error data
    /// and retries stay.
    pub(crate) fn solana_rpc(&self, url: String) -> Result<SolanaRpc, WalletError> {
        // The middleware stack needs a base client. The sender below answers
        // every request itself, so the base never sends.
        let base = reqwest::Client::builder()
            .build()
            .map_err(|failure| invalid(&failure.to_string()))?;
        let client = ClientBuilder::new(base).with(Sender(self.clone())).build();
        Ok(SolanaRpc::with_client(RpcClient::new_sender(
            HttpSender::new_with_client_with_middleware(url, client),
            RpcClientConfig::with_commitment(CommitmentConfig::confirmed()),
        )))
    }

    /// The indexer client of `url`, through this transport.
    pub(crate) fn indexer(&self, url: &str) -> SprIndexer {
        SprIndexer::with_api(BlockingSprApi::with_client(url, Sender(self.clone())))
    }

    /// The SDK's prover client of the prover at `url`, through this
    /// transport. It attests the prover against the signed policy of
    /// `network`; only a loopback prover may go without one.
    pub(crate) fn prover(
        &self,
        url: String,
        network: Option<ProverTeeNetwork>,
        sync_only: bool,
    ) -> Result<ProverClient, WalletError> {
        let client = ProverClient::with_client(
            url,
            ProverSender {
                sender: Sender(self.clone()),
                sync_only,
            },
        );
        match network {
            Some(network) => Ok(client.with_tee(SignedTeePolicy::for_network(network.into()))),
            None if client.has_tee() => Err(WalletError::ProverPolicyMissing),
            None => Ok(client),
        }
    }
}

impl From<ProverTeeNetwork> for TeeNetwork {
    fn from(network: ProverTeeNetwork) -> Self {
        match network {
            ProverTeeNetwork::Mainnet => Self::Mainnet,
            ProverTeeNetwork::Devnet => Self::Devnet,
        }
    }
}

/// The bound of a request the SDK gives none: a Solana RPC request, as the
/// SDK bounds an indexer read.
const RPC_TIMEOUT: Duration = Duration::from_secs(29);

/// How long past its bound a request is waited for, so a transport that
/// keeps the bound can still say what it got.
const MARGIN: Duration = Duration::from_secs(1);

/// `request`, or `None` when it has not ended within `limit` or no thread
/// could keep the time. It is dropped then, which tells the application's
/// transport to stop.
///
/// The limit is a thread's wait, not a timer of an async runtime: the future
/// runs wherever its caller polls it, which for the indexer and the prover is
/// no runtime at all. The thread ends with the request.
async fn within<T>(limit: Duration, request: impl Future<Output = T>) -> Option<T> {
    let (ended, wait) = mpsc::channel::<()>();
    let (expire, expired) = oneshot::channel::<()>();
    thread::Builder::new()
        .name("spr-wallet-timeout".into())
        .spawn(move || {
            if wait.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = expire.send(());
            }
        })
        .ok()?;
    // Not `pin!`: it expands to `super let`, which the Flutter bridge's parser refuses.
    futures::pin_mut!(request);
    let answer = match future::select(request, expired).await {
        future::Either::Left((answer, _)) => Some(answer),
        future::Either::Right(_) => None,
    };
    // Wakes the timer, which has nothing left to time.
    drop(ended);
    answer
}

/// The application's transport failed without a response.
#[derive(Debug)]
pub(crate) struct TransportFailed(TransportFailure);

impl fmt::Display for TransportFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let TransportFailure { message, status } = &self.0;
        match status {
            Some(status) => write!(
                formatter,
                "transport failed after status {status}: {message}"
            ),
            None => write!(formatter, "transport failed: {message}"),
        }
    }
}

impl std::error::Error for TransportFailed {}

/// The HTTP client the SDK's clients call: each request becomes a
/// [`TransportRequest`] with its headers as they are.
struct Sender(Transport);

fn header_map(headers: &HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.to_string(), value)
        })
        .collect()
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

/// How long a transport waits for an SDK request in all. The SDK gives up at
/// `timeout` and counts the request as unanswered, which it sends again; the
/// transport stops a second earlier, so it can still say whether the status
/// arrived ([`ApiError::ResponseLost`], which the SDK does not resend).
fn transport_deadline(timeout: Duration) -> Duration {
    timeout.saturating_sub(MARGIN).max(timeout / 2)
}

impl fmt::Debug for Sender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Sender")
    }
}

#[async_trait::async_trait]
impl Middleware for Sender {
    async fn handle(
        &self,
        request: reqwest::Request,
        _: &mut http::Extensions,
        _: Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        let headers = header_map(request.headers());
        let body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .unwrap_or_default()
            .to_vec();
        let response = self
            .0
            .send(TransportRequest {
                method: request.method().to_string(),
                url: request.url().to_string(),
                headers,
                body,
                max_response_bytes: None,
                timeout_ms: millis(RPC_TIMEOUT),
            })
            .await
            .map_err(reqwest_middleware::Error::middleware)?;
        // No URL on the response: solana-rpc-client prints it in its errors.
        let mut builder = http::Response::builder().status(response.status);
        if let Some(headers) = builder.headers_mut() {
            *headers = response_headers(response.headers);
            // Without it a 429 is retried after half a second, not the server's wait.
            headers.remove(RETRY_AFTER);
        }
        let response = builder
            .body(response.body)
            .map_err(reqwest_middleware::Error::middleware)?;
        Ok(response.into())
    }
}

/// A failure after the status arrived is [`ApiError::ResponseLost`], which the
/// prover client does not retry; any other is [`ApiError::HttpClient`].
impl BlockingHttpClient for Sender {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let HttpRequest {
            method,
            url,
            headers,
            mut body,
            timeout,
            body_limit,
        } = request;
        let request = TransportRequest {
            method: method.to_string(),
            url,
            headers: header_map(&headers),
            // Moved, not copied: the application takes it.
            body: std::mem::take(&mut *body),
            max_response_bytes: body_limit.map(|limit| u32::try_from(limit).unwrap_or(u32::MAX)),
            timeout_ms: millis(timeout.map_or(RPC_TIMEOUT, transport_deadline)),
        };
        let response = self.0.send_blocking(request).map_err(|error| {
            if error.0.status.is_some() {
                ApiError::ResponseLost(Box::new(error))
            } else {
                ApiError::HttpClient(Box::new(error))
            }
        })?;
        let status = StatusCode::from_u16(response.status)
            .map_err(|error| ApiError::HttpClient(Box::new(error)))?;
        Ok(HttpResponse {
            status,
            headers: response_headers(response.headers),
            body: response.body,
        })
    }
}

/// The headers a transport returned, without any that are not valid HTTP.
fn response_headers(headers: HashMap<String, String>) -> HeaderMap {
    headers
        .into_iter()
        .filter_map(|(name, value)| {
            Some((
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).ok()?,
                reqwest::header::HeaderValue::from_str(&value).ok()?,
            ))
        })
        .collect()
}

/// Refuse queue fallback before it can reach the application's HTTP stack.
/// This also catches a jobId returned with HTTP 200 after TEE decryption.
#[derive(Debug)]
struct ProverSender {
    sender: Sender,
    sync_only: bool,
}

impl BlockingHttpClient for ProverSender {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        if self.sync_only
            && (request.headers.contains_key("x-async")
                || (request.method == http::Method::GET
                    && request
                        .url
                        .split('?')
                        .next()
                        .unwrap_or("")
                        .ends_with("/status")))
        {
            // A local refusal must be an HTTP client error: upstream retries
            // transport failures during polling. No request reaches the app.
            // For TEE calls the absent encrypted response also fails closed.
            return Ok(HttpResponse {
                status: StatusCode::BAD_REQUEST,
                headers: HeaderMap::new(),
                body: b"synchronous-only prover: queue/status polling refused".to_vec(),
            });
        }
        self.sender.send(request)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        time::Instant,
    };

    use futures::executor::block_on;
    use solana_keypair::Keypair;
    use solana_signer::Signer;

    use super::*;
    use crate::{derivation_message, Wallet, WalletConfig};

    pub(crate) type Requests = Arc<Mutex<Vec<TransportRequest>>>;

    /// A transport that answers each request with `answer`, a response or a
    /// failure, and records it.
    pub(crate) fn fake(
        answer: impl Fn(&TransportRequest) -> Result<TransportResponse, TransportFailure>
            + Send
            + Sync
            + 'static,
    ) -> (Transport, Requests) {
        let requests = Requests::default();
        let recorded = requests.clone();
        let transport = Transport::new(move |request| {
            let (response, failure) = match answer(&request) {
                Ok(response) => (Some(response), None),
                Err(failure) => (None, Some(failure)),
            };
            recorded.lock().unwrap().push(request);
            Box::pin(async move { TransportOutcome { response, failure } })
        });
        (transport, requests)
    }

    /// A transport with no network: every request fails as a refused
    /// connection does, naming the URL as the application's exception would.
    pub(crate) fn unreachable() -> Transport {
        fake(|request| refused(format!("connection refused ({})", request.url))).0
    }

    /// A failure before any response.
    pub(crate) fn refused(message: String) -> Result<TransportResponse, TransportFailure> {
        Err(TransportFailure {
            message,
            status: None,
        })
    }

    pub(crate) fn ok(body: &str) -> Result<TransportResponse, TransportFailure> {
        Ok(TransportResponse {
            status: 200,
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
        })
    }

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
        let response = Sender(transport).send(request).unwrap();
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
            Sender(transport).send(HttpRequest::get("https://prover.example/status"))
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
}

#[cfg(test)]
mod prover_tests {
    use spr_client::{
        prover::{Delivery, ExpectedProvingKey, ProveRequest},
        Prover,
    };

    use super::*;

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
            let (transport, requests) = tests::fake(|_| {
                Ok(TransportResponse {
                    status: 200,
                    headers: HashMap::new(),
                    body: include_bytes!("../tests/fixtures/tee-policy.json").to_vec(),
                })
            });
            let prover = transport
                .prover(
                    "https://proxy.example/v1/spr?api-key=secret".into(),
                    Some(network),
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
        let (transport, requests) = tests::fake(|_| panic!("a missing policy sent HTTP"));
        for url in [
            "https://devnet.helius-rpc.com/v1/spr?api-key=secret",
            "https://proxy.example/zolana",
            "http://prover.example",
        ] {
            assert!(matches!(
                transport.prover(url.into(), None, false),
                Err(WalletError::ProverPolicyMissing)
            ));
        }
        let local = transport
            .prover("http://localhost:1234/v1/spr".into(), None, false)
            .unwrap();
        assert!(!local.has_tee());
        assert!(requests.lock().unwrap().is_empty());
    }

    #[test]
    fn a_queued_proof_is_not_polled_in_sync_only_mode() {
        for status in [200, 202] {
            let (transport, requests) = tests::fake(move |_| {
                Ok(TransportResponse {
                    status,
                    headers: HashMap::new(),
                    body: br#"{"jobId":"queued"}"#.to_vec(),
                })
            });
            let prover = transport
                .prover("http://localhost:1234/v1/spr".into(), None, true)
                .unwrap();
            assert!(prover.prove(&Merge).is_err());
            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method, "POST");
            assert!(requests[0].url.ends_with("/v1/spr/prove/merge_8_1"));
        }
    }
}

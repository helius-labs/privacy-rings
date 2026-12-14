//! The SDK's Solana RPC, indexer and prover clients, sending through the
//! application's transport.

use std::{collections::HashMap, fmt, time::Duration};

use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER},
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
    prover::tee::{SignedTeePolicy, TeeNetwork, WireVersion},
    ProverClient, SolanaRpc, SprIndexer,
};

use super::{ProverTeeNetwork, ProverWire, Transport, TransportRequest, MARGIN};
use crate::error::{invalid, WalletError};

impl Transport {
    /// The Solana RPC client of `url`: solana-rpc-client's own sender, whose
    /// requests this transport answers, so its JSON-RPC parsing, error data
    /// and retries stay.
    pub(crate) fn solana_rpc(&self, url: String) -> Result<SolanaRpc, WalletError> {
        // The middleware stack needs a base client. The sender below answers
        // every request itself, so the base never sends.
        let base = reqwest::Client::builder()
            .build()
            .map_err(|failure| invalid(&failure.to_string()))?;
        let client = ClientBuilder::new(base)
            .with(Sender::of_reads(self))
            .build();
        Ok(SolanaRpc::with_client(RpcClient::new_sender(
            HttpSender::new_with_client_with_middleware(url, client),
            RpcClientConfig::with_commitment(CommitmentConfig::confirmed()),
        )))
    }

    /// The indexer client of `url`, through this transport.
    pub(crate) fn indexer(&self, url: &str) -> SprIndexer {
        SprIndexer::with_api(BlockingSprApi::with_client(url, Sender::of_reads(self)))
    }

    /// The SDK's prover client of the prover at `url`, through this
    /// transport. It attests the prover against the signed policy of
    /// `network` for `wire`; only a loopback prover may go without one.
    pub(crate) fn prover(
        &self,
        url: String,
        network: Option<ProverTeeNetwork>,
        wire: ProverWire,
        sync_only: bool,
    ) -> Result<ProverClient, WalletError> {
        let client = ProverClient::with_client(
            url,
            ProverSender {
                sender: Sender::once(self),
                sync_only,
            },
        );
        match network {
            Some(network) => {
                Ok(client.with_tee(SignedTeePolicy::for_network(network.into()).only(wire.into())))
            }
            None if client.has_tee() => Err(WalletError::ProverPolicyMissing),
            None => Ok(client),
        }
    }
}

impl From<ProverWire> for WireVersion {
    fn from(wire: ProverWire) -> Self {
        match wire {
            ProverWire::V1 => Self::V1,
            ProverWire::V2 => Self::V2,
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

/// How long a transport waits for an SDK request in all. The SDK gives up at
/// `timeout` and counts the request as unanswered, which it sends again; the
/// transport stops a second earlier, so it can still say whether the status
/// arrived ([`ApiError::ResponseLost`], which the SDK does not resend).
pub(crate) fn transport_deadline(timeout: Duration) -> Duration {
    timeout.saturating_sub(MARGIN).max(timeout / 2)
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

/// The HTTP client the SDK's clients call: each request becomes a
/// [`TransportRequest`] with its headers as they are.
pub(crate) struct Sender {
    transport: Transport,
    /// Whether its requests change nothing at the server, so one the
    /// transport fails is sent once more: every indexer call, and every
    /// Solana RPC call but the send of a transaction. The prover client
    /// resends its own.
    reads: bool,
}

impl Sender {
    fn of_reads(transport: &Transport) -> Self {
        Self {
            transport: transport.clone(),
            reads: true,
        }
    }

    pub(crate) fn once(transport: &Transport) -> Self {
        Self {
            transport: transport.clone(),
            reads: false,
        }
    }
}

/// Whether `body` is a JSON-RPC call other than the send of a transaction.
fn is_read(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Call {
        method: String,
    }
    serde_json::from_slice::<Call>(body).is_ok_and(|call| call.method != "sendTransaction")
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
        let headers = request_headers(request.headers());
        let body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .unwrap_or_default()
            .to_vec();
        let read = self.reads && is_read(&body);
        let request = TransportRequest {
            method: request.method().to_string(),
            url: request.url().to_string(),
            headers,
            body,
            max_response_bytes: None,
            timeout_ms: millis(RPC_TIMEOUT),
        };
        let response = if read {
            self.transport.send_read(request).await
        } else {
            self.transport.send(request).await
        }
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
            headers: request_headers(&headers),
            // Moved, not copied: the application takes it.
            body: std::mem::take(&mut *body),
            max_response_bytes: body_limit.map(|limit| u32::try_from(limit).unwrap_or(u32::MAX)),
            timeout_ms: millis(timeout.map_or(RPC_TIMEOUT, transport_deadline)),
        };
        let sent = self.transport.send_blocking(request, self.reads);
        let response = sent.map_err(|failure| {
            if failure.status.is_some() {
                ApiError::ResponseLost(Box::new(failure))
            } else {
                ApiError::HttpClient(Box::new(failure))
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

fn request_headers(headers: &HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            (name.to_string(), value)
        })
        .collect()
}

/// The headers a transport returned, without any that are not valid HTTP.
fn response_headers(headers: HashMap<String, String>) -> HeaderMap {
    headers
        .into_iter()
        .filter_map(|(name, value)| {
            Some((
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(&value).ok()?,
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

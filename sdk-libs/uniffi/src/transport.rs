//! Foreign HTTP transport callback adapted into `SprClient<SolanaRpc>`.

use std::{collections::HashMap, fmt, sync::Arc, time::Duration};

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
use spr_api::{
    ApiError, HttpClient, HttpFuture, HttpRequest, HttpResponse, SprApi, BLOCKING_REQUEST_TIMEOUT,
};
use spr_client::{
    prover::{
        tee::{SignedTeePolicy, TeeNetwork, WireVersion},
        AsyncProverClient,
    },
    ProofDataSource, SolanaRpc, SprClient, SprIndexer,
};

use crate::{
    error::{failed, WalletError},
    types::{ProverTeeNetwork, ProverWire, TransportRequest, TransportResponse, WalletConfig},
};

/// Request bound given to the application's transport for Solana RPC calls.
const RPC_TIMEOUT: Duration = Duration::from_secs(29);
/// Extra grace period before Rust cancels an unresponsive transport callback.
const TIMEOUT_MARGIN: Duration = Duration::from_secs(1);

/// Why the application's transport has no response.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum TransportError {
    /// `status` is `Some` when the response status arrived and the body could
    /// not be read; `None` when no response arrived.
    Failed { reason: String, status: Option<u16> },
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Failed { reason, status } = self;
        match status {
            Some(status) => write!(
                formatter,
                "transport failed after status {status}: {reason}"
            ),
            None => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for TransportError {
    fn from(failure: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            reason: failure.reason,
            status: None,
        }
    }
}

/// Application-implemented HTTP client (`URLSession`, `OkHttp`, etc.).
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait SprTransport: Send + Sync {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError>;
}

/// Build a configured [`SprClient<SolanaRpc>`] sending all HTTP traffic through `app`.
pub(crate) fn build_client(
    config: &WalletConfig,
    app: Arc<dyn SprTransport>,
) -> Result<SprClient<SolanaRpc>, WalletError> {
    let sender = Sender(app);
    let rpc = solana_rpc(config.rpc_url.clone(), sender.clone())?;
    let indexer = SprIndexer::with_api(
        SprApi::with_client(&config.indexer_url, sender.clone())
            .with_request_timeout(BLOCKING_REQUEST_TIMEOUT)
            .into_blocking(),
    );
    let wire = config.prover_wire.unwrap_or(ProverWire::V2);
    let prover = AsyncProverClient::with_client(config.prover_url.clone(), sender);
    let prover = match config.prover_tee_network {
        Some(network) => prover
            .with_tee(SignedTeePolicy::for_network(network.into()).only(wire.into()))
            .into_blocking(),
        None if prover.has_tee() => return Err(WalletError::ProverPolicyMissing),
        None => prover.into_blocking(),
    };
    let mut client =
        SprClient::new(rpc, indexer, prover).with_proof_data_source(ProofDataSource::Client);
    if let Some(fee) = config.priority_fee_lamports {
        client = client.with_priority_fee(fee);
    }
    Ok(client)
}

fn solana_rpc(url: String, sender: Sender) -> Result<SolanaRpc, WalletError> {
    let base = reqwest::Client::builder()
        .build()
        .map_err(|err| failed(err.to_string()))?;
    let client = ClientBuilder::new(base).with(sender).build();
    Ok(SolanaRpc::with_client(RpcClient::new_sender(
        HttpSender::new_with_client_with_middleware(url, client),
        RpcClientConfig::with_commitment(CommitmentConfig::confirmed()),
    )))
}

#[derive(Clone)]
struct Sender(Arc<dyn SprTransport>);

impl fmt::Debug for Sender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SprTransportSender")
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
        let body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .unwrap_or_default()
            .to_vec();
        let req = TransportRequest {
            method: request.method().to_string(),
            url: request.url().to_string(),
            headers: request_headers(request.headers()),
            body,
            max_response_bytes: None,
            timeout_ms: millis(RPC_TIMEOUT),
        };
        let limit = RPC_TIMEOUT + TIMEOUT_MARGIN;
        let response = tokio::time::timeout(limit, self.0.send(req))
            .await
            .unwrap_or_else(|_| {
                Err(TransportError::Failed {
                    reason: format!("no response within {} s", limit.as_secs()),
                    status: None,
                })
            })
            .map_err(reqwest_middleware::Error::middleware)?;
        // Omit the URL from the response so solana-rpc-client errors never echo API keys.
        let mut builder = http::Response::builder().status(response.status);
        if let Some(headers) = builder.headers_mut() {
            *headers = response_headers(response.headers);
            // Strip Retry-After so 429 retries stay bounded.
            headers.remove(RETRY_AFTER);
        }
        let response = builder
            .body(response.body)
            .map_err(reqwest_middleware::Error::middleware)?;
        Ok(response.into())
    }
}

impl HttpClient for Sender {
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
        let app = Arc::clone(&self.0);
        Box::pin(async move {
            let HttpRequest {
                method,
                url,
                headers,
                mut body,
                timeout,
                body_limit,
            } = request;
            let req = TransportRequest {
                method: method.to_string(),
                url,
                headers: request_headers(&headers),
                body: std::mem::take(&mut *body),
                max_response_bytes: body_limit
                    .map(|limit| u32::try_from(limit).unwrap_or(u32::MAX)),
                timeout_ms: millis(timeout.map_or(RPC_TIMEOUT, transport_deadline)),
            };
            let response = app.send(req).await.map_err(|failure| {
                let TransportError::Failed { status, .. } = &failure;
                if status.is_some() {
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
        })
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

impl From<ProverWire> for WireVersion {
    fn from(wire: ProverWire) -> Self {
        match wire {
            ProverWire::V1 => Self::V1,
            ProverWire::V2 => Self::V2,
        }
    }
}

fn transport_deadline(timeout: Duration) -> Duration {
    timeout.saturating_sub(TIMEOUT_MARGIN).max(timeout / 2)
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

fn request_headers(headers: &HeaderMap) -> HashMap<String, String> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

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

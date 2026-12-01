//! The application's HTTP transport: the wallet opens no connection itself.

use std::{collections::HashMap, fmt, sync::Arc, time::Duration};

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
use spr_client::{SolanaRpc, SprIndexer};

use crate::{
    error::WalletError,
    types::{TransportRequest, TransportResponse},
};

/// Why the application's transport has no response.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum TransportError {
    /// `status` is the response's status when it arrived and its body could
    /// not be read; leave it `None` when no response arrived at all.
    ///
    /// `reason` ends up in `WalletError.Client`, which the application may
    /// log. The wallet masks `api-key=` values in it and nothing else: do
    /// not put the URL, a token or a header in it.
    Failed { reason: String, status: Option<u16> },
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let TransportError::Failed { reason, .. } = self;
        formatter.write_str(reason)
    }
}

impl std::error::Error for TransportError {}

/// Whatever else the application's `send` throws is a failure without a
/// response.
impl From<uniffi::UnexpectedUniFFICallbackError> for TransportError {
    fn from(failure: uniffi::UnexpectedUniFFICallbackError) -> Self {
        TransportError::Failed {
            reason: failure.reason,
            status: None,
        }
    }
}

/// Sends the wallet's requests: its Solana RPC and indexer calls. The
/// application implements it over its own HTTP client (`URLSession`, OkHttp),
/// which is where it adds its API key, its certificate pinning and its proxy.
///
/// Return the server's response whatever its status; throw
/// [`TransportError`] only when there is none. The wallet waits for the
/// answer on a thread of its own, so `send` may run anywhere, and must not
/// call the wallet.
///
/// `send` must always end. An indexer request carries `timeout_ms` and its
/// call fails once that has passed, but the thread waiting for `send` stays
/// until it returns. A Solana RPC request carries none and is waited for
/// without limit: a `send` that never returns keeps its call, and `discard`,
/// from finishing. Bound each request yourself, by `timeout_ms` when the
/// request has one and by your own limit when it has none.
///
/// Throw [`TransportError`] itself. Anything else is caught and becomes a
/// failure whose reason is that error's description, which for a networking
/// error can hold the URL, API key included.
///
/// No URL is checked here: a plaintext `http://` endpoint is passed to `send`
/// as it is.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait SprTransport: Send + Sync {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError>;
}

/// The HTTP client the SDK's clients call: each request becomes a
/// [`TransportRequest`] with its headers as they are.
#[derive(Clone)]
pub(crate) struct Sender(pub(crate) Arc<dyn SprTransport>);

impl Sender {
    /// The Solana RPC client of `url`: solana-rpc-client's own sender, whose
    /// requests the transport answers, so its JSON-RPC parsing, error data
    /// and retries stay.
    pub(crate) fn solana_rpc(&self, url: String) -> Result<SolanaRpc, WalletError> {
        // The middleware stack needs a base client. The sender answers every
        // request itself, so the base never sends.
        let base = reqwest::Client::builder()
            .build()
            .map_err(|failure| WalletError::Client {
                reason: failure.to_string(),
            })?;
        let client = ClientBuilder::new(base).with(self.clone()).build();
        Ok(SolanaRpc::with_client(RpcClient::new_sender(
            HttpSender::new_with_client_with_middleware(url, client),
            RpcClientConfig::with_commitment(CommitmentConfig::confirmed()),
        )))
    }

    /// The indexer client of `url`, through the transport.
    pub(crate) fn indexer(&self, url: &str) -> SprIndexer {
        SprIndexer::with_api(BlockingSprApi::with_client(url, self.clone()))
    }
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
                timeout_ms: None,
            })
            .await
            .map_err(reqwest_middleware::Error::middleware)?;
        // The response is given no URL: solana-rpc-client would print it,
        // API key included, in the error of every answer that is not a 2xx.
        let mut builder = http::Response::builder().status(response.status);
        if let Some(headers) = builder.headers_mut() {
            *headers = response_headers(response.headers);
            // solana-rpc-client sleeps a 429's `Retry-After`, up to two
            // minutes, five times over. Without it, half a second each.
            headers.remove(RETRY_AFTER);
        }
        let response = builder
            .body(response.body)
            .map_err(reqwest_middleware::Error::middleware)?;
        Ok(response.into())
    }
}

/// A failure after the status arrived is [`ApiError::ResponseLost`]; any
/// other is [`ApiError::HttpClient`].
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
            // Moved, not copied: the bindings hand it to the application.
            body: std::mem::take(&mut *body),
            max_response_bytes: body_limit.map(|limit| u32::try_from(limit).unwrap_or(u32::MAX)),
            timeout_ms: timeout.map(|timeout| millis(transport_deadline(timeout))),
        };
        // The wallet's calls run on a worker thread and the application
        // answers wherever it likes, so waiting here holds up no answer.
        let response = futures::executor::block_on(self.0.send(request)).map_err(|failure| {
            let TransportError::Failed { status, .. } = &failure;
            if status.is_some() {
                ApiError::ResponseLost(Box::new(failure))
            } else {
                ApiError::HttpClient(Box::new(failure))
            }
        })?;
        let status = StatusCode::from_u16(response.status)
            .map_err(|failure| ApiError::HttpClient(Box::new(failure)))?;
        Ok(HttpResponse {
            status,
            headers: response_headers(response.headers),
            body: response.body,
        })
    }
}

fn header_map(headers: &HeaderMap) -> HashMap<String, String> {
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
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).ok()?,
                reqwest::header::HeaderValue::from_str(&value).ok()?,
            ))
        })
        .collect()
}

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

/// How long a transport waits for an SDK request in all. The SDK gives up at
/// `timeout` and counts the request as unanswered; the transport stops a
/// second earlier, so it can still say whether the status arrived.
fn transport_deadline(timeout: Duration) -> Duration {
    const MARGIN: Duration = Duration::from_secs(1);
    timeout.saturating_sub(MARGIN).max(timeout / 2)
}

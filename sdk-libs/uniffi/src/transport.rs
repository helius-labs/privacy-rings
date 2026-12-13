//! The application's HTTP transport: the wallet opens no connection itself.

use std::{fmt, sync::Arc};

use spr_wallet::{Transport, TransportFailure, TransportOutcome};

use crate::types::{TransportRequest, TransportResponse};

/// Why the application's transport has no response.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum TransportError {
    /// `status` is the response's status when it arrived and its body could
    /// not be read; leave it `None` when no response arrived at all.
    ///
    /// `reason` ends up in the `WalletError` of the call, which the
    /// application may log. The wallet masks `api-key=` values in it and
    /// nothing else: do not put the URL, a token or a header in it.
    Failed { reason: String, status: Option<u16> },
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Failed { reason, .. } = self;
        formatter.write_str(reason)
    }
}

impl std::error::Error for TransportError {}

/// Whatever else the application's `send` throws is a failure without a
/// response.
impl From<uniffi::UnexpectedUniFFICallbackError> for TransportError {
    fn from(failure: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            reason: failure.reason,
            status: None,
        }
    }
}

/// Sends the wallet's requests: its Solana RPC and indexer calls and its
/// proof requests.
///
/// The application implements it over its own HTTP client (`URLSession`,
/// `OkHttp`), which is where it adds its API key, its certificate pinning
/// and its proxy.
///
/// Return the server's response whatever its status; throw
/// [`TransportError`] only when there is none. The wallet waits for the
/// answer on a thread of its own, so `send` may run anywhere, and must not
/// call the wallet.
///
/// Every request carries `timeout_ms`, and the wallet fails it a second
/// after that, whatever `send` does: a `send` that never returns holds up no
/// call and no `discard`. Stop a request at its `timeout_ms` all the same,
/// so it does not go on behind a call that has already failed.
///
/// Throw [`TransportError`] itself. Anything else is caught and becomes a
/// failure whose reason is that error's description, which for a networking
/// error can hold the URL, API key included.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait SprTransport: Send + Sync {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError>;
}

/// `app` as the wallet's transport.
pub(crate) fn transport(app: Arc<dyn SprTransport>) -> Transport {
    Transport::new(move |request| {
        let app = Arc::clone(&app);
        Box::pin(async move {
            match app.send(request).await {
                Ok(response) => TransportOutcome {
                    response: Some(response),
                    failure: None,
                },
                Err(TransportError::Failed { reason, status }) => TransportOutcome {
                    response: None,
                    failure: Some(TransportFailure {
                        message: reason,
                        status,
                    }),
                },
            }
        })
    })
}

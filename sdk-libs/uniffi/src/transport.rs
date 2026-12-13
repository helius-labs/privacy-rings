//! The application's HTTP transport: the wallet opens no connection itself.

use std::{
    fmt,
    future::Future,
    sync::{mpsc, Arc},
    thread,
    time::Duration,
};

use futures::{channel::oneshot, future};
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

/// Sends the wallet's requests: its Solana RPC and indexer calls and its
/// proof requests. The application implements it over its own HTTP client
/// (`URLSession`, OkHttp), which is where it adds its API key, its
/// certificate pinning and its proxy.
///
/// Return the server's response whatever its status; throw
/// [`TransportError`] only when there is none. The wallet waits for the
/// answer on a thread of its own, so `send` may run anywhere, and must not
/// call the wallet.
///
/// Every request carries `timeout_ms`, and its call fails once that has
/// passed, whatever `send` does: a `send` that never returns holds up no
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

/// How long a request without a bound of its own may take: a Solana RPC
/// request, given what the SDK gives an indexer request.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// `request`, or `None` when it has not ended within `limit`. It is dropped
/// then, which tells the application's `send` to stop.
///
/// The limit is a thread's wait, not a timer of an async runtime: the
/// future runs wherever solana-rpc-client polls it, with no runtime of this
/// crate's. The thread ends with the request, not at the limit.
async fn within<T>(limit: Duration, request: impl Future<Output = T>) -> Option<T> {
    let (ended, wait) = mpsc::channel::<()>();
    let (expire, expired) = oneshot::channel::<()>();
    let timer = thread::Builder::new()
        .name("spr-uniffi-timeout".into())
        .spawn(move || {
            if wait.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = expire.send(());
            }
        });
    let answer = match timer {
        Ok(_) => match future::select(Box::pin(request), expired).await {
            future::Either::Left((answer, _)) => Some(answer),
            // The timer's end fell away without the limit passing only if
            // its thread died: the request is then waited for unbounded.
            future::Either::Right((Err(_), request)) => Some(request.await),
            future::Either::Right((Ok(()), _)) => None,
        },
        // No thread to keep the time: the request is waited for unbounded.
        Err(_) => Some(request.await),
    };
    drop(ended);
    answer
}

/// `app` as the wallet's transport. Every request is bounded: by its own
/// `timeout_ms` and a second more, or by [`RPC_TIMEOUT`] when it has none,
/// which it is then given.
pub(crate) fn bounded(app: Arc<dyn SprTransport>) -> Transport {
    Transport::new(move |mut request| {
        let app = Arc::clone(&app);
        Box::pin(async move {
            let limit = match request.timeout_ms {
                Some(timeout) => Duration::from_millis(timeout.into()) + MARGIN,
                None => {
                    request.timeout_ms = Some(millis(RPC_TIMEOUT - MARGIN));
                    RPC_TIMEOUT
                }
            };
            let failure = |message, status| TransportOutcome {
                response: None,
                failure: Some(TransportFailure { message, status }),
            };
            match within(limit, app.send(request)).await {
                Some(Ok(response)) => TransportOutcome {
                    response: Some(response),
                    failure: None,
                },
                Some(Err(TransportError::Failed { reason, status })) => failure(reason, status),
                None => failure(format!("no response within {} s", limit.as_secs()), None),
            }
        })
    })
}

/// What the wallet leaves between a transport's deadline and its own.
const MARGIN: Duration = Duration::from_secs(1);

fn millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_request_is_waited_for_until_its_bound_and_no_longer() {
        // One that answers is its answer, long before the bound.
        let started = Instant::now();
        let answered = futures::executor::block_on(within(Duration::from_secs(30), async { 7 }));
        assert_eq!(answered, Some(7));
        assert!(started.elapsed() < Duration::from_secs(5));

        // One that never does, as a `send` that never returns, ends at the
        // bound, and is dropped there.
        struct Dropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let held = Dropped(Arc::clone(&dropped));
        let never = async move {
            let _held = held;
            future::pending::<()>().await;
        };
        let started = Instant::now();
        let unanswered = futures::executor::block_on(within(Duration::from_millis(50), never));
        assert_eq!(unanswered, None);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(dropped.load(std::sync::atomic::Ordering::Relaxed));
    }
}

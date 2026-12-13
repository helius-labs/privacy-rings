//! The application's HTTP transport: the wallet opens no connection itself.

use std::{
    fmt,
    future::Future,
    pin::pin,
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

/// The bound a request without one is given: a Solana RPC request, as the
/// SDK bounds an indexer request.
const RPC_TIMEOUT_MS: u32 = 29_000;

/// How long past its `timeout_ms` a request is waited for, so a transport
/// that keeps the bound can still say what it got.
const MARGIN: Duration = Duration::from_secs(1);

/// `request`, or `None` when it has not ended within `limit`, or when no
/// thread could keep the time. It is dropped then, which tells the
/// application's `send` to stop.
///
/// The limit is a thread's wait, not a timer of an async runtime: the
/// future runs wherever its caller polls it, which for the indexer and the
/// prover is no runtime at all. The thread ends with the request.
async fn within<T>(limit: Duration, request: impl Future<Output = T>) -> Option<T> {
    let (ended, wait) = mpsc::channel::<()>();
    let (expire, expired) = oneshot::channel::<()>();
    thread::Builder::new()
        .name("spr-uniffi-timeout".into())
        .spawn(move || {
            if wait.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
                let _ = expire.send(());
            }
        })
        .ok()?;
    let answer = match future::select(pin!(request), expired).await {
        future::Either::Left((answer, _)) => Some(answer),
        future::Either::Right(_) => None,
    };
    // Wakes the timer, which has nothing left to time.
    drop(ended);
    answer
}

/// `app` as the wallet's transport. Every request carries a `timeout_ms`,
/// [`RPC_TIMEOUT_MS`] when the wallet gave it none, and fails [`MARGIN`]
/// after it whatever `send` does.
pub(crate) fn bounded(app: Arc<dyn SprTransport>) -> Transport {
    Transport::new(move |mut request| {
        let app = Arc::clone(&app);
        Box::pin(async move {
            let timeout = *request.timeout_ms.get_or_insert(RPC_TIMEOUT_MS);
            let limit = Duration::from_millis(timeout.into()) + MARGIN;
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

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    use super::*;

    /// Says when it was dropped.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_request_is_waited_for_until_its_bound_and_no_longer() {
        // One that answers is its answer, long before the bound.
        let started = Instant::now();
        let answered = futures::executor::block_on(within(Duration::from_secs(30), async { 7 }));
        assert_eq!(answered, Some(7));
        assert!(started.elapsed() < Duration::from_secs(5));

        // One that never does, as a `send` that never returns, ends at the
        // bound, and is dropped there.
        let dropped = Arc::new(AtomicBool::new(false));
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
        assert!(dropped.load(Ordering::Relaxed));
    }
}

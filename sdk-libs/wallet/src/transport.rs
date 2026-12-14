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
    time::{Duration, Instant},
};

use futures::{channel::oneshot, future};

pub(crate) mod clients;

/// The network whose signed prover policy, and SDK-pinned signers, apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProverTeeNetwork {
    Mainnet,
    Devnet,
}

/// The prover's wire version. A `V2` prover signs each proof and the program
/// verifies its signature; a `V1` proof carries none, which only a program
/// built with `unattested-proofs` takes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProverWire {
    V1,
    #[default]
    V2,
}

/// One HTTP request of the wallet.
#[derive(Clone)]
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

/// Why the application's transport has no response.
#[derive(Debug)]
pub struct TransportFailure {
    pub message: String,
    /// The response's status, when it arrived and its body could not be read.
    /// The server got the request and may have acted on it, so the wallet does
    /// not send it again: a prover would prove the spend twice.
    pub status: Option<u16>,
}

impl fmt::Display for TransportFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { message, status } = self;
        match status {
            Some(status) => write!(
                formatter,
                "transport failed after status {status}: {message}"
            ),
            None => write!(formatter, "transport failed: {message}"),
        }
    }
}

impl std::error::Error for TransportFailure {}

/// The application's answer to one request, on whatever executor it runs:
/// the server's response, or the failure that left none.
pub type TransportFuture =
    Pin<Box<dyn Future<Output = Result<TransportResponse, TransportFailure>> + Send>>;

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
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportFailure> {
        let limit = Duration::from_millis(request.timeout_ms.into()) + MARGIN;
        within(limit, (self.callback)(request))
            .await
            .unwrap_or_else(|| {
                Err(TransportFailure {
                    message: format!("no response within {} s", limit.as_secs()),
                    status: None,
                })
            })
    }

    /// [`Self::send`] of a request that changes nothing at the server: sent
    /// once more when the transport fails it without a response in the
    /// first half of its bound, with what is left of the bound.
    pub(crate) async fn send_read(
        &self,
        request: TransportRequest,
    ) -> Result<TransportResponse, TransportFailure> {
        let bound = Duration::from_millis(request.timeout_ms.into());
        let began = Instant::now();
        let again = request.clone();
        let failed = match self.send(request).await {
            Err(failure) if failure.status.is_none() => failure,
            answer => return answer,
        };
        let left = bound.saturating_sub(began.elapsed());
        if left < bound / 2 {
            return Err(failed);
        }
        let timeout_ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX);
        self.send(TransportRequest {
            timeout_ms,
            ..again
        })
        .await
    }

    /// Blocks until the application answers. The wallet's methods run on a
    /// worker thread and the application answers on its own event loop, so
    /// waiting here never holds up the answer.
    fn send_blocking(
        &self,
        request: TransportRequest,
        read: bool,
    ) -> Result<TransportResponse, TransportFailure> {
        futures::executor::block_on(async {
            if read {
                self.send_read(request).await
            } else {
                self.send(request).await
            }
        })
    }
}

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
pub(crate) async fn within<T>(limit: Duration, request: impl Future<Output = T>) -> Option<T> {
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

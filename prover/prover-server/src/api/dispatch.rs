//! The routes, and the dispatch of each request to its handler.

use std::{convert::Infallible, fmt::Debug, future::Future, io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{request::Parts, Method, Request, Response};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use spr_prover_tee::{request_route, v2::ProverKeyPair, HEADER_ENC};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use zeroize::Zeroizing;

use super::{attestation, health, prove, proving_keys, Attestor};
use crate::{
    egress::ACCEPT_RETRY,
    photon::{Photon, MAX_INDEXED_BODY},
    proving::{
        keys::KeyStore,
        prove::{Proving, MAX_DIRECT_BODY},
    },
    transport::{answer, authorize, check_version, open, ApiKey},
    Error,
};

/// Whether this build accepts plaintext proof requests.
const PLAINTEXT_ACCEPTED: bool = cfg!(feature = "insecure-local");

/// Most connections served at once; a further connection waits to be
/// accepted.
const MAX_CONNECTIONS: usize = 256;
/// Longest a client may take to send a request's headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub struct App {
    pub api_key: ApiKey,
    pub key_pair: ProverKeyPair,
    pub keys: Arc<KeyStore>,
    pub proving: Proving,
    pub photon: Option<Photon>,
    pub attestor: Attestor,
}

enum Route<'a> {
    Health,
    ProvingKeys,
    Attestation,
    Encrypted(EncryptedRoute<'a>),
}

/// The routes that require the API key and an encrypted request.
enum EncryptedRoute<'a> {
    Prove(&'a str),
    ProveIndexed(&'a str),
    ProveStatus,
}

impl EncryptedRoute<'_> {
    /// The largest plaintext body of the route. A GET carries none.
    fn max_body(&self) -> usize {
        match self {
            Self::Prove(_) => MAX_DIRECT_BODY,
            Self::ProveIndexed(_) => MAX_INDEXED_BODY,
            Self::ProveStatus => 0,
        }
    }
}

/// Dispatches on the route the AAD of an encrypted request binds, so a
/// request decrypts only for the handler it reaches.
fn parse_route<'a>(method: &Method, path: &'a str) -> Result<Route<'a>, Error> {
    let segments: Vec<&str> = request_route(path).split('/').skip(1).collect();
    let encrypted = |route| Ok(Route::Encrypted(route));
    match (method, segments.as_slice()) {
        (&Method::POST, ["prove", name]) if !name.is_empty() => {
            encrypted(EncryptedRoute::Prove(name))
        }
        (&Method::POST, ["prove", name, "indexed"]) if !name.is_empty() => {
            encrypted(EncryptedRoute::ProveIndexed(name))
        }
        (&Method::GET, ["prove", name, "status"]) if !name.is_empty() => {
            encrypted(EncryptedRoute::ProveStatus)
        }
        (&Method::GET, ["attestation"]) => Ok(Route::Attestation),
        (&Method::GET, ["proving-keys"]) => Ok(Route::ProvingKeys),
        (&Method::GET, ["health"]) => Ok(Route::Health),
        _ => Err(Error::NotFound(format!("{method} {path}"))),
    }
}

/// Where `serve` takes its connections from: a TCP port in `local` mode, a
/// vsock port in an enclave, which has no network.
pub trait Listener {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    type Peer: Debug + Send + 'static;

    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Self::Peer)>> + Send;
}

impl Listener for TcpListener {
    type Stream = TcpStream;
    type Peer = std::net::SocketAddr;

    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Self::Peer)>> + Send {
        TcpListener::accept(self)
    }
}

#[cfg(target_os = "linux")]
impl Listener for tokio_vsock::VsockListener {
    type Stream = tokio_vsock::VsockStream;
    type Peer = tokio_vsock::VsockAddr;

    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Self::Peer)>> + Send {
        tokio_vsock::VsockListener::accept(self)
    }
}

/// Accepts connections until the server stops. A failed accept is tried
/// again: it is the fault of one connection or of a limit that passes.
pub async fn serve<L: Listener + Send + Sync>(app: Arc<App>, listener: L) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&connections).acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                log::error!("accept: {e}");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |request| {
                let app = Arc::clone(&app);
                async move { Ok::<_, Infallible>(app.handle(request).await) }
            });
            if let Err(e) = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                log::debug!("connection from {peer:?}: {e}");
            }
        });
    }
}

impl App {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        self.dispatch(&parts, body)
            .await
            .unwrap_or_else(|e| answer::<()>(None, Err(e)))
    }

    /// Opens a GET to a route where encryption is optional and returns the
    /// key its answer is sealed under, if any. The request is encrypted when
    /// it carries an encapsulated key, and then needs `Spr-Tee` as on every
    /// encrypted route. `Spr-Tee` alone names the client's wire version,
    /// which a deployment routes on, and the answer is then plaintext.
    async fn open_optional(
        &self,
        parts: &Parts,
        body: Incoming,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
        if parts.headers.contains_key(HEADER_ENC) {
            return Ok(open(parts, body, &self.key_pair, false, 0)
                .await?
                .response_key);
        }
        check_version(parts)?;
        Ok(None)
    }

    /// An error returned here fails before decryption and answers in
    /// plaintext.
    async fn dispatch(
        &self,
        parts: &Parts,
        body: Incoming,
    ) -> Result<Response<Full<Bytes>>, Error> {
        let route = match parse_route(&parts.method, parts.uri.path())? {
            Route::Health => {
                // Encryption is optional here: a probe asks in plaintext, and
                // a client that verifies the enclave encrypts every request.
                let response_key = self.open_optional(parts, body).await?;
                return Ok(answer(response_key.as_deref(), Ok(health::health(self))));
            }
            Route::ProvingKeys => {
                // Encryption is optional here: a client that asks encrypted
                // learns that the attester key is the enclave's.
                let response_key = self.open_optional(parts, body).await?;
                return Ok(answer(
                    response_key.as_deref(),
                    Ok(proving_keys::proving_keys(self)),
                ));
            }
            Route::Attestation => {
                authorize(parts, &self.api_key)?;
                return Ok(answer(
                    None,
                    attestation::attestation(self, parts.uri.query()).await,
                ));
            }
            Route::Encrypted(route) => route,
        };
        authorize(parts, &self.api_key)?;
        let opened = open(
            parts,
            body,
            &self.key_pair,
            PLAINTEXT_ACCEPTED,
            route.max_body(),
        )
        .await?;
        let result = match route {
            EncryptedRoute::Prove(name) => prove::prove(self, name, opened.body).await,
            EncryptedRoute::ProveIndexed(name) => {
                prove::prove_indexed(self, name, opened.body).await
            }
            EncryptedRoute::ProveStatus => Err(Error::JobNotFound),
        };
        Ok(answer(opened.response_key.as_deref(), result))
    }
}

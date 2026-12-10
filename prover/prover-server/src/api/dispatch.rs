//! The routes, and the dispatch of each request to its handler.

use std::{convert::Infallible, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use spr_prover_tee::ProverKeyPair;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use super::{attestation, health, prove, proving_keys, Attestor};
use crate::{
    photon::Photon,
    proving::{keys::KeyStore, prove::Proving},
    transport::{answer, authorize, open},
    Error,
};

/// The prefix every route also answers under.
pub const GATEWAY_PREFIX: &str = "/v1/spr";

/// Whether this build accepts plaintext proof requests.
const PLAINTEXT_ACCEPTED: bool = cfg!(feature = "insecure-local");

/// Everything a request may need.
pub struct App {
    pub api_key: Option<Zeroizing<String>>,
    pub key_pair: ProverKeyPair,
    pub keys: Arc<KeyStore>,
    pub proving: Proving,
    pub photon: Option<Photon>,
    pub attestor: Attestor,
}

#[derive(Debug, PartialEq, Eq)]
enum Route<'a> {
    Prove(&'a str),
    ProveIndexed(&'a str),
    ProveStatus(&'a str),
    Attestation,
    ProvingKeys,
    Health,
}

fn parse_route<'a>(method: &Method, path: &'a str) -> Result<Route<'a>, Error> {
    let trimmed = path.trim_end_matches('/');
    let route = trimmed
        .strip_prefix(GATEWAY_PREFIX)
        .filter(|route| route.starts_with('/'))
        .unwrap_or(trimmed);
    let segments: Vec<&str> = route.split('/').skip(1).collect();
    let not_found = || Error::NotFound(format!("{method} {path}"));
    let key = |name: &'a str| Some(name).filter(|name| !name.is_empty());
    Ok(match (method, segments.as_slice()) {
        (&Method::POST, ["prove", name]) => Route::Prove(key(name).ok_or_else(not_found)?),
        (&Method::POST, ["prove", name, "indexed"]) => {
            Route::ProveIndexed(key(name).ok_or_else(not_found)?)
        }
        (&Method::GET, ["prove", name, "status"]) => {
            Route::ProveStatus(key(name).ok_or_else(not_found)?)
        }
        (&Method::GET, ["attestation"]) => Route::Attestation,
        (&Method::GET, ["proving-keys"]) => Route::ProvingKeys,
        (&Method::GET, ["health"]) => Route::Health,
        _ => return Err(not_found()),
    })
}

/// Accepts connections until the listener fails.
pub async fn serve(app: Arc<App>, listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let app = Arc::clone(&app);
                async move { Ok::<_, Infallible>(app.handle(request).await) }
            });
            if let Err(e) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                log::debug!("connection from {peer}: {e}");
            }
        });
    }
}

/// Binds `addr`.
pub async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

impl App {
    pub async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        let route = match parse_route(&parts.method, parts.uri.path()) {
            Ok(route) => route,
            Err(e) => return answer::<()>(None, Err(e)),
        };
        if let Route::Health = route {
            return answer(None, Ok(health::health(self)));
        }
        if let Route::ProvingKeys = route {
            // Encryption is optional here: a client that asks encrypted learns
            // that the attester key is the enclave's.
            return match open(&parts, body, &self.key_pair, true).await {
                Ok(opened) => answer(
                    opened.response_key.as_deref(),
                    Ok(proving_keys::proving_keys(self)),
                ),
                Err(e) => answer::<()>(None, Err(e)),
            };
        }
        if let Err(e) = authorize(&parts, self.api_key.as_deref().map(String::as_str)) {
            return answer::<()>(None, Err(e));
        }
        if let Route::Attestation = route {
            return answer(
                None,
                attestation::attestation(self, parts.uri.query()).await,
            );
        }
        let opened = match open(&parts, body, &self.key_pair, PLAINTEXT_ACCEPTED).await {
            Ok(opened) => opened,
            Err(e) => return answer::<()>(None, Err(e)),
        };
        let result = match route {
            Route::Prove(name) => prove::prove(self, name, opened.body).await,
            Route::ProveIndexed(name) => prove::prove_indexed(self, name, opened.body).await,
            Route::ProveStatus(_) => Err(Error::JobNotFound),
            Route::Attestation | Route::ProvingKeys | Route::Health => {
                Err(Error::NotFound(parts.uri.path().to_owned()))
            }
        };
        answer(opened.response_key.as_deref(), result)
    }
}

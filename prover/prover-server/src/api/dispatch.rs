//! The routes, and the dispatch of each request to its handler.

use std::{convert::Infallible, sync::Arc};

use bytes::Bytes;
use http::{request::Parts, Method, Request, Response};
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

/// The API gateway's prefix, which every route also answers under.
const GATEWAY_PREFIX: &str = "/v1/spr";

/// Whether this build accepts plaintext proof requests.
const PLAINTEXT_ACCEPTED: bool = cfg!(feature = "insecure-local");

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
    match (method, segments.as_slice()) {
        (&Method::POST, ["prove", name]) if !name.is_empty() => Ok(Route::Prove(name)),
        (&Method::POST, ["prove", name, "indexed"]) if !name.is_empty() => {
            Ok(Route::ProveIndexed(name))
        }
        (&Method::GET, ["prove", name, "status"]) if !name.is_empty() => {
            Ok(Route::ProveStatus(name))
        }
        (&Method::GET, ["attestation"]) => Ok(Route::Attestation),
        (&Method::GET, ["proving-keys"]) => Ok(Route::ProvingKeys),
        (&Method::GET, ["health"]) => Ok(Route::Health),
        _ => Err(Error::NotFound(format!("{method} {path}"))),
    }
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

impl App {
    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = request.into_parts();
        self.dispatch(&parts, body)
            .await
            .unwrap_or_else(|e| answer::<()>(None, Err(e)))
    }

    /// An error returned here fails before decryption and answers in
    /// plaintext.
    async fn dispatch(
        &self,
        parts: &Parts,
        body: Incoming,
    ) -> Result<Response<Full<Bytes>>, Error> {
        let route = parse_route(&parts.method, parts.uri.path())?;
        match route {
            Route::Health => return Ok(answer(None, Ok(health::health(self)))),
            Route::ProvingKeys => {
                // Encryption is optional here: a client that asks encrypted
                // learns that the attester key is the enclave's.
                let opened = open(parts, body, &self.key_pair, true).await?;
                return Ok(answer(
                    opened.response_key.as_deref(),
                    Ok(proving_keys::proving_keys(self)),
                ));
            }
            _ => {}
        }
        authorize(parts, self.api_key.as_deref().map(String::as_str))?;
        if route == Route::Attestation {
            return Ok(answer(
                None,
                attestation::attestation(self, parts.uri.query()).await,
            ));
        }
        let opened = open(parts, body, &self.key_pair, PLAINTEXT_ACCEPTED).await?;
        let result = match route {
            Route::Prove(name) => prove::prove(self, name, opened.body).await,
            Route::ProveIndexed(name) => prove::prove_indexed(self, name, opened.body).await,
            Route::ProveStatus(_) => Err(Error::JobNotFound),
            Route::Attestation | Route::ProvingKeys | Route::Health => {
                Err(Error::NotFound(parts.uri.path().to_owned()))
            }
        };
        Ok(answer(opened.response_key.as_deref(), result))
    }
}

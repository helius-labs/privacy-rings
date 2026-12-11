#![allow(dead_code)]

use std::{
    collections::HashMap,
    convert::Infallible,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use spr_prover_server::{
    api::{serve, App, Attestor, Listener},
    egress::Egress,
    photon::Photon,
    proving::{
        attester::AttesterKey,
        keys::{KeyLock, KeyStore, KeyTiming},
        prove::Proving,
    },
};
use spr_prover_tee::v2::{HpkePublicKey, ProverKeyPair};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

pub const API_KEY: &str = "test-api-key";
pub const HPKE_SEED: [u8; 32] = [0x5a; 32];

/// `test-vectors/attester.json`, the vector the program and the Go prover
/// check too.
pub fn attester_vector() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../../test-vectors/attester.json"))
        .expect("attester vector is JSON")
}

pub fn attester_key() -> AttesterKey {
    let mut secret = Zeroizing::new([0u8; 32]);
    let vector = attester_vector();
    let secret_hex = vector["secretKey"].as_str().expect("secretKey");
    hex::decode_to_slice(secret_hex, secret.as_mut()).expect("secretKey is hex");
    AttesterKey::from_bytes(&secret).expect("secretKey is a scalar")
}

/// A server that serves only `transfer_confidential_1_2`, downloading it from
/// a port nothing listens on.
pub fn unreachable_keys() -> KeyLock {
    KeyLock::embedded()
        .expect("embedded lockfiles parse")
        .only(&["transfer_confidential_1_2"])
        .with_base_url("http://127.0.0.1:1")
}

pub struct TestServer {
    pub url: String,
    pub hpke_public_key: HpkePublicKey,
}

pub struct ServerOptions {
    pub keys: KeyLock,
    pub photon_url: Option<String>,
    pub proving: Proving,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            keys: unreachable_keys(),
            photon_url: None,
            proving: Proving::new(2, attester_key()),
        }
    }
}

/// Serves on a free port, with key loading running.
pub async fn start(options: ServerOptions) -> TestServer {
    start_on(options, |listener| listener).await
}

/// The same, taking its connections from what `wrap` makes of the listener.
pub async fn start_on<L>(options: ServerOptions, wrap: impl FnOnce(TcpListener) -> L) -> TestServer
where
    L: Listener + Send + Sync + 'static,
{
    let key_pair = ProverKeyPair::derive(&HPKE_SEED);
    let hpke_public_key = *key_pair.public_key();
    let http = reqwest::Client::new();
    let keys = KeyStore::new(options.keys, KeyTiming::default());
    tokio::spawn(Arc::clone(&keys).load_all(http.clone()));
    let app = Arc::new(App {
        api_key: Some(Zeroizing::new(API_KEY.to_owned())),
        key_pair,
        keys,
        proving: options.proving,
        photon: options
            .photon_url
            .map(|url| Photon::new(url, &Egress::direct()).expect("indexer client")),
        attestor: Attestor,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("local address"));
    tokio::spawn(serve(app, wrap(listener)));
    TestServer {
        url,
        hpke_public_key,
    }
}

/// A file server for key downloads that records the paths it was asked for.
pub struct FileServer {
    pub url: String,
    pub requested: Arc<Mutex<Vec<String>>>,
}

pub async fn serve_files(files: HashMap<String, Vec<u8>>) -> FileServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("local address"));
    let files = Arc::new(files);
    let requested = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requested);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let files = Arc::clone(&files);
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let path = request.uri().path().trim_start_matches('/').to_owned();
                    log.lock().expect("log").push(path.clone());
                    let response = match files.get(&path) {
                        Some(bytes) => Response::new(Full::new(Bytes::from(bytes.clone()))),
                        None => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .expect("response"),
                    };
                    async move { Ok::<_, Infallible>(response) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    FileServer { url, requested }
}

/// The status and JSON body of an error answer.
pub async fn error_code(response: reqwest::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.expect("error body is JSON");
    (status, body["code"].as_str().expect("code").to_owned())
}

//! Every route over HTTP against a server in `local` mode: authorization,
//! the encryption errors, the key errors, and the plaintext routes.

mod common;

use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use bytes::Bytes;
use common::{error_code, start, start_on, ServerOptions, TestServer, API_KEY};
use http_body_util::Full;
use serde_json::{json, Value};
use spr_prover_server::{
    api::Listener, photon::MAX_INDEXED_BODY, proving::prove::MAX_DIRECT_BODY, transport::open,
    Error,
};
use spr_prover_tee::{
    v2::{ProverKeyPair, ENC_LEN, VERSION},
    EncryptedRequest, HEADER_CIPHERTEXT, HEADER_ENC, HEADER_VERSION,
};
use tokio::net::{TcpListener, TcpStream};

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Fails its first accept, as a listener out of descriptors does.
struct FailsOnce {
    listener: TcpListener,
    failed: AtomicBool,
}

impl Listener for FailsOnce {
    type Stream = TcpStream;
    type Peer = SocketAddr;

    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        if !self.failed.swap(true, Ordering::Relaxed) {
            return Err(io::Error::other("too many open files"));
        }
        self.listener.accept().await
    }
}

/// An encrypted request to `route`, its answer decrypted.
async fn encrypted(
    server: &TestServer,
    method: reqwest::Method,
    route: &str,
    body: &[u8],
) -> (u16, Value) {
    let request = EncryptedRequest::encrypt(&server.hpke_public_key, method.as_str(), route, body)
        .expect("encrypt");
    let mut builder = client()
        .request(method.clone(), format!("{}{route}", server.url))
        .header("X-API-Key", API_KEY)
        .header(HEADER_VERSION, VERSION)
        .header(HEADER_ENC, &request.enc);
    builder = if method == reqwest::Method::GET {
        builder.header(HEADER_CIPHERTEXT, hex::encode(&request.body))
    } else {
        builder.body(request.body.clone())
    };
    let response = builder.send().await.expect("send");
    let status = response.status().as_u16();
    assert_eq!(
        response.headers().get(HEADER_VERSION).map(|v| v.as_bytes()),
        Some(VERSION.as_bytes()),
        "an answer to an encrypted request is encrypted"
    );
    let sealed = response.bytes().await.expect("body");
    let (inner_status, plaintext) = request.decrypt(&sealed).expect("decrypt");
    assert_eq!(inner_status, status);
    (status, serde_json::from_slice(&plaintext).expect("JSON"))
}

#[tokio::test]
async fn health_reports_whether_the_server_resolves_indexed_requests() {
    for (photon_url, indexed) in [(None, false), (Some("http://127.0.0.1:1".to_owned()), true)] {
        let server = start(ServerOptions {
            photon_url,
            ..ServerOptions::default()
        })
        .await;
        let health: Value = client()
            .get(format!("{}/health", server.url))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("JSON");
        assert_eq!(health, json!({ "status": "ok", "indexed": indexed }));
    }
}

#[tokio::test]
async fn health_answers_an_encrypted_request_encrypted() {
    let server = start(ServerOptions::default()).await;
    let (status, body) = encrypted(&server, reqwest::Method::GET, "/health", b"").await;
    assert_eq!(
        (status, body),
        (200, json!({ "status": "ok", "indexed": false }))
    );
    // With the version header alone the request is plaintext, and so is the
    // answer.
    let response = client()
        .get(format!("{}/health", server.url))
        .header(HEADER_VERSION, VERSION)
        .send()
        .await
        .expect("send");
    assert!(response.headers().get(HEADER_VERSION).is_none());
    assert_eq!(response.status(), 200);
    // An encapsulated key without the version header is no encrypted
    // request, and is not answered as a plaintext one.
    let response = client()
        .get(format!("{}/health", server.url))
        .header(HEADER_ENC, hex::encode([0u8; ENC_LEN]))
        .send()
        .await
        .expect("send");
    assert_eq!(error_code(response).await, (400, "tee_required".to_owned()));
}

#[tokio::test]
async fn a_failed_accept_does_not_stop_the_server() {
    let server = start_on(ServerOptions::default(), |listener| FailsOnce {
        listener,
        failed: AtomicBool::new(false),
    })
    .await;
    let response = client()
        .get(format!("{}/health", server.url))
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn every_route_also_answers_under_the_gateway_prefix() {
    let server = start(ServerOptions::default()).await;
    for path in ["/v1/spr/health", "/health/", "/v1/spr/health/"] {
        let response = client()
            .get(format!("{}{path}", server.url))
            .send()
            .await
            .expect("send");
        assert_eq!(response.status(), 200, "{path}");
    }
}

#[tokio::test]
async fn an_unknown_route_is_not_found() {
    let server = start(ServerOptions::default()).await;
    for (method, path) in [
        (reqwest::Method::GET, "/nothing"),
        (reqwest::Method::GET, "/prove/transfer_confidential_1_2"),
        (reqwest::Method::POST, "/prove/"),
        (reqwest::Method::POST, "/health"),
    ] {
        let response = client()
            .request(method.clone(), format!("{}{path}", server.url))
            .send()
            .await
            .expect("send");
        assert_eq!(
            error_code(response).await,
            (404, "not_found".to_owned()),
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn protected_routes_refuse_a_missing_or_wrong_api_key() {
    let server = start(ServerOptions::default()).await;
    let routes = [
        (reqwest::Method::POST, "/prove/transfer_confidential_1_2"),
        (
            reqwest::Method::POST,
            "/prove/transfer_confidential_1_2/indexed",
        ),
        (
            reqwest::Method::GET,
            "/prove/transfer_confidential_1_2/status",
        ),
        (reqwest::Method::GET, "/attestation?nonce=00"),
    ];
    for (method, route) in routes {
        for key in [None, Some("wrong")] {
            let mut request = client().request(method.clone(), format!("{}{route}", server.url));
            if let Some(key) = key {
                request = request.header("X-API-Key", key);
            }
            let response = request.send().await.expect("send");
            assert_eq!(
                error_code(response).await,
                (401, "unauthorized".to_owned()),
                "{method} {route} with {key:?}"
            );
        }
    }
}

#[tokio::test]
async fn the_api_key_is_read_from_the_header_the_bearer_token_or_the_query() {
    let server = start(ServerOptions::default()).await;
    let status = format!("{}/prove/transfer_confidential_1_2/status", server.url);
    let requests = [
        client().get(&status).header("X-API-Key", API_KEY),
        client()
            .get(&status)
            .header("Authorization", format!("Bearer {API_KEY}")),
        client().get(format!("{status}?api-key={API_KEY}")),
    ];
    for request in requests {
        let response = request.send().await.expect("send");
        assert_eq!(
            error_code(response).await,
            (404, "job_not_found".to_owned())
        );
    }
}

#[tokio::test]
async fn the_first_api_key_present_is_the_one_compared() {
    let server = start(ServerOptions::default()).await;
    let response = client()
        .get(format!(
            "{}/prove/transfer_confidential_1_2/status?api-key={API_KEY}",
            server.url
        ))
        .header("X-API-Key", "wrong")
        .send()
        .await
        .expect("send");
    assert_eq!(error_code(response).await, (401, "unauthorized".to_owned()));
}

#[tokio::test]
async fn prove_status_answers_job_not_found_inside_the_encryption() {
    let server = start(ServerOptions::default()).await;
    let (status, body) = encrypted(
        &server,
        reqwest::Method::GET,
        "/prove/transfer_confidential_1_2/status",
        b"",
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (404, Some("job_not_found"))
    );
}

#[tokio::test]
async fn malformed_encryption_headers_have_their_own_codes() {
    let server = start(ServerOptions::default()).await;
    let enc = hex::encode([0u8; ENC_LEN]);
    let version = (HEADER_VERSION, VERSION.to_owned());
    let prove = (reqwest::Method::POST, "/prove/transfer_confidential_1_2");
    let status = (
        reqwest::Method::GET,
        "/prove/transfer_confidential_1_2/status",
    );
    let cases = [
        (
            "tee_version_unsupported",
            prove.clone(),
            vec![(HEADER_VERSION, "v1".to_owned())],
        ),
        ("tee_enc_missing", prove.clone(), vec![version.clone()]),
        (
            "tee_enc_malformed",
            prove,
            vec![version.clone(), (HEADER_ENC, "abcd".to_owned())],
        ),
        (
            "tee_ciphertext_missing",
            status.clone(),
            vec![version.clone(), (HEADER_ENC, enc.clone())],
        ),
        (
            "tee_ciphertext_malformed",
            status,
            vec![
                version,
                (HEADER_ENC, enc),
                (HEADER_CIPHERTEXT, "zz".to_owned()),
            ],
        ),
    ];
    for (code, (method, path), headers) in cases {
        let mut request = client()
            .request(method, format!("{}{path}", server.url))
            .header("X-API-Key", API_KEY);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.expect("send");
        assert_eq!(error_code(response).await, (400, code.to_owned()), "{code}");
    }
}

#[tokio::test]
async fn a_request_encrypted_for_another_route_does_not_decrypt() {
    let server = start(ServerOptions::default()).await;
    let request = EncryptedRequest::encrypt(
        &server.hpke_public_key,
        "POST",
        "/prove/transfer_confidential_2_2",
        b"{}",
    )
    .expect("encrypt");
    let response = client()
        .post(format!("{}/prove/transfer_confidential_1_2", server.url))
        .header("X-API-Key", API_KEY)
        .header(HEADER_VERSION, VERSION)
        .header(HEADER_ENC, &request.enc)
        .body(request.body)
        .send()
        .await
        .expect("send");
    assert_eq!(
        error_code(response).await,
        (400, "tee_decryption_failed".to_owned())
    );
}

/// An encrypted body may be its route's largest plaintext and the 16-byte
/// tag: one of that length is read, and fails to decrypt.
#[tokio::test]
async fn a_body_over_the_limit_of_its_route_is_refused() {
    let server = start(ServerOptions::default()).await;
    let enc = hex::encode([0u8; ENC_LEN]);
    for (route, limit) in [
        ("/prove/transfer_confidential_1_2", MAX_DIRECT_BODY),
        ("/prove/transfer_confidential_1_2/indexed", MAX_INDEXED_BODY),
    ] {
        let post = || {
            client()
                .post(format!("{}{route}", server.url))
                .header("X-API-Key", API_KEY)
        };
        let encrypted = || {
            post()
                .header(HEADER_VERSION, VERSION)
                .header(HEADER_ENC, &enc)
        };
        for (request, size, code) in [
            (encrypted(), limit + 16, "tee_decryption_failed"),
            (encrypted(), limit + 17, "tee_body_too_large"),
            (post(), limit + 1, "tee_body_too_large"),
        ] {
            let response = request.body(vec![0u8; size]).send().await.expect("send");
            assert_eq!(
                error_code(response).await,
                (400, code.to_owned()),
                "{route} with {size} bytes"
            );
        }
    }
}

#[tokio::test]
async fn a_plaintext_request_is_refused_where_plaintext_is_not_accepted() {
    let (parts, ()) = http::Request::post("/prove/transfer_confidential_1_2")
        .body(())
        .expect("request")
        .into_parts();
    let key_pair = ProverKeyPair::derive(&common::HPKE_SEED);
    let opened = open(
        &parts,
        Full::new(Bytes::from_static(b"{}")),
        &key_pair,
        false,
        MAX_DIRECT_BODY,
    )
    .await;
    assert_eq!(opened.err(), Some(Error::TeeRequired));
}

#[tokio::test]
async fn attestation_needs_a_nonce_and_local_mode_has_no_document() {
    let server = start(ServerOptions::default()).await;
    let attest = |query: String| {
        client()
            .get(format!("{}/attestation{query}", server.url))
            .header("X-API-Key", API_KEY)
            .send()
    };
    for query in [
        "".to_owned(),
        "?nonce=00".into(),
        format!("?nonce={}", "zz".repeat(32)),
    ] {
        let response = attest(query.clone()).await.expect("send");
        assert_eq!(
            error_code(response).await,
            (400, "invalid_nonce".to_owned()),
            "{query}"
        );
    }
    let response = attest(format!("?nonce={}", "11".repeat(32)))
        .await
        .expect("send");
    assert_eq!(
        error_code(response).await,
        (503, "attestation_unavailable".to_owned())
    );
}

#[tokio::test]
async fn a_key_route_names_a_served_key() {
    let server = start(ServerOptions::default()).await;
    for (key, status, code) in [
        ("no_such_key_1_1", 404, "unknown_proving_key"),
        ("transfer_confidential_2_2", 404, "proving_key_not_served"),
        ("transfer_eddsa_ring_2_2", 404, "proving_key_not_served"),
        ("transfer_confidential_1_2", 503, "proving_key_unavailable"),
    ] {
        let (answer_status, body) = encrypted(
            &server,
            reqwest::Method::POST,
            &format!("/prove/{key}"),
            b"{}",
        )
        .await;
        assert_eq!(
            (answer_status, body["code"].as_str()),
            (status, Some(code)),
            "{key}"
        );
    }
}

#[tokio::test]
async fn a_key_that_failed_to_load_answers_with_retry_after() {
    let server = start(ServerOptions::default()).await;
    let response = client()
        .post(format!("{}/prove/transfer_confidential_1_2", server.url))
        .header("X-API-Key", API_KEY)
        .body("{}")
        .send()
        .await
        .expect("send");
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .map(|v| v.as_bytes().to_vec());
    assert_eq!(
        error_code(response).await,
        (503, "proving_key_unavailable".to_owned())
    );
    assert_eq!(retry_after.as_deref(), Some(b"30".as_slice()));
}

#[tokio::test]
async fn a_body_that_is_not_utf8_is_malformed() {
    let server = start(ServerOptions::default()).await;
    let response = client()
        .post(format!("{}/prove/transfer_confidential_1_2", server.url))
        .header("X-API-Key", API_KEY)
        .body(vec![0xff, 0xfe])
        .send()
        .await
        .expect("send");
    assert_eq!(
        error_code(response).await,
        (400, "malformed_body".to_owned())
    );
}

#[tokio::test]
async fn an_indexed_request_without_an_indexer_is_refused() {
    let server = start(ServerOptions::default()).await;
    let (status, body) = encrypted(
        &server,
        reqwest::Method::POST,
        "/prove/transfer_confidential_1_2/indexed",
        b"{}",
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (503, Some("indexer_unconfigured"))
    );
}

#[tokio::test]
async fn proving_keys_lists_both_artifacts_and_the_attester_in_plaintext_or_encrypted() {
    let server = start(ServerOptions::default()).await;
    let lock: Value = serde_json::from_str(include_str!(
        "../../server/prover/provingkeys/zopro-keys.lock"
    ))
    .expect("lock");
    let gnark: Value = serde_json::from_str(include_str!(
        "../../server/prover/provingkeys/proving-keys.lock"
    ))
    .expect("lock");
    let entry = &lock["keys"]["transfer_confidential_1_2.key"];
    let expected = json!({
        "keys": [{
            "name": "transfer_confidential_1_2.key",
            "artifacts": [
                {
                    "format": "gnark",
                    "sha256": entry["key_sha256"],
                    "size": gnark["keys"]["transfer_confidential_1_2.key"]["size"],
                    "url": "http://127.0.0.1:1/transfer_confidential_1_2.key",
                },
                {
                    "format": "zopro",
                    "sha256": entry["sha256"],
                    "size": entry["size"],
                    "url": "http://127.0.0.1:1/transfer_confidential_1_2.zopro",
                },
            ],
            "loaded": false,
        }],
        "attester": common::attester_vector()["publicKey"],
    });
    let plaintext: Value = client()
        .get(format!("{}/proving-keys", server.url))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("JSON");
    assert_eq!(plaintext, expected);
    // The version header alone names the client's wire version, which a
    // deployment routes on; the request is still plaintext.
    for (version, answer) in [
        (VERSION, (200, expected.clone())),
        (
            "v1",
            (
                400,
                json!({ "code": "tee_version_unsupported", "message": "Spr-Tee is not v2" }),
            ),
        ),
    ] {
        let response = client()
            .get(format!("{}/proving-keys", server.url))
            .header(HEADER_VERSION, version)
            .send()
            .await
            .expect("send");
        assert!(response.headers().get(HEADER_VERSION).is_none());
        let status = response.status().as_u16();
        let body: Value = response.json().await.expect("JSON");
        assert_eq!((status, body), answer, "{version}");
    }
    let (status, body) = encrypted(&server, reqwest::Method::GET, "/proving-keys", b"").await;
    assert_eq!((status, body), (200, expected));
}

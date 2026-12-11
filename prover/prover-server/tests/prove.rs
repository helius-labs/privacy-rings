//! Real proofs with the published `transfer_confidential_2_2` key: the
//! attester's signature, and the errors proving answers. The tests share one
//! loaded key, which proves one request at a time, so they run on one thread
//! (`--test-threads 1`).
#![cfg(feature = "proofs")]

mod common;

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use common::{error_code, start, ServerOptions, API_KEY};
use groth16_solana::groth16::negate_g1_be;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::Value;
use solana_bn254::compression::prelude::alt_bn128_g1_compress_be;
use spr_client::Proof;
use spr_interface::attester::{attester_digest, is_low_s, Groth16Proof, ProofAttestation};
use spr_prover_server::{
    proving::{
        keys::{KeyLock, LoadedKey},
        prove::Proving,
    },
    Error,
};
use spr_prover_tee::{EncryptedRequest, HEADER_ENC, HEADER_VERSION, VERSION};

const KEY: &str = "transfer_confidential_2_2";
const REQUEST: &str = include_str!("fixtures/transfer_confidential_2_2.request.json");

fn lock() -> KeyLock {
    KeyLock::embedded()
        .expect("embedded lockfiles")
        .only(&[KEY])
}

/// Downloaded and loaded once per test binary.
fn key() -> Arc<LoadedKey> {
    static KEY_CELL: OnceLock<Arc<LoadedKey>> = OnceLock::new();
    // On a thread of its own: the tests call this inside their runtime.
    Arc::clone(KEY_CELL.get_or_init(|| {
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let lock = lock();
            let entry = lock.entries().first().expect("served key");
            let bytes = runtime
                .block_on(lock.download(entry).fetch(&reqwest::Client::new()))
                .expect("download");
            Arc::new(bytes.load().expect("load"))
        })
        .join()
        .expect("key thread")
    }))
}

/// The embedded `zopro-keys.lock` with `KEY` pinned to another gnark key hash.
fn zopro_lock_with_key_sha256(key_sha256: &str) -> String {
    let mut lock: Value = serde_json::from_str(include_str!(
        "../../server/prover/provingkeys/zopro-keys.lock"
    ))
    .expect("JSON");
    lock["keys"][format!("{KEY}.key")]["key_sha256"] = key_sha256.into();
    lock.to_string()
}

/// Proves `body` with the shared key under a fresh proving limit of 2.
async fn prove(body: String) -> Result<Value, Error> {
    Proving::new(2, common::attester_key())
        .reserve(key())?
        .prove(body)
        .await
}

fn request_with(field: &str, value: Value) -> String {
    let mut request: Value = serde_json::from_str(REQUEST).expect("JSON");
    request[field] = value;
    request.to_string()
}

fn coordinate(value: &Value) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let digits = value
        .as_str()
        .and_then(|v| v.strip_prefix("0x"))
        .expect("0x hex");
    hex::decode_to_slice(digits, &mut bytes).expect("32 bytes");
    bytes
}

fn g1(point: &Value) -> [u8; 64] {
    [coordinate(&point[0]), coordinate(&point[1])]
        .concat()
        .try_into()
        .expect("64 bytes")
}

/// The digest the program recomputes from the proof instruction.
fn program_digest(key: &LoadedKey, proof: &Value) -> [u8; 32] {
    let request: Value = serde_json::from_str(REQUEST).expect("JSON");
    let public_input_hash = coordinate(&request["publicInputHash"]);
    let a = alt_bn128_g1_compress_be(&negate_g1_be(&g1(&proof["ar"]))).expect("a compresses");
    let c = alt_bn128_g1_compress_be(&g1(&proof["krs"])).expect("c compresses");
    let bs = &proof["bs"];
    let b: [u8; 128] = [
        coordinate(&bs[0][0]),
        coordinate(&bs[0][1]),
        coordinate(&bs[1][0]),
        coordinate(&bs[1][1]),
    ]
    .concat()
    .try_into()
    .expect("128 bytes");
    attester_digest(
        &key.vk_delta_g2,
        &public_input_hash,
        &Groth16Proof {
            a: &a,
            b: &b,
            c: &c,
            commitment: None,
        },
    )
    .expect("digest")
}

#[tokio::test]
async fn a_proof_carries_the_attester_signature_over_the_program_digest() {
    let key = key();
    let proof = prove(REQUEST.to_owned()).await.expect("proof");
    assert_eq!(proof["provingKeySha256"], key.key_sha256.as_str());

    // Read as a client reads it: the SDK's parser of a proof response.
    let Some(ProofAttestation::Secp256k1 {
        signature,
        recovery_id,
    }) = Proof::from_gnark_json(&proof.to_string())
        .expect("the SDK parses the response")
        .attestation
    else {
        panic!("the response carries no attestation");
    };
    assert!(is_low_s(&signature));
    let recovered = VerifyingKey::recover_from_prehash(
        &program_digest(&key, &proof),
        &Signature::from_slice(&signature).expect("signature"),
        RecoveryId::from_byte(recovery_id).expect("recovery id"),
    )
    .expect("recovers");
    let public_key = recovered.to_sec1_point(false);
    assert_eq!(
        hex::encode(public_key.as_bytes().get(1..).expect("x || y")),
        common::attester_vector()["publicKey"]
            .as_str()
            .expect("publicKey")
    );
}

#[tokio::test]
async fn inputs_that_do_not_satisfy_the_circuit_answer_circuit_unsatisfied() {
    let result = prove(request_with("publicInputHash", "0x1".into())).await;
    assert!(
        matches!(result, Err(Error::CircuitUnsatisfied(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_request_for_another_circuit_answers_proving_key_mismatch() {
    for circuit_type in ["merge", "transfer-ring", "transfer-eddsa-ring"] {
        let result = prove(request_with("circuitType", circuit_type.into())).await;
        assert_eq!(
            result.err(),
            Some(Error::ProvingKeyMismatch(KEY.into())),
            "{circuit_type}"
        );
    }
}

/// A well-formed one-input request, sent to the two-input key.
#[tokio::test]
async fn a_request_for_another_shape_answers_proving_key_mismatch() {
    let mut request: Value = serde_json::from_str(REQUEST).expect("JSON");
    request["nInputs"] = 1.into();
    for per_input in [
        "inputs",
        "cacheReadHashes",
        "cacheIsCached",
        "cacheReadIndex",
    ] {
        if let Some(values) = request[per_input].as_array_mut() {
            values.truncate(1);
        }
    }
    let result = prove(request.to_string()).await;
    assert_eq!(result.err(), Some(Error::ProvingKeyMismatch(KEY.into())));
}

/// The permit is taken before the key, so with one permit held the second
/// request is refused by the limit.
#[tokio::test]
async fn a_proof_over_the_proving_limit_answers_prover_busy() {
    let proving = Proving::new(1, common::attester_key());
    let held = proving.reserve(key()).expect("first reservation");
    assert_eq!(proving.reserve(key()).err(), Some(Error::ProverBusy));
    drop(held);
    assert!(proving.reserve(key()).is_ok());
}

#[tokio::test]
async fn a_proof_with_a_key_that_is_proving_answers_prover_busy() {
    let proving = Proving::new(2, common::attester_key());
    let held = proving.reserve(key()).expect("first reservation");
    assert_eq!(proving.reserve(key()).err(), Some(Error::ProverBusy));
    drop(held);
}

#[tokio::test]
async fn a_proof_past_the_time_limit_answers_proof_timeout() {
    let result = Proving::new(2, common::attester_key())
        .with_timeout(Duration::from_millis(1))
        .reserve(key())
        .expect("reservation")
        .prove(REQUEST.to_owned())
        .await;
    assert_eq!(result.err(), Some(Error::ProofTimeout));
}

#[tokio::test]
async fn a_key_whose_gnark_hash_differs_from_the_lockfile_is_refused() {
    let lock = KeyLock::parse(
        &zopro_lock_with_key_sha256(&"00".repeat(32)),
        include_str!("../../server/prover/provingkeys/proving-keys.lock"),
    )
    .expect("lock parses")
    .only(&[KEY]);
    let entry = lock.entries().first().expect("served key");
    let verified = lock
        .download(entry)
        .fetch(&reqwest::Client::new())
        .await
        .expect("download");
    let reason = tokio::task::spawn_blocking(move || verified.load())
        .await
        .expect("load task")
        .err()
        .expect("refused");
    let pinned = format!("differs from the lockfile's {}", "00".repeat(32));
    assert!(
        reason.starts_with("gnark key hash ") && reason.ends_with(&pinned),
        "{reason}"
    );
}

#[tokio::test]
async fn an_encrypted_proof_request_returns_an_encrypted_attested_proof() {
    let server = start(ServerOptions {
        keys: lock(),
        ..ServerOptions::default()
    })
    .await;
    let route = format!("/prove/{KEY}");
    let request =
        EncryptedRequest::encrypt(&server.hpke_public_key, "POST", &route, REQUEST.as_bytes())
            .expect("encrypt");
    let response = reqwest::Client::new()
        .post(format!("{}{route}", server.url))
        .header("X-API-Key", API_KEY)
        .header(HEADER_VERSION, VERSION)
        .header(HEADER_ENC, &request.enc)
        .body(request.body.clone())
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), 200);
    let (status, body) = request
        .decrypt(&response.bytes().await.expect("body"))
        .expect("decrypt");
    let proof: Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(status, 200);
    assert_eq!(proof["attestation"].as_str().map(str::len), Some(132));

    let plaintext = reqwest::Client::new()
        .post(format!("{}{route}", server.url))
        .header("X-API-Key", API_KEY)
        .body("not json")
        .send()
        .await
        .expect("send");
    assert_eq!(
        error_code(plaintext).await,
        (400, "malformed_body".to_owned())
    );
}

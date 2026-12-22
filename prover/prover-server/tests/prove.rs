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
use serde_json::Value;
use solana_secp256k1_recover::secp256k1_recover;
use spr_client::{Proof, ProofCompressed};
use spr_interface::attester::{attester_digest, is_low_s, Groth16Proof, ProofAttestation};
use spr_prover_server::{
    proving::{
        keys::{KeyLock, LoadedKey},
        prove::Proving,
    },
    Error,
};
use spr_prover_tee::{v2::VERSION, EncryptedRequest, HEADER_ENC, HEADER_VERSION};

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

/// The embedded lockfiles, zopro and gnark, with `KEY` pinned to another
/// gnark key hash.
fn locks_with_key_sha256(key_sha256: &str) -> (String, String) {
    let pinned = |lock: &str, field: &str| {
        let mut lock: Value = serde_json::from_str(lock).expect("JSON");
        lock["keys"][format!("{KEY}.key")][field] = key_sha256.into();
        lock.to_string()
    };
    (
        pinned(
            include_str!("../../server/prover/provingkeys/zopro-keys.lock"),
            "key_sha256",
        ),
        pinned(
            include_str!("../../server/prover/provingkeys/proving-keys.lock"),
            "sha256",
        ),
    )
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

/// The digest the program recomputes from the proof instruction, whose
/// points are the SDK's compression of the proof.
fn program_digest(key: &LoadedKey, proof: Proof) -> [u8; 32] {
    let request: Value = serde_json::from_str(REQUEST).expect("JSON");
    let mut public_input_hash = [0u8; 32];
    let digits = request["publicInputHash"]
        .as_str()
        .and_then(|hash| hash.strip_prefix("0x"))
        .expect("0x hex");
    hex::decode_to_slice(digits, &mut public_input_hash).expect("32 bytes");
    let proof = ProofCompressed::try_from(proof).expect("the points compress");
    attester_digest(
        &key.vk_delta_g2,
        &public_input_hash,
        &Groth16Proof {
            a: &proof.a,
            b: &proof.b,
            c: &proof.c,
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
    let proof = Proof::from_gnark_json(&proof.to_string()).expect("the SDK parses the response");
    let Some(ProofAttestation::Secp256k1 {
        signature,
        recovery_id,
    }) = proof.attestation
    else {
        panic!("the response carries no attestation");
    };
    assert!(is_low_s(&signature));
    // Recovered as the program recovers it.
    let recovered =
        secp256k1_recover(&program_digest(&key, proof), recovery_id, &signature).expect("recovers");
    assert_eq!(
        hex::encode(recovered.0),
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
    let (zopro, gnark) = locks_with_key_sha256(&"00".repeat(32));
    let lock = KeyLock::parse(&zopro, &gnark)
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

#[tokio::test]
async fn eddsa_proofs_carry_commitment_and_attester_signature_over_program_digest() {
    const CASES: [(&str, &str); 2] = [
        (
            "transfer_confidential_eddsa_2_8",
            include_str!("fixtures/transfer_confidential_eddsa_2_8.request.json"),
        ),
        (
            "transfer_eddsa_ring_2_2",
            include_str!("fixtures/transfer_eddsa_ring_2_2.request.json"),
        ),
    ];
    let http = reqwest::Client::new();
    for (key_name, request_json) in CASES {
        let lock = KeyLock::embedded()
            .expect("embedded lockfiles")
            .only(&[key_name]);
        let entry = lock.entries().first().expect("served eddsa key");
        let verified = lock.download(entry).fetch(&http).await.expect("download");
        let loaded = Arc::new(
            tokio::task::spawn_blocking(move || verified.load())
                .await
                .expect("join")
                .expect("load"),
        );
        let response = Proving::new(2, common::attester_key())
            .reserve(Arc::clone(&loaded))
            .expect("reserve")
            .prove(request_json.to_owned())
            .await
            .expect("eddsa proof");
        assert_eq!(
            response["provingKeySha256"],
            loaded.key_sha256.as_str(),
            "{key_name}"
        );
        assert!(response.get("proofCommitment").is_some(), "{key_name}");
        assert!(response.get("proofCommitmentPok").is_some(), "{key_name}");

        let proof = Proof::from_gnark_json(&response.to_string()).expect("SDK parses response");
        let compressed = ProofCompressed::try_from(proof).expect("compress proof");
        let com = compressed.commitment.expect("BSB22 commitment");
        let Some(ProofAttestation::Secp256k1 {
            signature,
            recovery_id,
        }) = compressed.attestation
        else {
            panic!("{key_name}: missing attestation");
        };
        assert!(is_low_s(&signature), "{key_name}");

        let request: Value = serde_json::from_str(request_json).expect("JSON");
        let mut public_input_hash = [0u8; 32];
        let digits = request["publicInputHash"]
            .as_str()
            .and_then(|hash| hash.strip_prefix("0x"))
            .expect("0x hex");
        hex::decode_to_slice(digits, &mut public_input_hash).expect("32 bytes");

        let digest = attester_digest(
            &loaded.vk_delta_g2,
            &public_input_hash,
            &Groth16Proof {
                a: &compressed.a,
                b: &compressed.b,
                c: &compressed.c,
                commitment: Some((&com.commitment, &com.commitment_pok)),
            },
        )
        .expect("digest");
        let recovered = secp256k1_recover(&digest, recovery_id, &signature).expect("recovers");
        let vector = common::attester_vector();
        let expected_pk = vector["publicKey"].as_str().expect("publicKey");
        assert_eq!(hex::encode(recovered.0), expected_pk, "{key_name}");

        // Omitting the BSB22 commitment from the digest must not recover the attester.
        let uncommitted = attester_digest(
            &loaded.vk_delta_g2,
            &public_input_hash,
            &Groth16Proof {
                a: &compressed.a,
                b: &compressed.b,
                c: &compressed.c,
                commitment: None,
            },
        )
        .expect("digest");
        if let Ok(other) = secp256k1_recover(&uncommitted, recovery_id, &signature) {
            assert_ne!(hex::encode(other.0), expected_pk, "{key_name}");
        }
    }
}

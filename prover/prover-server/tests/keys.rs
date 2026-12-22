//! Key downloads are checked against the lockfile, and a key a request waits
//! on is loaded before the keys ahead of it.

mod common;

use std::{collections::HashMap, time::Duration};

use common::serve_files;
use serde_json::json;
use sha2::{Digest, Sha256};
use spr_prover_server::{
    proving::keys::{KeyLock, KeyStore, KeyTiming},
    Error,
};

/// A lockfile pair serving `names`, each pinned to `bytes`.
fn lock(names: &[&str], bytes: &[u8], base_url: &str) -> KeyLock {
    parse(names, bytes, base_url, &"00".repeat(32)).expect("lock parses")
}

/// As `lock`, with `gnark_sha256` as the key hash `proving-keys.lock` pins.
fn parse(
    names: &[&str],
    bytes: &[u8],
    base_url: &str,
    gnark_sha256: &str,
) -> Result<KeyLock, String> {
    let zopro: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| {
            (
                format!("{name}.key"),
                json!({
                    "file": format!("{name}.zopro"),
                    "size": bytes.len(),
                    "sha256": hex::encode(Sha256::digest(bytes)),
                    "key_sha256": "00".repeat(32),
                }),
            )
        })
        .collect();
    let gnark: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| {
            (
                format!("{name}.key"),
                json!({ "size": 1, "sha256": gnark_sha256 }),
            )
        })
        .collect();
    KeyLock::parse(
        &json!({ "prefix": "p", "baseUrl": base_url, "keys": zopro }).to_string(),
        &json!({ "prefix": "p", "keys": gnark }).to_string(),
    )
}

#[test]
fn a_zopro_key_built_from_another_gnark_key_than_the_pinned_one_is_refused() {
    let refused = parse(&["k_1_1"], b"x", "http://127.0.0.1:1", &"11".repeat(32)).err();
    assert_eq!(
        refused.as_deref(),
        Some("k_1_1.key: key_sha256 is not the sha256 of proving-keys.lock")
    );
}

async fn fetch_error(served: &[u8], pinned: &[u8]) -> String {
    let files = serve_files(HashMap::from([("k_1_1.zopro".to_owned(), served.to_vec())])).await;
    let lock = lock(&["k_1_1"], pinned, &files.url);
    let entry = lock.entries().first().expect("one entry");
    let result = lock.download(entry).fetch(&reqwest::Client::new()).await;
    match result {
        Ok(_) => panic!("{served:?} passed the pin of {pinned:?}"),
        Err(reason) => reason,
    }
}

#[tokio::test]
async fn a_download_shorter_than_the_pin_is_rejected() {
    let reason = fetch_error(b"four", b"three").await;
    assert_eq!(reason, "the body is not the 5 bytes the lockfile pins");
}

#[tokio::test]
async fn a_download_longer_than_the_pin_is_rejected() {
    let reason = fetch_error(b"three", b"four").await;
    assert_eq!(reason, "the body is not the 4 bytes the lockfile pins");
}

#[tokio::test]
async fn a_download_with_another_sha256_is_rejected() {
    let reason = fetch_error(b"abcd", b"abce").await;
    assert_eq!(reason, "sha256 differs from the lockfile");
}

#[tokio::test]
async fn bytes_that_match_the_pins_but_are_no_key_fail_to_load() {
    let files = serve_files(HashMap::from([(
        "k_1_1.zopro".to_owned(),
        b"abcd".to_vec(),
    )]))
    .await;
    let lock = lock(&["k_1_1"], b"abcd", &files.url);
    let entry = lock.entries().first().expect("one entry");
    let verified = lock
        .download(entry)
        .fetch(&reqwest::Client::new())
        .await
        .unwrap_or_else(|reason| panic!("pinned bytes are refused: {reason}"));
    assert!(verified.load().is_err());
}

#[tokio::test]
async fn requested_keys_load_before_the_keys_ahead_of_them_in_request_order() {
    let files = serve_files(HashMap::new()).await;
    let keys = KeyStore::new(
        lock(&["a_1_1", "b_1_1", "c_1_1", "d_1_1"], b"x", &files.url),
        KeyTiming::default(),
    );
    let mut waiting = Vec::new();
    for name in ["d_1_1", "c_1_1", "d_1_1"] {
        let keys = std::sync::Arc::clone(&keys);
        waiting.push(tokio::spawn(async move { keys.get(name).await.err() }));
        // Each request registers before the next one and before the loader.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::spawn(std::sync::Arc::clone(&keys).load_all(reqwest::Client::new()));
    for task in waiting {
        assert!(matches!(
            task.await.expect("task"),
            Some(Error::ProvingKeyUnavailable(_))
        ));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let requested = files.requested.lock().expect("log").clone();
    assert_eq!(
        requested,
        ["d_1_1.zopro", "c_1_1.zopro", "a_1_1.zopro", "b_1_1.zopro"]
    );
}

#[tokio::test]
async fn a_failed_key_answers_unavailable_until_it_is_retried() {
    let files = serve_files(HashMap::new()).await;
    let keys = KeyStore::new(lock(&["a_1_1"], b"x", &files.url), KeyTiming::default());
    tokio::spawn(std::sync::Arc::clone(&keys).load_all(reqwest::Client::new()));
    for _ in 0..2 {
        assert_eq!(
            keys.get("a_1_1").await.err(),
            Some(Error::ProvingKeyUnavailable("a_1_1".into()))
        );
    }
    assert_eq!(files.requested.lock().expect("log").len(), 1);
}

#[tokio::test]
async fn a_failed_key_is_downloaded_again_after_the_retry_delay() {
    let files = serve_files(HashMap::new()).await;
    let timing = KeyTiming {
        retry: Duration::from_millis(100),
        ..KeyTiming::default()
    };
    let keys = KeyStore::new(lock(&["a_1_1"], b"x", &files.url), timing);
    tokio::spawn(std::sync::Arc::clone(&keys).load_all(reqwest::Client::new()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while files.requested.lock().expect("log").len() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the failed key was not retried"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Without a retry delay every failed key is due at once, so lockfile order
/// alone would only ever retry the first key.
#[tokio::test]
async fn a_requested_key_that_failed_is_retried_before_the_keys_ahead_of_it() {
    let files = serve_files(HashMap::new()).await;
    let timing = KeyTiming {
        retry: Duration::ZERO,
        ..KeyTiming::default()
    };
    let keys = KeyStore::new(lock(&["a_1_1", "b_1_1"], b"x", &files.url), timing);
    tokio::spawn(std::sync::Arc::clone(&keys).load_all(reqwest::Client::new()));
    let downloads = || {
        let requested = files.requested.lock().expect("log");
        requested
            .iter()
            .filter(|file| *file == "b_1_1.zopro")
            .count()
    };
    let unavailable = Some(Error::ProvingKeyUnavailable("b_1_1".into()));
    // Pending, so the request waits for the first download to fail.
    assert_eq!(keys.get("b_1_1").await.err(), unavailable);
    assert_eq!(downloads(), 1);
    assert_eq!(keys.get("b_1_1").await.err(), unavailable);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while downloads() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the requested key was not retried"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_request_for_a_key_still_loading_answers_proving_key_loading() {
    let timing = KeyTiming {
        wait: Duration::from_millis(50),
        ..KeyTiming::default()
    };
    // No loader runs, so the key stays pending.
    let keys = KeyStore::new(lock(&["a_1_1"], b"x", "http://127.0.0.1:1"), timing);
    assert_eq!(
        keys.get("a_1_1").await.err(),
        Some(Error::ProvingKeyLoading("a_1_1".into()))
    );
}

#[tokio::test]
async fn embedded_lockfile_serves_core_and_all_eddsa_keys() {
    let lock = KeyLock::embedded().expect("embedded lockfiles");
    assert_eq!(lock.entries().len(), 91);

    let gnark: serde_json::Value = serde_json::from_str(include_str!(
        "../../server/prover/provingkeys/proving-keys.lock"
    ))
    .expect("proving-keys.lock");
    let eddsa_names: Vec<String> = gnark["keys"]
        .as_object()
        .expect("keys object")
        .keys()
        .filter(|name| name.contains("eddsa"))
        .map(|name| name.strip_suffix(".key").unwrap_or(name).to_owned())
        .collect();
    assert_eq!(eddsa_names.len(), 50);
    let refs: Vec<&str> = eddsa_names.iter().map(String::as_str).collect();
    assert_eq!(
        KeyLock::embedded()
            .expect("embedded lockfiles")
            .only(&refs)
            .entries()
            .len(),
        eddsa_names.len(),
        "every eddsa key in proving-keys.lock must be served"
    );

    let keys = KeyStore::new(
        lock,
        KeyTiming {
            wait: Duration::from_millis(10),
            ..KeyTiming::default()
        },
    );
    assert_eq!(
        keys.get("transfer_ring_2_2").await.err(),
        Some(Error::ProvingKeyNotServed("transfer_ring_2_2".into()))
    );
    assert_eq!(
        keys.get("merge_ring_8_1").await.err(),
        Some(Error::ProvingKeyNotServed("merge_ring_8_1".into()))
    );
}

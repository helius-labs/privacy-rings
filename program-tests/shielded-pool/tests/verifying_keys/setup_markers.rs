//! groth16-solana exports a setup marker next to every generated verifying key,
//! and `zolana vks check` reads those markers back from a deployed program. The
//! markers sit in dependency crates (`spr-interface`, `spr-tree`), so this
//! reads the built `.so` (run `just build-programs` first) and expects exactly
//! one production marker per committed verifying key, each carrying the
//! proving-key sha256 its generated file pins.

use groth16_solana::vk::setup::find_setup_txts;

fn program_path() -> String {
    std::env::var("SHIELDED_POOL_PROGRAM_PATH").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/deploy/shielded_pool_program.so"
        )
        .to_string()
    })
}

#[test]
fn every_verifying_key_marker_is_in_the_program_binary() {
    let path = program_path();
    let binary = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read {path} (run just build-programs): {e}"));
    let mut found: Vec<([u8; 32], bool)> = find_setup_txts(&binary)
        .expect("vk setup markers parse")
        .into_iter()
        .map(|marker| (marker.proving_key_sha256, marker.insecure_test_setup))
        .collect();
    found.sort();
    let mut expected: Vec<([u8; 32], bool)> = spr_interface::verifying_keys::PROVING_KEY_SHA256S
        .iter()
        .chain(spr_tree::nullifier_tree::verify::verifying_keys::PROVING_KEY_SHA256S)
        .map(|(_, sha256)| (*sha256, false))
        .collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn the_test_program_explicitly_enables_the_confidential_eddsa_keys() {
    let path = program_path();
    let binary = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("read {path} (run just build-test-programs): {error}"));
    let feature = shielded_pool_program::circuit_features::CONFIDENTIAL_EDDSA;
    assert!(
        feature.enabled,
        "the host tests must enable confidential-eddsa"
    );
    let mut found = feature_gate::find_features(&binary).expect("feature markers parse");
    found.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        found,
        vec![
            feature_gate::FeatureInfo {
                name: feature.name.into(),
                enabled: true,
                proving_key_sha256s: feature.proving_key_sha256s.to_vec(),
            },
            feature_gate::FeatureInfo {
                name: feature_gate::features::UNATTESTED_PROOFS.into(),
                enabled: false,
                proving_key_sha256s: Vec::new(),
            },
        ],
        "the SBF test binary must be built with confidential-eddsa and without unattested-proofs"
    );
}

/// The test build exports the insecure test attester, which `zolana vks check`
/// refuses, so a test build cannot pass the devnet deploy's check.
#[test]
fn the_test_program_exports_the_test_attester() {
    let path = program_path();
    let binary = std::fs::read(&path)
        .unwrap_or_else(|error| panic!("read {path} (run just build-test-programs): {error}"));
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../../test-vectors/attester.json")).unwrap();
    let key = hex::decode(vector["publicKey"].as_str().unwrap()).unwrap();
    let marker = [&spr_interface::attester::ATTESTER_MARKER_PREFIX[..], &key].concat();
    assert_eq!(
        binary
            .windows(marker.len())
            .filter(|w| *w == marker)
            .count(),
        1
    );
}

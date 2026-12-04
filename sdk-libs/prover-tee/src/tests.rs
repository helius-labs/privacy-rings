use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    Serializable,
};
use serde::Deserialize;

use super::{
    encryption::{decrypt_response, request_aad},
    verify,
    verify::report_data,
    Attestation, EncryptedRequest, Platform, PlatformPolicy, TeeError, TeePolicy, TeePolicyFile,
    HPKE_INFO, RESPONSE_EXPORT,
};

const VECTORS: &str = include_str!("../../../prover/tee/testdata/vectors.json");

fn nitro_policy() -> serde_json::Value {
    serde_json::json!({
        "platform": "aws-nitro",
        "measurements": [{"pcr0": "01".repeat(48), "pcr1": "02".repeat(48), "pcr2": "03".repeat(48)}],
        "gpu": "optional",
        "max_age_secs": 60,
    })
}

#[derive(Deserialize)]
struct LiveFixture {
    captured_at: u64,
    nonce: String,
    attestation: serde_json::Value,
}

/// A live Nitro enclave's answer, signed by the real AWS chain.
#[test]
fn the_live_nitro_enclave_passes_the_aws_chain_and_its_pinned_image() {
    let fixture: LiveFixture = serde_json::from_str(include_str!(
        "../../../prover/tee/testdata/nitro_live_attestation.json"
    ))
    .unwrap();
    let nonce = bytes::<32>(&fixture.nonce);
    let attestation =
        || serde_json::from_value::<Attestation>(fixture.attestation.clone()).unwrap();
    let file: TeePolicyFile = serde_json::from_str(include_str!(
        "../../../prover/tee/testdata/nitro_live_policy.json"
    ))
    .unwrap();
    let policy = file.deployment.unwrap();
    let prover = verify(attestation(), &policy, &nonce, fixture.captured_at).unwrap();
    assert_eq!(prover.platform, Platform::AwsNitro);
    assert!(verify(attestation(), &policy, &[0; 32], fixture.captured_at).is_err());

    let pinned = |key: [u8; 32]| {
        let mut policy = policy.clone();
        let PlatformPolicy::AwsNitro(pins) = &mut policy.pins;
        pins.hpke_public_key = Some(key);
        verify(attestation(), &policy, &nonce, fixture.captured_at)
    };
    assert!(pinned(prover.hpke_public_key).is_ok());
    assert!(matches!(pinned([0; 32]), Err(TeeError::HpkeKeyMismatch)));
}

#[test]
fn a_nitro_key_pin_is_optional_and_written_only_when_set() {
    let key = "ab".repeat(32);
    let mut policy = nitro_policy();
    let unpinned = TeePolicy::from_json(&policy.to_string()).unwrap();
    assert!(serde_json::to_value(&unpinned)
        .unwrap()
        .get("hpke_public_key")
        .is_none());
    policy["hpke_public_key"] = key.clone().into();
    let pinned = TeePolicy::from_json(&policy.to_string()).unwrap();
    assert!(matches!(
        pinned.pins(),
        PlatformPolicy::AwsNitro(pins) if pins.hpke_public_key == Some([0xab; 32])
    ));
    assert_eq!(
        serde_json::to_value(&pinned).unwrap()["hpke_public_key"],
        key
    );
    for refused in [
        serde_json::Value::Null,
        "ab".repeat(31).into(),
        "AB".repeat(32).into(),
        7.into(),
    ] {
        policy["hpke_public_key"] = refused;
        assert!(matches!(
            TeePolicy::from_json(&policy.to_string()),
            Err(TeeError::Policy(_))
        ));
    }
}

#[test]
fn a_policy_names_its_platform_and_only_that_platforms_pins() {
    let nitro = nitro_policy();
    let parsed = TeePolicy::from_json(&nitro.to_string()).unwrap();
    assert_eq!(nitro["platform"], parsed.platform().as_str());

    let refused = |key: &str, value: serde_json::Value| {
        let mut edited = nitro.clone();
        match value {
            serde_json::Value::Null => edited.as_object_mut().unwrap().remove(key),
            value => edited.as_object_mut().unwrap().insert(key.into(), value),
        };
        assert!(
            matches!(
                TeePolicy::from_json(&edited.to_string()),
                Err(TeeError::Policy(_))
            ),
            "{key}"
        );
    };
    refused("app_id", "00".repeat(20).into());
    refused("platform", "dstack-tdx".into());
    refused("platform", "amd-sev-snp".into());
    refused("platform", serde_json::Value::Null);
    refused("unknown", true.into());
}

#[test]
fn every_parse_path_refuses_a_gpu_the_platform_cannot_attest() {
    let mut policy = nitro_policy();
    policy["gpu"] = "required".into();
    assert!(matches!(
        TeePolicy::from_json(&policy.to_string()),
        Err(TeeError::Policy(_))
    ));
    assert!(serde_json::from_value::<TeePolicy>(policy.clone()).is_err());
    let file = serde_json::json!({ "deployment": policy });
    assert!(serde_json::from_value::<TeePolicyFile>(file.clone()).is_err());
    for json in [policy.to_string(), file.to_string()] {
        assert!(matches!(
            TeePolicy::from_file_json(&json),
            Err(TeeError::Policy(_))
        ));
    }
}

#[test]
fn a_policy_file_is_a_pin_file_or_a_bare_policy() {
    let bare_json = nitro_policy().to_string();
    let bare = TeePolicy::from_file_json(&bare_json).unwrap();
    let pinned = TeePolicy::from_file_json(&format!(r#"{{"deployment":{bare_json}}}"#)).unwrap();
    assert_eq!(bare, pinned);
    assert_eq!(bare, TeePolicy::from_json(&bare_json).unwrap());

    let refusal = |json: &str| match TeePolicy::from_file_json(json) {
        Err(TeeError::Policy(reason)) => reason,
        other => panic!("{json} gave {other:?}"),
    };
    assert!(refusal(r#"{"deployment":null}"#).contains("pins no deployment"));
    let typo = r#"{"deployment":{"platform":"aws-nitro","measurements":7}}"#;
    assert!(refusal(typo).starts_with("pin file"));
    assert!(refusal(&bare_json.replacen("\"gpu\"", "\"gpus\"", 1)).contains("`gpu"));
    refusal("not json");
}

#[test]
fn the_published_deployment_pins_load() {
    for pin in [
        include_str!("../../../prover/tee/deployments/devnet-e-v0.6.0-alpha.json"),
        include_str!("../../../prover/tee/deployments/mainnet-v0.6.0-alpha.json"),
    ] {
        assert_eq!(
            TeePolicy::from_file_json(pin).unwrap().platform(),
            Platform::AwsNitro
        );
    }
}

#[test]
fn mainnet_evidence_matches_the_measured_build_and_refuses_devnet_and_changed_bindings() {
    let fixture: LiveFixture = serde_json::from_str(include_str!(
        "../../../prover/tee/testdata/mainnet_tee_2_attestation.json"
    ))
    .unwrap();
    let nonce = bytes::<32>(&fixture.nonce);
    let attestation =
        || serde_json::from_value::<Attestation>(fixture.attestation.clone()).unwrap();
    let policy = TeePolicy::from_file_json(include_str!(
        "../../../prover/tee/deployments/mainnet-v0.6.0-alpha.json"
    ))
    .unwrap();
    let attested = verify(attestation(), &policy, &nonce, fixture.captured_at).unwrap();
    assert_eq!(attested.platform, Platform::AwsNitro);
    assert!(matches!(
        verify(
            attestation(),
            &TeePolicy::from_file_json(include_str!(
                "../../../prover/tee/deployments/devnet-e-v0.6.0-alpha.json"
            ))
            .unwrap(),
            &nonce,
            fixture.captured_at
        ),
        Err(TeeError::EnclaveMeasurementNotAllowed)
    ));
    let mut changed = policy.clone();
    let PlatformPolicy::AwsNitro(pins) = &mut changed.pins;
    pins.hpke_public_key = Some([0; 32]);
    assert!(matches!(
        verify(attestation(), &changed, &nonce, fixture.captured_at),
        Err(TeeError::HpkeKeyMismatch)
    ));
    assert!(matches!(
        verify(attestation(), &policy, &[0; 32], fixture.captured_at),
        Err(TeeError::NitroDocument(_))
    ));
    assert!(verify(
        attestation(),
        &policy,
        &nonce,
        fixture.captured_at + 2 * 86_400
    )
    .is_err());
    let published = TeePolicy::from_file_json(include_str!(
        "../../../prover/tee/deployments/mainnet-v0.6.0-alpha.json"
    ))
    .unwrap();
    assert_eq!(policy, published);
    let measured: serde_json::Value = serde_json::from_str(include_str!(
        "../../../prover/tee/deployments/mainnet-v0.6.0-alpha-measurements.json"
    ))
    .unwrap();
    let PlatformPolicy::AwsNitro(pins) = policy.pins();
    assert_eq!(
        pins.measurements,
        vec![super::NitroMeasurement {
            pcr0: bytes::<48>(measured["PCR0"].as_str().unwrap()),
            pcr1: bytes::<48>(measured["PCR1"].as_str().unwrap()),
            pcr2: bytes::<48>(measured["PCR2"].as_str().unwrap())
        }]
    );
    let devnet: LiveFixture = serde_json::from_str(include_str!(
        "../../../prover/tee/testdata/devnet_e_tee_1_attestation.json"
    ))
    .unwrap();
    assert!(matches!(
        verify(
            serde_json::from_value(devnet.attestation).unwrap(),
            &policy,
            &bytes::<32>(&devnet.nonce),
            devnet.captured_at
        ),
        Err(TeeError::EnclaveMeasurementNotAllowed)
    ));
}

#[derive(Deserialize)]
struct Vectors {
    ikm: String,
    hpke_public_key: String,
    nonce: String,
    report_data_no_gpu: String,
    method: String,
    request_uri: String,
    enc: String,
    ciphertext: String,
    plaintext: String,
    response_key: String,
    response_status: u16,
    response_body: String,
    encrypted_response: String,
    aad_cases: Vec<AadCase>,
}

#[derive(Deserialize)]
struct AadCase {
    method: String,
    request_target: String,
    aad: String,
}

#[test]
fn the_aad_drops_every_credential_as_the_go_prover_does() {
    let v: Vectors = serde_json::from_str(VECTORS).unwrap();
    assert!(!v.aad_cases.is_empty());
    for case in v.aad_cases {
        assert_eq!(
            request_aad(&case.method, &case.request_target),
            case.aad,
            "{}",
            case.request_target
        );
    }
}

fn bytes<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

#[test]
fn report_data_matches_the_go_prover() {
    let v: Vectors = serde_json::from_str(VECTORS).unwrap();
    let nonce = bytes::<32>(&v.nonce);
    let key = bytes::<32>(&v.hpke_public_key);
    assert_eq!(
        hex::encode(report_data(&nonce, &key)),
        v.report_data_no_gpu
    );
}

/// Decrypts what the Go prover's own client half encrypted, so suite, info, AAD,
/// exporter label and response framing agree across the two implementations.
#[test]
fn encryption_interoperates_with_the_go_prover() {
    let v: Vectors = serde_json::from_str(VECTORS).unwrap();
    let (private_key, public_key) = X25519HkdfSha256::derive_keypair(&hex::decode(&v.ikm).unwrap());
    assert_eq!(hex::encode(public_key.to_bytes()), v.hpke_public_key);

    let encapped =
        <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&hex::decode(&v.enc).unwrap()).unwrap();
    let mut receiver = hpke::setup_receiver::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private_key,
        &encapped,
        HPKE_INFO,
    )
    .unwrap();
    let aad = request_aad(&v.method, &v.request_uri);
    let plaintext = receiver
        .open(&hex::decode(&v.ciphertext).unwrap(), aad.as_bytes())
        .unwrap();
    assert_eq!(plaintext, v.plaintext.as_bytes());
    let mut response_key = [0u8; 32];
    receiver.export(RESPONSE_EXPORT, &mut response_key).unwrap();
    assert_eq!(hex::encode(response_key), v.response_key);

    let (status, body) =
        decrypt_response(&response_key, &hex::decode(&v.encrypted_response).unwrap()).unwrap();
    assert_eq!(
        (status, body.as_slice()),
        (v.response_status, v.response_body.as_bytes())
    );
}

#[test]
fn an_encrypted_request_decrypts_only_on_its_route() {
    let v: Vectors = serde_json::from_str(VECTORS).unwrap();
    let (private_key, public_key) = X25519HkdfSha256::derive_keypair(&hex::decode(&v.ikm).unwrap());
    let encrypted = EncryptedRequest::encrypt(
        &public_key.to_bytes().into(),
        "GET",
        "/prove/merge/status?jobId=a",
        b"",
    )
    .unwrap();
    let open_on = |uri: &str| {
        let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(
            &hex::decode(&encrypted.enc).unwrap(),
        )
        .unwrap();
        let mut receiver = hpke::setup_receiver::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &private_key,
            &encapped,
            HPKE_INFO,
        )
        .unwrap();
        receiver
            .open(&encrypted.body, format!("GET {uri}").as_bytes())
            .is_ok()
    };
    assert!(open_on("/prove/merge/status?jobId=a"));
    assert!(!open_on("/prove/merge/status?jobId=b"));
}

#[test]
fn encrypted_responses_reject_tampering_and_truncation() {
    let v: Vectors = serde_json::from_str(VECTORS).unwrap();
    let key = bytes::<32>(&v.response_key);
    let encrypted = hex::decode(&v.encrypted_response).unwrap();
    assert_eq!(encrypted.len(), 12 + 2 + v.response_body.len() + 16);
    for offset in [0, 12, encrypted.len() - 1] {
        let mut tampered = encrypted.clone();
        tampered[offset] ^= 1;
        assert!(decrypt_response(&key, &tampered).is_err());
    }
    for end in 0..encrypted.len() {
        assert!(decrypt_response(&key, &encrypted[..end]).is_err());
    }
    assert!(decrypt_response(&key, &encrypted[12..]).is_err());
    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    assert!(decrypt_response(&wrong_key, &encrypted).is_err());
}

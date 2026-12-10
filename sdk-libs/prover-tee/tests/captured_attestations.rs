//! Documents captured from live enclaves, signed by the real AWS chain. They
//! answered `v1` sessions, so their report data binds a `v1` key: each one
//! passes every check that comes before the report data and fails there.

use serde::Deserialize;
use spr_prover_tee::{
    inspect, verify, Attestation, NitroMeasurement, TeeError, TeePolicy, HPKE_PUBLIC_KEY_LEN,
};

const NITRO_LIVE: &str = include_str!("../../../prover/tee/testdata/nitro_live_attestation.json");
const NITRO_LIVE_PIN: &str = include_str!("../../../prover/tee/testdata/nitro_live_policy.json");
const MAINNET: &str = include_str!("../../../prover/tee/testdata/mainnet_tee_2_attestation.json");
const MAINNET_PIN: &str = include_str!("../../../prover/tee/deployments/mainnet-v0.6.0-alpha.json");
const MAINNET_MEASURED: &str =
    include_str!("../../../prover/tee/deployments/mainnet-v0.6.0-alpha-measurements.json");
const DEVNET: &str = include_str!("../../../prover/tee/testdata/devnet_e_tee_1_attestation.json");
const DEVNET_PIN: &str = include_str!("../../../prover/tee/deployments/devnet-e-v0.6.0-alpha.json");
const DAY: u64 = 86_400;

#[derive(Deserialize)]
struct Capture {
    captured_at: u64,
    #[serde(with = "hex")]
    nonce: [u8; 32],
    attestation: CapturedAttestation,
}

#[derive(Deserialize)]
struct CapturedAttestation {
    evidence: CapturedEvidence,
}

#[derive(Deserialize)]
struct CapturedEvidence {
    #[serde(with = "hex")]
    document: Vec<u8>,
}

#[derive(Deserialize)]
struct Pin {
    deployment: PinnedDeployment,
}

#[derive(Deserialize)]
struct PinnedDeployment {
    measurements: Vec<NitroMeasurement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct Measured {
    #[serde(with = "hex")]
    pcr0: [u8; 48],
    #[serde(with = "hex")]
    pcr1: [u8; 48],
    #[serde(with = "hex")]
    pcr2: [u8; 48],
}

impl Capture {
    fn read(json: &str) -> Self {
        serde_json::from_str(json).unwrap()
    }

    /// The captured document under a `v2` key, which its report data cannot bind.
    fn attestation(&self) -> Attestation {
        Attestation::nitro(
            [0x22; HPKE_PUBLIC_KEY_LEN],
            self.attestation.evidence.document.clone(),
        )
    }
}

/// The measurements of a `v1` deployment pin, read without its `v1` fields.
fn pinned_policy(pin: &str) -> TeePolicy {
    let pin: Pin = serde_json::from_str(pin).unwrap();
    TeePolicy::new(pin.deployment.measurements)
}

#[test]
fn the_live_enclave_passes_the_aws_chain_and_its_pinned_image() {
    let capture = Capture::read(NITRO_LIVE);
    let policy = pinned_policy(NITRO_LIVE_PIN);
    let attested = inspect(&capture.attestation(), capture.captured_at).unwrap();
    assert_eq!(policy.measurements, vec![attested.identity.measurement]);
    assert!(matches!(
        verify(
            &capture.attestation(),
            &policy,
            &capture.nonce,
            capture.captured_at
        ),
        Err(TeeError::ReportDataMismatch)
    ));
    assert!(matches!(
        verify(&capture.attestation(), &policy, &[0; 32], capture.captured_at),
        Err(TeeError::NitroDocument(reason)) if reason.contains("nonce")
    ));
}

#[test]
fn mainnet_evidence_matches_the_measured_build_and_refuses_devnet() {
    let capture = Capture::read(MAINNET);
    let policy = pinned_policy(MAINNET_PIN);
    let measured: Measured = serde_json::from_str(MAINNET_MEASURED).unwrap();
    assert_eq!(
        policy.measurements,
        vec![NitroMeasurement {
            pcr0: measured.pcr0,
            pcr1: measured.pcr1,
            pcr2: measured.pcr2,
        }]
    );
    assert!(matches!(
        verify(
            &capture.attestation(),
            &policy,
            &capture.nonce,
            capture.captured_at
        ),
        Err(TeeError::ReportDataMismatch)
    ));
    assert!(matches!(
        verify(
            &capture.attestation(),
            &pinned_policy(DEVNET_PIN),
            &capture.nonce,
            capture.captured_at
        ),
        Err(TeeError::EnclaveMeasurementNotAllowed)
    ));
    assert!(matches!(
        verify(
            &capture.attestation(),
            &policy,
            &capture.nonce,
            capture.captured_at + 2 * DAY
        ),
        Err(TeeError::NitroDocument(_))
    ));

    let devnet = Capture::read(DEVNET);
    assert!(matches!(
        verify(
            &devnet.attestation(),
            &policy,
            &devnet.nonce,
            devnet.captured_at
        ),
        Err(TeeError::EnclaveMeasurementNotAllowed)
    ));
}

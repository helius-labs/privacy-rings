//! The encrypted exchange with a prover in a TEE: the client verifies the
//! prover's attestation against a policy and encrypts every call to the key
//! it attests; the prover opens the calls and seals the answers.
//!
//! Two wire versions are in service: [`v1`], which the Go prover speaks, and
//! [`v2`], which the Rust prover server speaks. A [`TeePolicy`] is a policy of
//! either, and a client speaks the version of the policy it is given.

#[cfg(feature = "verify")]
mod attestation;
#[cfg(feature = "verify")]
mod dstack;
mod encryption;
mod hex_bytes;
#[cfg(feature = "verify")]
mod nitro;
#[cfg(feature = "verify")]
mod platform;
#[cfg(feature = "verify")]
mod policy;
#[cfg(feature = "verify")]
mod signed;
#[cfg(all(test, feature = "test-fixtures"))]
mod tests;
pub mod v1;
pub mod v2;
#[cfg(feature = "verify")]
mod verify;
#[cfg(feature = "verify")]
mod versions;

pub use encryption::{
    decrypt_response, request_aad, request_route, seal_response, EncryptedRequest, HpkeKey,
    OpenedRequest, ProverKeyPair,
};
#[cfg(feature = "test-fixtures")]
pub use nitro::{fixture as nitro_fixture, fixture::Fixture as NitroFixture};
#[cfg(feature = "verify")]
pub use nitro::{NitroIdentity, NitroMeasurement};
#[cfg(feature = "verify")]
pub use platform::Anchors;
#[cfg(feature = "verify")]
pub use signed::{
    FreshnessPayload, FreshnessSigners, PolicySignature, PolicySigners, ReleasePayload, SignedPart,
    SignedPolicyFile, VerifiedPolicy, FRESHNESS_DOMAIN, MAX_CLOCK_SKEW_SECS,
    MAX_SIGNED_POLICY_BYTES, RELEASE_DOMAIN,
};
#[cfg(feature = "verify")]
pub use versions::{AttestedProver, TeePolicy, TeePolicyFile};

use thiserror::Error;

pub const ATTESTATION_PATH: &str = "/attestation";
pub const HEADER_VERSION: &str = "Spr-Tee";
pub const HEADER_ENC: &str = "Spr-Tee-Enc";
/// Carries the encrypted bytes of a GET, fetch refuses a GET body.
pub const HEADER_CIPHERTEXT: &str = "Spr-Tee-Ciphertext";
pub const NONCE_SIZE: usize = 32;
pub const MAX_ATTESTATION_BYTES: usize = 1 << 20;
/// The query parameter that may carry the API key; the AAD leaves it out.
pub const API_KEY_PARAM: &str = "api-key";
/// The largest integer a policy or document may carry: `Number.MAX_SAFE_INTEGER`,
/// the largest the TS client reads exactly.
#[cfg(feature = "verify")]
pub const MAX_INTEGER: u64 = (1 << 53) - 1;

/// Why the prover was not trusted with a request.
#[derive(Clone, Debug, Error)]
#[non_exhaustive]
pub enum TeeError {
    #[error("prover client has no TEE policy")]
    NoPolicy,
    #[error("TEE policy is malformed, {0}")]
    Policy(String),
    #[error("signed TEE policy refused, {0}")]
    SignedPolicy(&'static str),
    #[error("attestation is malformed, {0}")]
    MalformedAttestation(String),
    #[error("TDX quote verification failed, {0}")]
    Quote(String),
    #[error("Nitro attestation document verification failed, {0}")]
    NitroDocument(String),
    #[error("prover attests as {got}, the policy requires {expected}")]
    PlatformMismatch { expected: String, got: String },
    #[error("TCB status {status} is not allowed")]
    TcbStatus { status: String },
    #[error("MRTD and RTMR0 to RTMR2 match no allowed OS measurement")]
    MeasurementNotAllowed,
    #[error("PCR0 to PCR2 match no allowed enclave image")]
    EnclaveMeasurementNotAllowed,
    #[error("RTMR3 event log does not replay to the quoted RTMR3")]
    EventLogMismatch,
    #[error("runtime event {0} is missing or repeated")]
    RuntimeEvent(&'static str),
    #[error("app id {0} does not match the policy")]
    AppIdMismatch(String),
    #[error("compose hash {0} is not allowed")]
    ComposeHashNotAllowed(String),
    #[error("OS image hash {0} is not allowed")]
    OsImageNotAllowed(String),
    #[error("key provider does not match the policy KMS")]
    KeyProviderMismatch,
    #[error("prover HPKE key does not match the policy")]
    HpkeKeyMismatch,
    #[error("evidence report_data does not match the session nonce and key")]
    ReportDataMismatch,
    #[error("policy requires GPU evidence and the prover sent none")]
    GpuEvidenceMissing,
    #[error("encrypted exchange failed, {0}")]
    Encryption(&'static str),
    #[error("prover answered {status} without encryption")]
    UnencryptedResponse { status: u16 },
}

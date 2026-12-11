//! The encrypted exchange with a prover in an AWS Nitro Enclave: the client
//! verifies the enclave's attestation against a signed policy and encrypts
//! every call to the key it attests; the prover opens the calls and seals
//! the answers.

mod attestation;
mod encryption;
mod hex_bytes;
#[cfg(feature = "verify")]
mod nitro;
#[cfg(feature = "verify")]
mod policy;
#[cfg(feature = "verify")]
mod signed;
#[cfg(feature = "verify")]
mod verify;

pub use attestation::{report_data, Attestation, NitroEvidence};
pub use encryption::{
    decrypt_response, request_aad, request_route, seal_response, EncryptedRequest, OpenedRequest,
    ProverKeyPair,
};
#[cfg(feature = "test-fixtures")]
pub use nitro::{fixture as nitro_fixture, fixture::Fixture as NitroFixture};
#[cfg(feature = "verify")]
pub use nitro::{NitroIdentity, NitroMeasurement};
#[cfg(feature = "verify")]
pub use policy::{TeePolicy, TeePolicyFile};
#[cfg(feature = "verify")]
pub use signed::{
    FreshnessPayload, FreshnessSigners, PolicySignature, PolicySigners, ReleasePayload, SignedPart,
    SignedPolicyFile, VerifiedPolicy, FRESHNESS_DOMAIN, MAX_CLOCK_SKEW_SECS,
    MAX_SIGNED_POLICY_BYTES, RELEASE_DOMAIN,
};
#[cfg(feature = "verify")]
pub use verify::{
    inspect, inspect_with, verify, verify_with, Anchors, AttestedIdentity, AttestedProver,
};

use thiserror::Error;

pub const ATTESTATION_PATH: &str = "/attestation";
pub const HEADER_VERSION: &str = "Spr-Tee";
pub const HEADER_ENC: &str = "Spr-Tee-Enc";
/// Carries the encrypted bytes of a GET, fetch refuses a GET body.
pub const HEADER_CIPHERTEXT: &str = "Spr-Tee-Ciphertext";
pub const VERSION: &str = "v2";
pub const NONCE_SIZE: usize = 32;
pub const MAX_ATTESTATION_BYTES: usize = 1 << 20;
/// An X-Wing public key.
pub const HPKE_PUBLIC_KEY_LEN: usize = 1216;
/// An X-Wing encapsulated key, sent in `Spr-Tee-Enc`.
pub const ENC_LEN: usize = 1120;

/// The key requests are encrypted to.
pub type HpkePublicKey = [u8; HPKE_PUBLIC_KEY_LEN];

// Domain separation for every hash and HPKE context the protocol binds.
const REPORT_DOMAIN: &[u8] = b"zolana/prover-tee/v2/report";
const HPKE_INFO: &[u8] = b"zolana/prover-tee/v2";
const RESPONSE_EXPORT: &[u8] = b"zolana/prover-tee/v2/response";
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
    #[error("Nitro attestation document verification failed, {0}")]
    NitroDocument(String),
    #[error("PCR0 to PCR2 match no allowed enclave image")]
    EnclaveMeasurementNotAllowed,
    #[error("prover HPKE key does not match the policy")]
    HpkeKeyMismatch,
    #[error("document report_data does not match the session nonce and key")]
    ReportDataMismatch,
    #[error("encrypted exchange failed, {0}")]
    Encryption(&'static str),
    #[error("prover answered {status} without encryption")]
    UnencryptedResponse { status: u16 },
}

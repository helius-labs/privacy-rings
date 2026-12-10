//! Every way a request fails, each with its own code and HTTP status.

use std::time::Duration;

use http::StatusCode;

use crate::proving::keys::KEY_RETRY;

/// The variants before `UnknownProvingKey` fail before decryption and answer
/// in plaintext; the rest answer inside the encrypted response, except
/// `ResponseEncryptionFailed`, which answers in plaintext because encrypting
/// failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the API key is missing or wrong")]
    Unauthorized,
    #[error("no route {0}")]
    NotFound(String),
    #[error("the request to an encrypted route has no Spr-Tee header")]
    TeeRequired,
    #[error("Spr-Tee is not {}", spr_prover_tee::VERSION)]
    TeeVersionUnsupported,
    #[error("Spr-Tee-Enc is missing")]
    TeeEncMissing,
    #[error("Spr-Tee-Enc is not {} bytes of hex", spr_prover_tee::ENC_LEN)]
    TeeEncMalformed,
    #[error("the GET has no Spr-Tee-Ciphertext")]
    TeeCiphertextMissing,
    #[error("Spr-Tee-Ciphertext is not hex")]
    TeeCiphertextMalformed,
    #[error("the body exceeds the largest encrypted body")]
    TeeBodyTooLarge,
    #[error("the request does not decrypt")]
    TeeDecryptionFailed,
    #[error("the request body did not arrive in time")]
    RequestTimeout,
    #[error("the nonce is not 32 bytes of hex")]
    InvalidNonce,
    #[error("too many attestation requests in progress")]
    AttestationBusy,
    #[error("no attestation document, {0}")]
    AttestationUnavailable(String),
    #[error("no proving key {0}")]
    UnknownProvingKey(String),
    #[error("the server does not serve proving key {0}")]
    ProvingKeyNotServed(String),
    #[error("the request is for another proving key than {0}")]
    ProvingKeyMismatch(String),
    #[error("proving key {0} failed to download or load")]
    ProvingKeyUnavailable(String),
    #[error("proving key {0} is still loading")]
    ProvingKeyLoading(String),
    #[error("the attester could not sign the proof")]
    AttesterSigningFailed,
    #[error("the request does not parse, {0}")]
    MalformedBody(String),
    #[error(
        "the indexed proof request exceeds {} bytes",
        crate::photon::MAX_INDEXED_BODY
    )]
    IndexedBodyTooLarge,
    #[error("the inputs do not satisfy the circuit, constraint {0}")]
    CircuitUnsatisfied(usize),
    #[error("the proof does not verify, {0}")]
    ProofVerificationFailed(String),
    #[error("the server is at its proving limit")]
    ProverBusy,
    #[error("the server has no indexer, set INDEXER_URL")]
    IndexerUnconfigured,
    #[error("the indexer is behind the request's context slot")]
    IndexerNotReady,
    #[error("the indexer does not answer, {0}")]
    IndexerUnavailable(String),
    #[error("a proof the indexer returned fails a check, {0}")]
    IndexerProofInvalid(String),
    #[error("proving did not finish in time")]
    ProofTimeout,
    #[error("the server keeps no jobs")]
    JobNotFound,
    #[error("the response could not be encrypted")]
    ResponseEncryptionFailed,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::NotFound(_) => "not_found",
            Self::TeeRequired => "tee_required",
            Self::TeeVersionUnsupported => "tee_version_unsupported",
            Self::TeeEncMissing => "tee_enc_missing",
            Self::TeeEncMalformed => "tee_enc_malformed",
            Self::TeeCiphertextMissing => "tee_ciphertext_missing",
            Self::TeeCiphertextMalformed => "tee_ciphertext_malformed",
            Self::TeeBodyTooLarge => "tee_body_too_large",
            Self::TeeDecryptionFailed => "tee_decryption_failed",
            Self::RequestTimeout => "request_timeout",
            Self::InvalidNonce => "invalid_nonce",
            Self::AttestationBusy => "attestation_busy",
            Self::AttestationUnavailable(_) => "attestation_unavailable",
            Self::UnknownProvingKey(_) => "unknown_proving_key",
            Self::ProvingKeyNotServed(_) => "proving_key_not_served",
            Self::ProvingKeyMismatch(_) => "proving_key_mismatch",
            Self::ProvingKeyUnavailable(_) => "proving_key_unavailable",
            Self::ProvingKeyLoading(_) => "proving_key_loading",
            Self::AttesterSigningFailed => "attester_signing_failed",
            Self::MalformedBody(_) => "malformed_body",
            Self::IndexedBodyTooLarge => "indexed_body_too_large",
            Self::CircuitUnsatisfied(_) => "circuit_unsatisfied",
            Self::ProofVerificationFailed(_) => "proof_verification_failed",
            Self::ProverBusy => "prover_busy",
            Self::IndexerUnconfigured => "indexer_unconfigured",
            Self::IndexerNotReady => "indexer_not_ready",
            Self::IndexerUnavailable(_) => "indexer_unavailable",
            Self::IndexerProofInvalid(_) => "indexer_proof_invalid",
            Self::ProofTimeout => "proof_timeout",
            Self::JobNotFound => "job_not_found",
            Self::ResponseEncryptionFailed => "response_encryption_failed",
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::NotFound(_)
            | Self::UnknownProvingKey(_)
            | Self::ProvingKeyNotServed(_)
            | Self::JobNotFound => StatusCode::NOT_FOUND,
            Self::TeeRequired
            | Self::TeeVersionUnsupported
            | Self::TeeEncMissing
            | Self::TeeEncMalformed
            | Self::TeeCiphertextMissing
            | Self::TeeCiphertextMalformed
            | Self::TeeBodyTooLarge
            | Self::TeeDecryptionFailed
            | Self::InvalidNonce
            | Self::ProvingKeyMismatch(_)
            | Self::MalformedBody(_)
            | Self::IndexedBodyTooLarge
            | Self::CircuitUnsatisfied(_) => StatusCode::BAD_REQUEST,
            Self::AttestationBusy | Self::ProverBusy => StatusCode::TOO_MANY_REQUESTS,
            Self::AttestationUnavailable(_)
            | Self::ProvingKeyUnavailable(_)
            | Self::ProvingKeyLoading(_)
            | Self::IndexerUnconfigured
            | Self::IndexerNotReady => StatusCode::SERVICE_UNAVAILABLE,
            Self::AttesterSigningFailed
            | Self::ProofVerificationFailed(_)
            | Self::ResponseEncryptionFailed => StatusCode::INTERNAL_SERVER_ERROR,
            Self::IndexerUnavailable(_) | Self::IndexerProofInvalid(_) => StatusCode::BAD_GATEWAY,
            Self::ProofTimeout | Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
        }
    }

    /// The `Retry-After` the error is sent with.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::AttestationBusy | Self::ProverBusy => Some(Duration::from_secs(1)),
            Self::IndexerNotReady | Self::ProvingKeyLoading(_) => Some(Duration::from_secs(5)),
            Self::ProvingKeyUnavailable(_) => Some(KEY_RETRY),
            _ => None,
        }
    }
}

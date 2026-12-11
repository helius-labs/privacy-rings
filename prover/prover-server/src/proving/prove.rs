//! Proving a direct proof request with a loaded key, and signing the verified
//! proof.

use std::{sync::Arc, time::Duration};

use serde_json::Value;
use spr_interface::attester::ProofAttestation;
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use zopro_spr::Prover;

use super::{
    attester::{AttesterKey, VerifiedProof},
    keys::LoadedKey,
};
use crate::Error;

/// Largest direct proof request: zopro refuses a longer one.
pub const MAX_DIRECT_BODY: usize = 8 << 20;
/// Longest a proof may take before the request answers `proof_timeout`.
const PROOF_TIMEOUT: Duration = Duration::from_secs(120);

/// The proving limit and the attester key every proof is signed with.
pub struct Proving {
    permits: Arc<Semaphore>,
    attester: Arc<AttesterKey>,
    timeout: Duration,
}

impl Proving {
    pub fn new(concurrency: usize, attester: AttesterKey) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrency)),
            attester: Arc::new(attester),
            timeout: PROOF_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub(crate) fn attester(&self) -> &AttesterKey {
        &self.attester
    }

    /// Takes a proving permit and `key`, or answers `prover_busy` when the
    /// limit is reached or `key` is proving. Taken before an indexed request
    /// calls Photon, so a request that cannot prove does no other work.
    pub fn reserve(&self, key: Arc<LoadedKey>) -> Result<Reservation, Error> {
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| Error::ProverBusy)?;
        let prover = Arc::clone(&key.prover)
            .try_lock_owned()
            .map_err(|_| Error::ProverBusy)?;
        Ok(Reservation {
            key,
            prover,
            _permit: permit,
            attester: Arc::clone(&self.attester),
            timeout: self.timeout,
        })
    }
}

/// A proving permit and a key held for one proof.
pub struct Reservation {
    key: Arc<LoadedKey>,
    prover: OwnedMutexGuard<Prover>,
    /// Held until the proof ends.
    _permit: OwnedSemaphorePermit,
    attester: Arc<AttesterKey>,
    timeout: Duration,
}

impl Reservation {
    /// The proof JSON of the direct proof request `body`, with its
    /// `attestation`.
    pub async fn prove(self, body: String) -> Result<Value, Error> {
        let timeout = self.timeout;
        // A proof that runs past the time limit cannot be stopped; it keeps
        // its permit and its key until it ends, so the limit still counts it.
        let task = tokio::task::spawn_blocking(move || self.prove_blocking(&body));
        tokio::time::timeout(timeout, task)
            .await
            .map_err(|_| Error::ProofTimeout)?
            .map_err(|e| {
                log::error!("prover task: {e}");
                Error::ProofVerificationFailed("the prover stopped".into())
            })?
    }

    fn prove_blocking(mut self, body: &str) -> Result<Value, Error> {
        let result = self.prover.prove(body).map_err(|e| match e {
            zopro_spr::Error::Request => Error::MalformedBody(e.to_string()),
            zopro_spr::Error::Unsupported | zopro_spr::Error::Shape => {
                Error::ProvingKeyMismatch(self.key.name.clone())
            }
            zopro_spr::Error::Unsatisfied { constraint } => Error::CircuitUnsatisfied(constraint),
            zopro_spr::Error::Prove(reason) => Error::ProofVerificationFailed(reason),
        })?;
        let attestation =
            VerifiedProof::of(&self.key.vk_delta_g2, &result)?.sign(&self.attester)?;
        attested(result.proof_json, &attestation)
    }
}

/// `proof` with its `attestation`: the hex of the bytes a proof instruction
/// ends with, the scheme tag and then that scheme's signature.
fn attested(mut proof: Value, attestation: &ProofAttestation) -> Result<Value, Error> {
    let Value::Object(fields) = &mut proof else {
        return Err(Error::ProofVerificationFailed(
            "proof JSON is not an object".into(),
        ));
    };
    let encoded = wincode::serialize(attestation).map_err(|_| Error::AttesterSigningFailed)?;
    fields.insert("attestation".into(), Value::String(hex::encode(encoded)));
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use spr_client::Proof;

    use super::*;

    #[test]
    fn the_largest_direct_body_is_the_largest_request_zopro_parses() {
        let request = |len: usize| format!("{{}}{}", " ".repeat(len - 2));
        assert!(zopro_spr::request::parse(&request(MAX_DIRECT_BODY)).is_ok());
        assert_eq!(
            zopro_spr::request::parse(&request(MAX_DIRECT_BODY + 1)),
            Err(zopro_spr::Error::Request)
        );
    }

    #[test]
    fn the_sdk_reads_the_attestation_of_a_response() {
        let coordinate = format!("0x{}", "00".repeat(32));
        let point = json!([coordinate, coordinate]);
        let attestation = ProofAttestation::Secp256k1 {
            signature: [7; 64],
            recovery_id: 1,
        };
        let response = attested(
            json!({ "ar": point, "bs": [point, point], "krs": point }),
            &attestation,
        )
        .expect("response");

        let encoded = response["attestation"].as_str().expect("hex");
        assert_eq!(encoded.len(), 132);
        assert!(encoded.starts_with("00"), "the secp256k1 scheme tag");
        let proof = Proof::from_gnark_json(&response.to_string()).expect("the SDK parses it");
        assert_eq!(proof.attestation, Some(attestation));
    }
}

//! Proving a direct proof request with a loaded key, and signing the verified
//! proof.

use std::{sync::Arc, time::Duration};

use serde_json::Value;
use tokio::sync::Semaphore;

use super::{
    attester::{AttesterKey, ProofAttestation},
    keys::LoadedKey,
};
use crate::Error;

/// Longest a proof may take before the request answers `proof_timeout`.
pub const PROOF_TIMEOUT: Duration = Duration::from_secs(120);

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

    pub fn attester(&self) -> &AttesterKey {
        &self.attester
    }
}

/// A direct proof request for `key`.
pub struct ProveRequest {
    pub key: Arc<LoadedKey>,
    pub body: String,
}

impl ProveRequest {
    /// The proof JSON with `attestation`, the hex `r || s || recovery_id`.
    pub async fn prove(self, proving: &Proving) -> Result<Value, Error> {
        let permit = Arc::clone(&proving.permits)
            .try_acquire_owned()
            .map_err(|_| Error::ProverBusy)?;
        let attester = Arc::clone(&proving.attester);
        // A proof that runs past the time limit cannot be stopped; it keeps
        // its permit until it ends, so the limit still counts it.
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.prove_blocking(&attester)
        });
        match tokio::time::timeout(proving.timeout, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => Err(Error::ProofVerificationFailed(format!("prover task: {e}"))),
            Err(_) => Err(Error::ProofTimeout),
        }
    }

    fn prove_blocking(self, attester: &AttesterKey) -> Result<Value, Error> {
        let result = {
            // A panic in an earlier proof poisons the lock. The key stays
            // usable: every proof is verified before it is returned.
            let mut prover = self
                .key
                .prover
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            prover.prove(&self.body).map_err(|e| match e {
                zopro_spr::Error::Request => Error::MalformedBody(e.to_string()),
                zopro_spr::Error::Unsupported | zopro_spr::Error::Shape => {
                    Error::ProvingKeyMismatch(self.key.name.clone())
                }
                zopro_spr::Error::Unsatisfied { constraint } => {
                    Error::CircuitUnsatisfied(constraint)
                }
                zopro_spr::Error::Prove(reason) => Error::ProofVerificationFailed(reason),
            })?
        };
        let signature = ProofAttestation::of(&self.key.vk_delta_g2, &result)?.sign(attester)?;
        let mut proof = result.proof_json;
        let Value::Object(fields) = &mut proof else {
            return Err(Error::ProofVerificationFailed(
                "proof JSON is not an object".into(),
            ));
        };
        fields.insert("attestation".into(), Value::String(hex::encode(signature)));
        Ok(proof)
    }
}

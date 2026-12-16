use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::HpkePublicKey;
use crate::{hex_bytes, NitroMeasurement, TeeError};

const DEFAULT_MAX_AGE_SECS: u64 = 600;

/// What a prover must prove before it sees a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeePolicy {
    /// The enclave images a client trusts.
    pub measurements: Vec<NitroMeasurement>,
    /// The one key a client trusts. Holds across reboots only on a KMS
    /// deployment.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_bytes::pin"
    )]
    pub hpke_public_key: Option<HpkePublicKey>,
    max_age_secs: u64,
}

impl TeePolicy {
    #[must_use]
    pub fn new(measurements: Vec<NitroMeasurement>) -> Self {
        Self {
            measurements,
            hpke_public_key: None,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
        }
    }

    /// Whole seconds, the fraction is dropped.
    #[must_use]
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age_secs = max_age.as_secs();
        self
    }

    pub fn from_json(json: &str) -> Result<Self, TeeError> {
        serde_json::from_str(json).map_err(|e| TeeError::Policy(e.to_string()))
    }

    pub fn max_age(&self) -> Duration {
        Duration::from_secs(self.max_age_secs)
    }
}

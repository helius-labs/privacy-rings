use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{hex_bytes, HpkePublicKey, NitroMeasurement, TeeError};

const DEFAULT_MAX_AGE_SECS: u64 = 600;

/// The one platform a policy names. Every released client and integrator
/// reads `platform` and `gpu` in the served policy, so they stay part of the
/// format: one file serves every client generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum PolicyPlatform {
    #[default]
    #[serde(rename = "aws-nitro")]
    AwsNitro,
}

/// A Nitro prover gives no GPU evidence, so a policy that requires it cannot
/// be met and is refused as an unknown value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum PolicyGpu {
    #[default]
    #[serde(rename = "optional")]
    Optional,
}

/// What a prover must prove before it sees a request. Fields are in the order
/// released clients write them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeePolicy {
    /// Written always, optional when read.
    #[serde(default)]
    platform: PolicyPlatform,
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
    /// Written always, optional when read.
    #[serde(default)]
    gpu: PolicyGpu,
    max_age_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeePolicyFile {
    pub deployment: Option<TeePolicy>,
}

impl TeePolicy {
    #[must_use]
    pub fn new(measurements: Vec<NitroMeasurement>) -> Self {
        Self {
            platform: PolicyPlatform::AwsNitro,
            measurements,
            hpke_public_key: None,
            gpu: PolicyGpu::Optional,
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

    /// A [`TeePolicyFile`] pin or a bare policy.
    pub fn from_file_json(json: &str) -> Result<Self, TeeError> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| TeeError::Policy(e.to_string()))?;
        if value.get("deployment").is_none() {
            return serde_json::from_value(value).map_err(|e| TeeError::Policy(e.to_string()));
        }
        serde_json::from_value::<TeePolicyFile>(value)
            .map_err(|e| TeeError::Policy(format!("pin file {e}")))?
            .deployment
            .ok_or_else(|| TeeError::Policy("the pin file pins no deployment".to_string()))
    }

    pub fn max_age(&self) -> Duration {
        Duration::from_secs(self.max_age_secs)
    }
}

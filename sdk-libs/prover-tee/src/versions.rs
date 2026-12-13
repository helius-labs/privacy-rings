//! A policy of either wire version and the prover it accepts: a client speaks
//! the version of the policy it is given.

use std::{fmt, time::Duration};

use serde::{de::Error, Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{v1, v2, Anchors, EncryptedRequest, TeeError, NONCE_SIZE};

/// A policy of either wire version. A v1 policy names its `platform` and a v2
/// policy has no such field, which is how one is told from the other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TeePolicy {
    V1(v1::TeePolicy),
    V2(Box<v2::TeePolicy>),
}

/// A prover that a policy accepted, on that policy's wire version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestedProver {
    V1(v1::AttestedProver),
    V2(Box<v2::AttestedProver>),
}

/// A pin file: the policy of one deployment, kept next to what was measured.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeePolicyFile {
    pub deployment: Option<TeePolicy>,
}

impl TeePolicy {
    pub fn from_json(json: &str) -> Result<Self, TeeError> {
        serde_json::from_str(json).map_err(|e| TeeError::Policy(e.to_string()))
    }

    /// A [`TeePolicyFile`] or a bare policy.
    pub fn from_file_json(json: &str) -> Result<Self, TeeError> {
        let value: Value =
            serde_json::from_str(json).map_err(|e| TeeError::Policy(e.to_string()))?;
        if value.get("deployment").is_none() {
            return Self::from_value(value).map_err(|e| TeeError::Policy(e.to_string()));
        }
        serde_json::from_value::<TeePolicyFile>(value)
            .map_err(|e| TeeError::Policy(format!("pin file {e}")))?
            .deployment
            .ok_or_else(|| TeeError::Policy("the pin file pins no deployment".to_string()))
    }

    fn from_value(value: Value) -> Result<Self, serde_json::Error> {
        if value.get("platform").is_some() {
            serde_json::from_value(value).map(Self::V1)
        } else {
            serde_json::from_value(value).map(Self::V2)
        }
    }

    /// The `Spr-Tee` value of the wire version the policy is written for.
    pub fn version(&self) -> &'static str {
        match self {
            Self::V1(_) => v1::VERSION,
            Self::V2(_) => v2::VERSION,
        }
    }

    pub fn max_age(&self) -> Duration {
        match self {
            Self::V1(policy) => policy.max_age(),
            Self::V2(policy) => policy.max_age(),
        }
    }

    /// Accepts `attestation`, the body of `GET /attestation`, only if it is
    /// of the policy's wire version and its evidence, pins and report data
    /// all match the policy and `nonce` at `now_secs`.
    pub fn verify(
        &self,
        attestation: &[u8],
        nonce: &[u8; NONCE_SIZE],
        now_secs: u64,
        anchors: &Anchors,
    ) -> Result<AttestedProver, TeeError> {
        fn parse<'a, T: Deserialize<'a>>(attestation: &'a [u8]) -> Result<T, TeeError> {
            serde_json::from_slice(attestation)
                .map_err(|e| TeeError::MalformedAttestation(e.to_string()))
        }
        match self {
            Self::V1(policy) => {
                v1::verify_with(parse(attestation)?, policy, nonce, now_secs, anchors)
                    .map(AttestedProver::V1)
            }
            Self::V2(policy) => {
                v2::verify_with(&parse(attestation)?, policy, nonce, now_secs, anchors)
                    .map(|prover| AttestedProver::V2(Box::new(prover)))
            }
        }
    }
}

impl<'de> Deserialize<'de> for TeePolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_value(Value::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

impl From<v1::TeePolicy> for TeePolicy {
    fn from(policy: v1::TeePolicy) -> Self {
        Self::V1(policy)
    }
}

impl From<v2::TeePolicy> for TeePolicy {
    fn from(policy: v2::TeePolicy) -> Self {
        Self::V2(Box::new(policy))
    }
}

impl AttestedProver {
    /// The confidential computing platform the evidence is from. A `v2`
    /// prover runs in an AWS Nitro Enclave.
    pub fn platform(&self) -> v1::Platform {
        match self {
            Self::V1(prover) => prover.platform,
            Self::V2(_) => v1::Platform::AwsNitro,
        }
    }

    /// The dstack compose hash or the Nitro PCR0.
    pub fn image_id(&self) -> &[u8] {
        match self {
            Self::V1(prover) => &prover.image_id,
            Self::V2(prover) => &prover.image_id,
        }
    }

    /// The key the prover's evidence binds.
    pub fn hpke_public_key(&self) -> &[u8] {
        match self {
            Self::V1(prover) => &prover.hpke_public_key,
            Self::V2(prover) => &prover.hpke_public_key,
        }
    }

    /// Encrypts one request to the attested key, as
    /// [`EncryptedRequest::encrypt`] does.
    pub fn encrypt(
        &self,
        method: &str,
        request_uri: &str,
        plaintext: &[u8],
    ) -> Result<EncryptedRequest, TeeError> {
        match self {
            Self::V1(prover) => {
                EncryptedRequest::encrypt(&prover.hpke_public_key, method, request_uri, plaintext)
            }
            Self::V2(prover) => {
                EncryptedRequest::encrypt(&prover.hpke_public_key, method, request_uri, plaintext)
            }
        }
    }
}

impl fmt::Display for AttestedProver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1(prover) => prover.fmt(f),
            Self::V2(prover) => prover.fmt(f),
        }
    }
}

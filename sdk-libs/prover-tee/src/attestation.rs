use serde::Deserialize;

use super::{platform::Evidence, Platform};

/// The body of `GET /attestation`.
#[derive(Clone, Debug, Deserialize)]
pub struct Attestation {
    #[serde(with = "hex")]
    pub(super) hpke_public_key: [u8; 32],
    /// Wire-compat v1 field; must be present and null for AWS Nitro Enclaves.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) gpu: Option<String>,
    #[serde(flatten)]
    pub(super) evidence: Evidence,
}

impl Attestation {
    pub fn platform(&self) -> Platform {
        self.evidence.platform()
    }
}

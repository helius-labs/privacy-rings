use serde::{Deserialize, Serialize};

use super::{hex_bytes, HpkePublicKey, NitroEvidence};

/// The body of `GET /attestation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    #[serde(with = "hex_bytes")]
    pub(super) hpke_public_key: HpkePublicKey,
    /// Always null: a Nitro enclave has no GPU. Required, so a client reads
    /// one shape.
    #[serde(deserialize_with = "Option::deserialize")]
    pub(super) gpu: Option<String>,
    #[serde(flatten)]
    pub(super) evidence: Evidence,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "platform", content = "evidence")]
pub(super) enum Evidence {
    #[serde(rename = "aws-nitro")]
    Nitro(NitroEvidence),
}

impl Attestation {
    /// What the prover answers: its key and the document that commits to it.
    pub fn nitro(hpke_public_key: HpkePublicKey, document: Vec<u8>) -> Self {
        Self {
            hpke_public_key,
            gpu: None,
            evidence: Evidence::Nitro(NitroEvidence { document }),
        }
    }
}

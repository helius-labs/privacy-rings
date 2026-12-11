use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use super::{HpkePublicKey, REPORT_DOMAIN};
use crate::{hex_bytes, NONCE_SIZE};

/// A COSE_Sign1 attestation document signed by the Nitro Secure Module.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NitroEvidence {
    #[serde(with = "hex")]
    pub document: Vec<u8>,
}

/// Binds the session nonce and the encryption key into the evidence. The
/// 32 zero bytes that end the input are part of the `v2` binding: deployed
/// provers hash them, so a client that leaves them out refuses every one.
pub fn report_data(nonce: &[u8; NONCE_SIZE], hpke_public_key: &HpkePublicKey) -> [u8; 64] {
    Sha512::new()
        .chain_update(REPORT_DOMAIN)
        .chain_update(nonce)
        .chain_update(hpke_public_key)
        .chain_update([0u8; 32])
        .finalize()
        .into()
}

/// The body of `GET /attestation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    #[serde(with = "hex_bytes")]
    pub(super) hpke_public_key: HpkePublicKey,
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
            evidence: Evidence::Nitro(NitroEvidence { document }),
        }
    }
}

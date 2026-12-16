//! The attester's signature that a proof instruction may carry as its last
//! field. This release only parses it: the program accepts a proof instruction
//! with or without one and checks no signature.

use wincode::{ReadError, SchemaRead, SchemaWrite};

/// The attester's signature over a proof and its statement, the last field of
/// a proof instruction's data. The tag names the signature scheme, so another
/// scheme is another variant and the proof and every field before it keep
/// their layout. Unknown tags are rejected at deserialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum ProofAttestation {
    /// A secp256k1 signature `r || s` and its recovery id: 65 bytes after the
    /// tag.
    Secp256k1 {
        signature: [u8; 64],
        recovery_id: u8,
    },
}

impl ProofAttestation {
    /// A secp256k1 attestation from its 65 bytes, `r || s || recovery_id`.
    pub const fn secp256k1(attestation: [u8; 65]) -> Self {
        let [signature @ .., recovery_id] = attestation;
        Self::Secp256k1 {
            signature,
            recovery_id,
        }
    }

    /// An attestation no key signed, used as a placeholder before the real
    /// one is attached and as a dummy in tests.
    pub const fn zeroed() -> Self {
        Self::secp256k1([0u8; 65])
    }
}

/// Read the attestation from the bytes that follow every other field of a
/// proof instruction. No bytes is `None`: the data of a client built before
/// the attestation ends there. Any bytes must be exactly one attestation.
pub(crate) fn trailing_attestation(rest: &[u8]) -> Result<Option<ProofAttestation>, ReadError> {
    if rest.is_empty() {
        return Ok(None);
    }
    wincode::deserialize_exact(rest).map(Some)
}

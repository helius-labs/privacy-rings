//! The attester's signature that a proof instruction may carry as its last
//! field. This release only parses and logs it: the program accepts a proof
//! instruction with or without one and checks no signature.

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
/// the attestation ends there. Any bytes must be exactly one attestation. On
/// chain, a parsed attestation is logged.
pub(crate) fn trailing_attestation(rest: &[u8]) -> Result<Option<ProofAttestation>, ReadError> {
    if rest.is_empty() {
        return Ok(None);
    }
    let attestation = wincode::deserialize_exact(rest)?;
    #[cfg(target_os = "solana")]
    log::attestation(&attestation);
    Ok(Some(attestation))
}

/// The on-chain log of a parsed attestation:
/// `Attestation secp256k1 signature <r || s hex> recovery_id <hex>`, written
/// into a fixed buffer and logged once, without formatting machinery.
#[cfg(target_os = "solana")]
mod log {
    use super::ProofAttestation;

    const PREFIX: &[u8] = b"Attestation secp256k1 signature ";
    const RECOVERY_ID: &[u8] = b" recovery_id ";

    #[inline(never)]
    pub(super) fn attestation(attestation: &ProofAttestation) {
        let ProofAttestation::Secp256k1 {
            signature,
            recovery_id,
        } = attestation;
        let mut line = [0u8; PREFIX.len() + 2 * 64 + RECOVERY_ID.len() + 2];
        let (prefix, rest) = line.split_at_mut(PREFIX.len());
        prefix.copy_from_slice(PREFIX);
        let (signature_hex, rest) = rest.split_at_mut(2 * 64);
        write_hex(signature_hex, signature);
        let (label, recovery_id_hex) = rest.split_at_mut(RECOVERY_ID.len());
        label.copy_from_slice(RECOVERY_ID);
        write_hex(recovery_id_hex, &[*recovery_id]);
        if let Ok(line) = core::str::from_utf8(&line) {
            solana_msg::sol_log(line);
        }
    }

    /// Lowercase hex of `bytes` into `out`, two characters per byte.
    fn write_hex(out: &mut [u8], bytes: &[u8]) {
        fn digit(nibble: u8) -> u8 {
            if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            }
        }
        let (pairs, _) = out.as_chunks_mut::<2>();
        for ([high, low], byte) in pairs.iter_mut().zip(bytes) {
            *high = digit(byte >> 4);
            *low = digit(byte & 0x0f);
        }
    }
}

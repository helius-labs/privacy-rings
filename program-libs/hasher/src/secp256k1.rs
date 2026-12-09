use crate::errors::HasherError;

/// Recover the 64-byte uncompressed secp256k1 public key (`x || y`, big-endian)
/// from a 32-byte digest, recovery id, and 64-byte `(r || s)` signature.
pub fn secp256k1_recover(
    hash: &[u8; 32],
    recovery_id: u8,
    signature: &[u8; 64],
) -> Result<[u8; 64], HasherError> {
    // The host path reports the syscall's own status codes: 2 for a bad
    // recovery id, 3 for a bad signature.
    #[cfg(not(target_os = "solana"))]
    {
        let message = libsecp256k1::Message::parse(hash);
        let recovery_id = libsecp256k1::RecoveryId::parse(recovery_id)
            .map_err(|_| HasherError::Secp256k1Recover(2))?;
        let signature = libsecp256k1::Signature::parse_standard(signature)
            .map_err(|_| HasherError::Secp256k1Recover(3))?;
        let pubkey = libsecp256k1::recover(&message, &signature, &recovery_id)
            .map_err(|_| HasherError::Secp256k1Recover(3))?;
        let serialized = pubkey.serialize();
        let mut out = [0u8; 64];
        out.copy_from_slice(&serialized[1..65]);
        Ok(out)
    }
    #[cfg(target_os = "solana")]
    {
        let mut result = [0u8; 64];
        let status = unsafe {
            crate::syscalls::sol_secp256k1_recover(
                hash.as_ptr(),
                u64::from(recovery_id),
                signature.as_ptr(),
                result.as_mut_ptr(),
            )
        };
        if status == 0 {
            Ok(result)
        } else {
            Err(HasherError::Secp256k1Recover(status))
        }
    }
}

//! The HPKE seed and the attester key: from KMS in `aws-nitro` mode, from the
//! environment in `local` mode.

use zeroize::Zeroizing;

pub struct Secrets {
    pub hpke_seed: Zeroizing<[u8; 32]>,
    pub attester_key: Zeroizing<[u8; 32]>,
}

/// 32 bytes of hex.
pub fn secret_from_hex(name: &str, value: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut secret = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(value.trim(), secret.as_mut())
        .map_err(|_| format!("{name} is not 32 bytes of hex"))?;
    Ok(secret)
}

#[cfg(not(feature = "insecure-local"))]
mod kms;
#[cfg(feature = "insecure-local")]
mod local;

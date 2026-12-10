//! The HPKE seed and the attester key: from KMS in `aws-nitro` mode, from the
//! environment in `local` mode.

use zeroize::Zeroizing;

pub struct Secrets {
    pub hpke_seed: Zeroizing<[u8; 32]>,
    pub attester_key: Zeroizing<[u8; 32]>,
}

#[cfg(not(feature = "insecure-local"))]
mod kms;
#[cfg(feature = "insecure-local")]
mod local;

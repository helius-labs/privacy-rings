//! ML-KEM keys for the post-quantum key exchange. A keypair is derived from
//! the 64-byte `ml_kem_seed` of a view root v2 as FIPS 203
//! `ML-KEM.KeyGen_internal(d, z)` with `d = seed[0..32]` and
//! `z = seed[32..64]` (docs/pq-encryption.md, "ML-KEM key generation").

use ml_kem::{Decapsulate, Encapsulate, KeyExport};
use zeroize::Zeroizing;

use crate::KeypairError;

/// An encoded ML-KEM-768 [`MlKemPubkey`]: scheme byte and encapsulation key.
pub const ML_KEM_768_PUBKEY_LEN: usize = 1 + 1184;

/// An encoded ML-KEM-1024 [`MlKemPubkey`]: scheme byte and encapsulation key.
pub const ML_KEM_1024_PUBKEY_LEN: usize = 1 + 1568;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemParameterSet {
    MlKem768,
    MlKem1024,
}

impl MlKemParameterSet {
    /// The `scheme` byte of a key exchange message and of an encoded
    /// [`MlKemPubkey`].
    pub const fn kem_scheme(self) -> u8 {
        match self {
            Self::MlKem768 => 0,
            Self::MlKem1024 => 1,
        }
    }

    pub const fn from_kem_scheme(scheme: u8) -> Option<Self> {
        match scheme {
            0 => Some(Self::MlKem768),
            1 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }
}

#[derive(Clone)]
enum Secret {
    MlKem768(ml_kem::DecapsulationKey768),
    MlKem1024(ml_kem::DecapsulationKey1024),
}

#[derive(Clone)]
pub struct MlKemKeypair {
    secret: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EncapsulationKey {
    MlKem768(ml_kem::EncapsulationKey768),
    MlKem1024(ml_kem::EncapsulationKey1024),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemPubkey {
    key: EncapsulationKey,
}

impl MlKemKeypair {
    /// `seed` must be 64 uniformly random bytes, independent of classical keys.
    pub fn from_seed(parameter_set: MlKemParameterSet, seed: &[u8; 64]) -> Self {
        let secret = match parameter_set {
            MlKemParameterSet::MlKem768 => {
                Secret::MlKem768(ml_kem::DecapsulationKey768::from_seed((*seed).into()))
            }
            MlKemParameterSet::MlKem1024 => {
                Secret::MlKem1024(ml_kem::DecapsulationKey1024::from_seed((*seed).into()))
            }
        };
        Self { secret }
    }

    pub fn pubkey(&self) -> MlKemPubkey {
        let key = match &self.secret {
            Secret::MlKem768(secret) => {
                EncapsulationKey::MlKem768(secret.encapsulation_key().clone())
            }
            Secret::MlKem1024(secret) => {
                EncapsulationKey::MlKem1024(secret.encapsulation_key().clone())
            }
        };
        MlKemPubkey { key }
    }

    pub fn parameter_set(&self) -> MlKemParameterSet {
        match &self.secret {
            Secret::MlKem768(_) => MlKemParameterSet::MlKem768,
            Secret::MlKem1024(_) => MlKemParameterSet::MlKem1024,
        }
    }

    pub(crate) fn decapsulate(
        &self,
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeypairError> {
        Ok(Zeroizing::new(match &self.secret {
            Secret::MlKem768(secret) => secret
                .decapsulate(
                    &encapsulation
                        .try_into()
                        .map_err(|_| KeypairError::InvalidCiphertext)?,
                )
                .into(),
            Secret::MlKem1024(secret) => secret
                .decapsulate(
                    &encapsulation
                        .try_into()
                        .map_err(|_| KeypairError::InvalidCiphertext)?,
                )
                .into(),
        }))
    }
}

impl MlKemPubkey {
    pub fn parameter_set(&self) -> MlKemParameterSet {
        match &self.key {
            EncapsulationKey::MlKem768(_) => MlKemParameterSet::MlKem768,
            EncapsulationKey::MlKem1024(_) => MlKemParameterSet::MlKem1024,
        }
    }

    /// `kem_scheme || encapsulation key`, the registry's `KemPublicKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeypairError> {
        let (&scheme, key) = bytes.split_first().ok_or(KeypairError::InvalidPublicKey)?;
        let parameter_set =
            MlKemParameterSet::from_kem_scheme(scheme).ok_or(KeypairError::InvalidPublicKey)?;
        let key = match parameter_set {
            MlKemParameterSet::MlKem768 => EncapsulationKey::MlKem768(
                ml_kem::EncapsulationKey768::new(
                    &key.try_into().map_err(|_| KeypairError::InvalidPublicKey)?,
                )
                .map_err(|_| KeypairError::InvalidPublicKey)?,
            ),
            MlKemParameterSet::MlKem1024 => EncapsulationKey::MlKem1024(
                ml_kem::EncapsulationKey1024::new(
                    &key.try_into().map_err(|_| KeypairError::InvalidPublicKey)?,
                )
                .map_err(|_| KeypairError::InvalidPublicKey)?,
            ),
        };
        Ok(Self { key })
    }

    /// `kem_scheme || encapsulation key`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let scheme = [self.parameter_set().kem_scheme()];
        match &self.key {
            EncapsulationKey::MlKem768(key) => [&scheme[..], &key.to_bytes()].concat(),
            EncapsulationKey::MlKem1024(key) => [&scheme[..], &key.to_bytes()].concat(),
        }
    }

    pub(crate) fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        match &self.key {
            EncapsulationKey::MlKem768(key) => {
                let (encapsulation, shared_secret) = key.encapsulate();
                (encapsulation.to_vec(), Zeroizing::new(shared_secret.into()))
            }
            EncapsulationKey::MlKem1024(key) => {
                let (encapsulation, shared_secret) = key.encapsulate();
                (encapsulation.to_vec(), Zeroizing::new(shared_secret.into()))
            }
        }
    }
}

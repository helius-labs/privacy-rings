//! ML-KEM keys for the post-quantum key exchange. A keypair is derived from
//! the 64-byte `ml_kem_seed` of a view root v2 as FIPS 203
//! `ML-KEM.KeyGen_internal(d, z)` with `d = seed[0..32]` and
//! `z = seed[32..64]` (docs/pq-encryption.md, "ML-KEM key generation").

use ml_kem::{Decapsulate, Encapsulate, KeyExport};
use zeroize::Zeroizing;

use crate::KeypairError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlKemParameterSet {
    MlKem768,
    MlKem1024,
}

impl MlKemParameterSet {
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

    pub fn from_bytes(
        parameter_set: MlKemParameterSet,
        bytes: &[u8],
    ) -> Result<Self, KeypairError> {
        let key = match parameter_set {
            MlKemParameterSet::MlKem768 => EncapsulationKey::MlKem768(
                ml_kem::EncapsulationKey768::new(
                    &bytes
                        .try_into()
                        .map_err(|_| KeypairError::InvalidPublicKey)?,
                )
                .map_err(|_| KeypairError::InvalidPublicKey)?,
            ),
            MlKemParameterSet::MlKem1024 => EncapsulationKey::MlKem1024(
                ml_kem::EncapsulationKey1024::new(
                    &bytes
                        .try_into()
                        .map_err(|_| KeypairError::InvalidPublicKey)?,
                )
                .map_err(|_| KeypairError::InvalidPublicKey)?,
            ),
        };
        Ok(Self { key })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.key {
            EncapsulationKey::MlKem768(key) => key.to_bytes().to_vec(),
            EncapsulationKey::MlKem1024(key) => key.to_bytes().to_vec(),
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

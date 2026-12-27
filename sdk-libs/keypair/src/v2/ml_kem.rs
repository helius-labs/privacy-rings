//! ML-KEM keys for the post-quantum key exchange. A keypair is derived from
//! the 64-byte `ml_kem_seed` of a view root v2 as FIPS 203
//! `ML-KEM.KeyGen_internal(d, z)` with `d = seed[0..32]` and
//! `z = seed[32..64]` (docs/pq-encryption.md, "ML-KEM key generation").

use hkdf::Hkdf;
use ml_kem::{Decapsulate, Encapsulate, KeyExport, KeyInit, SharedKey, TryKeyInit};
use sha3::Sha3_512;
use zeroize::{Zeroize, Zeroizing};

use super::derivation::INFO_ML_KEM_ENCAPSULATE;
use crate::{KeypairError, ViewingScheme};

/// An encoded ML-KEM-512 [`MlKemPubkey`]: scheme byte and encapsulation key.
pub const ML_KEM_512_PUBKEY_LEN: usize = 1 + 800;

/// An encoded ML-KEM-768 [`MlKemPubkey`]: scheme byte and encapsulation key.
pub const ML_KEM_768_PUBKEY_LEN: usize = 1 + 1184;

/// An encoded ML-KEM-1024 [`MlKemPubkey`]: scheme byte and encapsulation key.
pub const ML_KEM_1024_PUBKEY_LEN: usize = 1 + 1568;

/// The ciphertext of an ML-KEM-512 encapsulation.
pub const ML_KEM_512_CIPHERTEXT_LEN: usize = 768;

/// The ciphertext of an ML-KEM-768 encapsulation.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// The ciphertext of an ML-KEM-1024 encapsulation.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1568;

#[derive(Clone)]
enum Secret {
    MlKem512(ml_kem::DecapsulationKey512),
    MlKem768(ml_kem::DecapsulationKey768),
    MlKem1024(ml_kem::DecapsulationKey1024),
}

#[derive(Clone)]
pub struct MlKemKeypair {
    secret: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EncapsulationKey {
    MlKem512(ml_kem::EncapsulationKey512),
    MlKem768(ml_kem::EncapsulationKey768),
    MlKem1024(ml_kem::EncapsulationKey1024),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKemPubkey {
    key: EncapsulationKey,
}

impl MlKemKeypair {
    /// `seed` must be 64 uniformly random bytes, independent of classical keys.
    pub fn from_seed(scheme: ViewingScheme, seed: &[u8; 64]) -> Result<Self, KeypairError> {
        let secret = match scheme {
            ViewingScheme::X25519 => return Err(KeypairError::UnsupportedViewingScheme),
            ViewingScheme::MlKem512 => {
                Secret::MlKem512(ml_kem::DecapsulationKey512::new(seed.into()))
            }
            ViewingScheme::MlKem768 => {
                Secret::MlKem768(ml_kem::DecapsulationKey768::new(seed.into()))
            }
            ViewingScheme::MlKem1024 => {
                Secret::MlKem1024(ml_kem::DecapsulationKey1024::new(seed.into()))
            }
        };
        Ok(Self { secret })
    }

    pub fn pubkey(&self) -> MlKemPubkey {
        let key = match &self.secret {
            Secret::MlKem512(secret) => {
                EncapsulationKey::MlKem512(secret.encapsulation_key().clone())
            }
            Secret::MlKem768(secret) => {
                EncapsulationKey::MlKem768(secret.encapsulation_key().clone())
            }
            Secret::MlKem1024(secret) => {
                EncapsulationKey::MlKem1024(secret.encapsulation_key().clone())
            }
        };
        MlKemPubkey { key }
    }

    pub fn scheme(&self) -> ViewingScheme {
        match &self.secret {
            Secret::MlKem512(_) => ViewingScheme::MlKem512,
            Secret::MlKem768(_) => ViewingScheme::MlKem768,
            Secret::MlKem1024(_) => ViewingScheme::MlKem1024,
        }
    }

    /// Recipient side of [`MlKemPubkey::encapsulate`]. A ciphertext made for
    /// another key, a modified one or another `context` yields an unrelated key
    /// rather than an error, so the caller must authenticate what it encrypts
    /// under the key.
    pub fn decapsulate(
        &self,
        kem_ciphertext: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeypairError> {
        let shared_secret = self.decapsulate_shared_secret(kem_ciphertext)?;
        application_key(&shared_secret, kem_ciphertext, self.scheme(), context)
    }

    pub(crate) fn decapsulate_shared_secret(
        &self,
        encapsulation: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeypairError> {
        let mut shared_secret = match &self.secret {
            Secret::MlKem512(secret) => secret.decapsulate_slice(encapsulation),
            Secret::MlKem768(secret) => secret.decapsulate_slice(encapsulation),
            Secret::MlKem1024(secret) => secret.decapsulate_slice(encapsulation),
        }
        .map_err(|_| KeypairError::InvalidCiphertext)?;
        Ok(take_shared_secret(&mut shared_secret))
    }
}

impl MlKemPubkey {
    pub fn scheme(&self) -> ViewingScheme {
        match &self.key {
            EncapsulationKey::MlKem512(_) => ViewingScheme::MlKem512,
            EncapsulationKey::MlKem768(_) => ViewingScheme::MlKem768,
            EncapsulationKey::MlKem1024(_) => ViewingScheme::MlKem1024,
        }
    }

    /// `scheme tag || encapsulation key`, the registry's `KemPublicKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeypairError> {
        let (&tag, key) = bytes.split_first().ok_or(KeypairError::InvalidPublicKey)?;
        let key = match ViewingScheme::from_tag(tag) {
            Some(ViewingScheme::MlKem512) => {
                ml_kem::EncapsulationKey512::new_from_slice(key).map(EncapsulationKey::MlKem512)
            }
            Some(ViewingScheme::MlKem768) => {
                ml_kem::EncapsulationKey768::new_from_slice(key).map(EncapsulationKey::MlKem768)
            }
            Some(ViewingScheme::MlKem1024) => {
                ml_kem::EncapsulationKey1024::new_from_slice(key).map(EncapsulationKey::MlKem1024)
            }
            Some(ViewingScheme::X25519) | None => return Err(KeypairError::InvalidPublicKey),
        }
        .map_err(|_| KeypairError::InvalidPublicKey)?;
        Ok(Self { key })
    }

    /// `scheme tag || encapsulation key`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let scheme = [self.scheme().tag()];
        match &self.key {
            EncapsulationKey::MlKem512(key) => [&scheme[..], &key.to_bytes()].concat(),
            EncapsulationKey::MlKem768(key) => [&scheme[..], &key.to_bytes()].concat(),
            EncapsulationKey::MlKem1024(key) => [&scheme[..], &key.to_bytes()].concat(),
        }
    }

    /// Establishes a symmetric key with the holder of this key for a use outside
    /// the protocol. Returns `(kem_ciphertext, key)` and is randomized, so every
    /// call returns another key.
    ///
    /// `context` separates one use from another and must be unambiguous: start
    /// it with a label of the application and give every variable-length field
    /// a length. No context yields a key the protocol uses. The key does not
    /// authenticate the sender: anyone can encapsulate to a public key.
    pub fn encapsulate(
        &self,
        context: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), KeypairError> {
        let (kem_ciphertext, shared_secret) = self.encapsulate_shared_secret();
        let key = application_key(&shared_secret, &kem_ciphertext, self.scheme(), context)?;
        Ok((kem_ciphertext, key))
    }

    pub(crate) fn encapsulate_shared_secret(&self) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        match &self.key {
            EncapsulationKey::MlKem512(key) => {
                let (encapsulation, mut shared) = key.encapsulate();
                (encapsulation.to_vec(), take_shared_secret(&mut shared))
            }
            EncapsulationKey::MlKem768(key) => {
                let (encapsulation, mut shared) = key.encapsulate();
                (encapsulation.to_vec(), take_shared_secret(&mut shared))
            }
            EncapsulationKey::MlKem1024(key) => {
                let (encapsulation, mut shared) = key.encapsulate();
                (encapsulation.to_vec(), take_shared_secret(&mut shared))
            }
        }
    }
}

fn application_key(
    shared_secret: &[u8; 32],
    kem_ciphertext: &[u8],
    scheme: ViewingScheme,
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeypairError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha3_512>::new(Some(kem_ciphertext), shared_secret)
        .expand_multi_info(
            &[INFO_ML_KEM_ENCAPSULATE, &[scheme.tag()], context],
            key.as_mut_slice(),
        )
        .map_err(|_| KeypairError::Hkdf)?;
    Ok(key)
}

/// Copies the shared secret out and clears the original, which `ml-kem` does
/// not zeroize on drop.
fn take_shared_secret(shared_secret: &mut SharedKey) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared_secret.as_slice());
    shared_secret.as_mut_slice().zeroize();
    out
}

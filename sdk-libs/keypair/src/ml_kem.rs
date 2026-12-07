//! ML-KEM key material and AES-256-GCM encryption for experimental PQ outputs.
//! Keys are independent of X25519. Recipient public keys are exchanged out of
//! band; ciphertexts carry their SHA-256 identifier, not the full public key.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use ml_kem::{Decapsulate, Encapsulate, KeyExport};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    derivation::{hkdf_expand, INFO_ML_KEM_RECOVERY, INFO_ML_KEM_UTXO},
    KeypairError,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MlKemParameterSet {
    #[default]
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

/// A separate symmetric disclosure key, with no published asymmetric public
/// key. Reusing an X25519 secret here would defeat PQ confidentiality once its
/// published public key can be inverted. Retain this key to recover sent UTXOs.
#[derive(Clone)]
pub struct MlKemRecoveryKey {
    pub(crate) secret: Zeroizing<[u8; 32]>,
}

impl MlKemKeypair {
    pub fn new(parameter_set: MlKemParameterSet) -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(seed.as_mut_slice());
        Self::from_seed(parameter_set, &seed)
    }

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

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(match &self.secret {
            Secret::MlKem768(secret) => secret.to_bytes().into(),
            Secret::MlKem1024(secret) => secret.to_bytes().into(),
        })
    }

    pub fn decrypt(&self, body: &[u8], context: &[u8]) -> Result<Vec<u8>, KeypairError> {
        let pubkey = self.pubkey();
        let parsed = Ciphertext::parse(pubkey.parameter_set(), body)?;
        if *parsed.recipient_pubkey_hash != pubkey.pubkey_hash() {
            return Err(KeypairError::AuthenticationFailed);
        }
        let shared_secret = self.decapsulate(parsed.encapsulation)?;
        parsed.decrypt(&shared_secret, context)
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

    pub fn pubkey_hash(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }

    /// Body: recipient key hash (32) || KEM ciphertext || recovery-wrapped
    /// shared secret (48) || AES-GCM UTXO ciphertext (plaintext length + 16).
    /// A fresh encapsulation is generated for every call, including change.
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        context: &[u8],
        recovery: &MlKemRecoveryKey,
    ) -> Result<Vec<u8>, KeypairError> {
        let (encapsulation, shared_secret) = self.encapsulate();
        let mut body = self.pubkey_hash().to_vec();
        body.extend_from_slice(&encapsulation);
        let (cipher, nonce) = aead(&recovery.secret, &body, context, INFO_ML_KEM_RECOVERY)?;
        let wrapped_secret = cipher
            .encrypt(&nonce, shared_secret.as_slice())
            .map_err(|_| KeypairError::AuthenticationFailed)?;
        let (cipher, nonce) = aead(&shared_secret, &body, context, INFO_ML_KEM_UTXO)?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &wrapped_secret,
                },
            )
            .map_err(|_| KeypairError::AuthenticationFailed)?;
        body.extend_from_slice(&wrapped_secret);
        body.extend_from_slice(&ciphertext);
        Ok(body)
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

impl MlKemRecoveryKey {
    pub fn new() -> Self {
        let mut secret = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(secret.as_mut_slice());
        Self { secret }
    }

    /// `secret` must be an independent, uniformly random 32-byte key.
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self {
            secret: Zeroizing::new(*secret),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }

    pub fn decrypt(
        &self,
        parameter_set: MlKemParameterSet,
        body: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, KeypairError> {
        let parsed = Ciphertext::parse(parameter_set, body)?;
        let (cipher, nonce) = aead(&self.secret, parsed.header, context, INFO_ML_KEM_RECOVERY)?;
        let shared_secret = Zeroizing::new(
            cipher
                .decrypt(&nonce, parsed.wrapped_secret)
                .map_err(|_| KeypairError::AuthenticationFailed)?,
        );
        parsed.decrypt(
            shared_secret
                .as_slice()
                .try_into()
                .map_err(|_| KeypairError::InvalidCiphertext)?,
            context,
        )
    }
}

impl Default for MlKemRecoveryKey {
    fn default() -> Self {
        Self::new()
    }
}

struct Ciphertext<'a> {
    recipient_pubkey_hash: &'a [u8; 32],
    encapsulation: &'a [u8],
    header: &'a [u8],
    wrapped_secret: &'a [u8],
    encrypted_utxo: &'a [u8],
}

impl<'a> Ciphertext<'a> {
    fn parse(parameter_set: MlKemParameterSet, body: &'a [u8]) -> Result<Self, KeypairError> {
        let (header, rest) = body
            .split_at_checked(32 + parameter_set.ciphertext_len())
            .ok_or(KeypairError::InvalidCiphertext)?;
        let (recipient_pubkey_hash, encapsulation) = header
            .split_first_chunk::<32>()
            .ok_or(KeypairError::InvalidCiphertext)?;
        let (wrapped_secret, encrypted_utxo) = rest
            .split_at_checked(48)
            .filter(|(_, encrypted_utxo)| encrypted_utxo.len() >= 16)
            .ok_or(KeypairError::InvalidCiphertext)?;
        Ok(Self {
            recipient_pubkey_hash,
            encapsulation,
            header,
            wrapped_secret,
            encrypted_utxo,
        })
    }

    fn decrypt(&self, shared_secret: &[u8; 32], context: &[u8]) -> Result<Vec<u8>, KeypairError> {
        let (cipher, nonce) = aead(shared_secret, self.header, context, INFO_ML_KEM_UTXO)?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: self.encrypted_utxo,
                    aad: self.wrapped_secret,
                },
            )
            .map_err(|_| KeypairError::AuthenticationFailed)
    }
}

fn aead(
    secret: &[u8; 32],
    header: &[u8],
    context: &[u8],
    domain: &[u8],
) -> Result<(Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>), KeypairError> {
    let mut expanded = Zeroizing::new([0u8; 44]);
    hkdf_expand(
        Some(header),
        secret,
        &[domain, context],
        expanded.as_mut_slice(),
    )?;
    let (key, nonce) = expanded.split_at(32);
    Ok((Aes256Gcm::new(key.into()), *Nonce::from_slice(nonce)))
}

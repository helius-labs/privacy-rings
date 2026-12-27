use spr_hasher::primitives::hash_bytes;

use crate::{
    constants::{ED25519_PUBKEY_LEN, SIGNING_PUBKEY_LEN},
    error::KeypairError,
    v1::{X25519Pubkey, X25519_PUBKEY_LEN},
    v2::{MlKemPubkey, ML_KEM_1024_PUBKEY_LEN, ML_KEM_512_PUBKEY_LEN, ML_KEM_768_PUBKEY_LEN},
    KeyVersion,
};

pub(crate) const SIGNATURE_TYPE_ED25519: u8 = 0x01;
pub(crate) const SIGNATURE_TYPE_PDA: u8 = 0x02;

/// The owner's encoding, not always a curve point: a PDA is off the Ed25519
/// curve and cannot sign. A `Pda` owner is identical to an `Ed25519` owner in
/// every public-data path; only the secret paths (client signing, role
/// derivation from a signing key) refuse it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Curve {
    Ed25519,
    Pda,
}

impl From<Curve> for u8 {
    fn from(value: Curve) -> Self {
        match value {
            Curve::Ed25519 => SIGNATURE_TYPE_ED25519,
            Curve::Pda => SIGNATURE_TYPE_PDA,
        }
    }
}

impl TryFrom<u8> for Curve {
    type Error = KeypairError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            SIGNATURE_TYPE_ED25519 => Ok(Curve::Ed25519),
            SIGNATURE_TYPE_PDA => Ok(Curve::Pda),
            other => Err(KeypairError::InvalidSignatureType(other)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify), tsify(type = "Uint8Array"))]
pub struct SigningPubkey([u8; SIGNING_PUBKEY_LEN]);

impl SigningPubkey {
    pub fn from_ed25519(pubkey: &[u8; ED25519_PUBKEY_LEN]) -> Self {
        let mut bytes = [0u8; SIGNING_PUBKEY_LEN];
        bytes[0] = u8::from(Curve::Ed25519);
        bytes[1..1 + ED25519_PUBKEY_LEN].copy_from_slice(pubkey);
        Self(bytes)
    }

    pub fn from_pda(pda: &solana_address::Address) -> Self {
        let mut bytes = [0u8; SIGNING_PUBKEY_LEN];
        bytes[0] = u8::from(Curve::Pda);
        bytes[1..1 + ED25519_PUBKEY_LEN].copy_from_slice(pda.as_array());
        Self(bytes)
    }

    /// All-zero owner of a padding (dummy) UTXO. `owner = 0` is permanently
    /// unspendable, so a real input never has it; it is the canonical dummy marker.
    /// Byte 0 names no owner scheme, so [`Self::curve`] rejects this value;
    /// gate on [`Self::is_zero`] first.
    pub fn zeroed() -> Self {
        Self([0u8; SIGNING_PUBKEY_LEN])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; SIGNING_PUBKEY_LEN]
    }

    pub fn from_bytes(bytes: [u8; SIGNING_PUBKEY_LEN]) -> Result<Self, KeypairError> {
        Curve::try_from(bytes[0])?;
        if bytes[SIGNING_PUBKEY_LEN - 1] != 0 {
            return Err(KeypairError::InvalidPublicKey);
        }
        Ok(Self(bytes))
    }

    pub fn curve(&self) -> Result<Curve, KeypairError> {
        Curve::try_from(self.0[0])
    }

    pub fn as_bytes(&self) -> &[u8; SIGNING_PUBKEY_LEN] {
        &self.0
    }

    pub fn as_ed25519(&self) -> Result<[u8; ED25519_PUBKEY_LEN], KeypairError> {
        if self.curve()? != Curve::Ed25519 {
            return Err(KeypairError::InvalidSignatureType(self.0[0]));
        }
        let mut body = [0u8; ED25519_PUBKEY_LEN];
        body.copy_from_slice(&self.0[1..1 + ED25519_PUBKEY_LEN]);
        Ok(body)
    }

    pub fn as_pda(&self) -> Result<[u8; ED25519_PUBKEY_LEN], KeypairError> {
        if self.curve()? != Curve::Pda {
            return Err(KeypairError::InvalidSignatureType(self.0[0]));
        }
        let mut body = [0u8; ED25519_PUBKEY_LEN];
        body.copy_from_slice(&self.0[1..1 + ED25519_PUBKEY_LEN]);
        Ok(body)
    }

    pub fn confidential_view_tag(&self) -> Result<[u8; 32], KeypairError> {
        match self.curve()? {
            Curve::Ed25519 => self.as_ed25519(),
            Curve::Pda => self.as_pda(),
        }
    }

    /// Commits the Solana owner identity with its domain tag.
    pub fn owner_proof_input_hash(&self) -> Result<[u8; 32], KeypairError> {
        Ok(spr_hasher::primitives::solana_owner_identity(
            &self.confidential_view_tag()?,
        )?)
    }

    /// A PDA or unknown encoding verifies nothing.
    pub fn verify_message(&self, message: &[u8], sig: &[u8; 64]) -> bool {
        match self.curve() {
            Ok(Curve::Ed25519) => {
                use ed25519_dalek::Verifier;

                let Ok(bytes) = self.as_ed25519() else {
                    return false;
                };
                let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) else {
                    return false;
                };
                match ed25519_dalek::Signature::try_from(sig.as_slice()) {
                    Ok(parsed) => vk.verify(message, &parsed).is_ok(),
                    Err(_) => false,
                }
            }
            Ok(Curve::Pda) | Err(_) => false,
        }
    }
}

/// The scheme of a viewing key, and the one a keypair publishes. Its tag is
/// the first byte of an encoded [`ViewingPubkey`] (`4 || u` for X25519);
/// for ML-KEM it is also the `scheme` byte of a key exchange message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewingScheme {
    X25519,
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl ViewingScheme {
    pub const fn tag(self) -> u8 {
        match self {
            Self::X25519 => 4,
            Self::MlKem512 => 5,
            Self::MlKem768 => 6,
            Self::MlKem1024 => 7,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            4 => Some(Self::X25519),
            5 => Some(Self::MlKem512),
            6 => Some(Self::MlKem768),
            7 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    /// X25519 keys are V1 keys, ML-KEM keys V2 keys.
    pub const fn version(self) -> KeyVersion {
        match self {
            Self::X25519 => KeyVersion::V1,
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => KeyVersion::V2,
        }
    }
}

/// The key senders encrypt to. Its first byte is its [`ViewingScheme::tag`]
/// (docs/pq-encryption.md, "Registry record V2").
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ViewingPubkey {
    X25519(X25519Pubkey),
    MlKem(MlKemPubkey),
}

impl ViewingPubkey {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.as_bytes().to_vec(),
            Self::MlKem(key) => key.to_bytes(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeypairError> {
        if bytes.first() != Some(&ViewingScheme::X25519.tag()) {
            return MlKemPubkey::from_bytes(bytes).map(Self::MlKem);
        }
        let bytes: [u8; X25519_PUBKEY_LEN] = bytes
            .try_into()
            .map_err(|_| KeypairError::InvalidPublicKey)?;
        X25519Pubkey::from_bytes(bytes).map(Self::X25519)
    }

    pub fn scheme(&self) -> ViewingScheme {
        match self {
            Self::X25519(_) => ViewingScheme::X25519,
            Self::MlKem(key) => key.scheme(),
        }
    }

    /// The key of the V1 encryption schemes.
    pub fn as_x25519(&self) -> Result<&X25519Pubkey, KeypairError> {
        match self {
            Self::X25519(key) => Ok(key),
            Self::MlKem(_) => Err(KeypairError::UnsupportedViewingScheme),
        }
    }

    /// The key of the V2 key exchange.
    pub fn as_ml_kem(&self) -> Result<&MlKemPubkey, KeypairError> {
        match self {
            Self::MlKem(key) => Ok(key),
            Self::X25519(_) => Err(KeypairError::UnsupportedViewingScheme),
        }
    }

    pub(crate) fn hash(&self) -> Result<[u8; 32], KeypairError> {
        let bytes = self.to_bytes();
        match self.scheme() {
            ViewingScheme::X25519 => hash_exact::<X25519_PUBKEY_LEN>(&bytes),
            ViewingScheme::MlKem512 => hash_exact::<ML_KEM_512_PUBKEY_LEN>(&bytes),
            ViewingScheme::MlKem768 => hash_exact::<ML_KEM_768_PUBKEY_LEN>(&bytes),
            ViewingScheme::MlKem1024 => hash_exact::<ML_KEM_1024_PUBKEY_LEN>(&bytes),
        }
    }
}

fn hash_exact<const N: usize>(bytes: &[u8]) -> Result<[u8; 32], KeypairError> {
    let bytes = bytes
        .try_into()
        .map_err(|_| KeypairError::InvalidPublicKey)?;
    Ok(hash_bytes::<N>(bytes)?)
}

impl From<X25519Pubkey> for ViewingPubkey {
    fn from(key: X25519Pubkey) -> Self {
        Self::X25519(key)
    }
}

impl From<MlKemPubkey> for ViewingPubkey {
    fn from(key: MlKemPubkey) -> Self {
        Self::MlKem(key)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for SigningPubkey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(&self.0, serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for SigningPubkey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: [u8; SIGNING_PUBKEY_LEN] = serde_bytes::deserialize(deserializer)?;
        if bytes == [0u8; SIGNING_PUBKEY_LEN] {
            return Ok(Self::zeroed());
        }
        Self::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

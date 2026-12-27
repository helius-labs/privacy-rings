use std::{fmt, str::FromStr};

use solana_signer::{Signer, SignerError};
use spr_hasher::primitives::hash_bytes;

use crate::{
    constants::SIGNING_PUBKEY_LEN,
    derivation::{DerivationVersion, Rail, RoleExpansion},
    error::KeypairError,
    hash::{owner_hash, poseidon},
    nullifier_key::{NullifierKey, NullifierPubkey},
    pubkey::{Curve, SigningPubkey, ViewingPubkey, ViewingScheme},
    signing_key::SigningKey,
    v1::{self, ViewingKey},
    v2,
};

const NULLIFIER_PUBKEY_LEN: usize = 32;

/// The length of an address with the largest viewing key. Bounds decoding of
/// untrusted input: base58 decoding is quadratic in the length.
const MAX_SHIELDED_ADDRESS_LEN: usize =
    SIGNING_PUBKEY_LEN + NULLIFIER_PUBKEY_LEN + v2::ML_KEM_1024_PUBKEY_LEN;

/// `signing_pk || nullifier_pk || viewing_pk`, the byte form the base58 text
/// address carries. The nullifier key belongs to the version of the viewing
/// key: V1 with X25519, V2 with ML-KEM.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify), tsify(type = "Uint8Array"))]
pub struct ShieldedAddress {
    pub signing_pubkey: SigningPubkey,
    pub nullifier_pubkey: NullifierPubkey,
    pub viewing_pubkey: ViewingPubkey,
}

impl ShieldedAddress {
    pub fn for_pda(
        pda: &solana_address::Address,
        nullifier_pubkey: NullifierPubkey,
        viewing_pubkey: impl Into<ViewingPubkey>,
    ) -> Self {
        Self {
            signing_pubkey: SigningPubkey::from_pda(pda),
            nullifier_pubkey,
            viewing_pubkey: viewing_pubkey.into(),
        }
    }

    /// The ownership projection used by SPP UTXO commitments. For a program
    /// public input representing this whole address, use [`Self::address_hash`].
    pub fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        owner_hash(&self.signing_pubkey, &self.nullifier_pubkey)
    }

    /// The program public-input hash of the owner and viewing key. Fails for an
    /// ML-KEM viewing key, see [`CompressedShieldedAddress::hash`].
    pub fn address_hash(&self) -> Result<[u8; 32], KeypairError> {
        CompressedShieldedAddress::try_from(self)?.hash()
    }

    pub fn solana_address(&self) -> Result<solana_address::Address, KeypairError> {
        let bytes = match self.signing_pubkey.curve()? {
            Curve::Ed25519 => self.signing_pubkey.as_ed25519()?,
            Curve::Pda => self.signing_pubkey.as_pda()?,
        };
        Ok(solana_address::Address::new_from_array(bytes))
    }

    pub fn confidential_view_tag(&self) -> Result<[u8; 32], KeypairError> {
        self.signing_pubkey.confidential_view_tag()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &self.signing_pubkey.as_bytes()[..],
            self.nullifier_pubkey.as_bytes(),
            &self.viewing_pubkey.to_bytes(),
        ]
        .concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeypairError> {
        let (signing, rest) = bytes
            .split_first_chunk::<SIGNING_PUBKEY_LEN>()
            .ok_or(KeypairError::InvalidShieldedAddress)?;
        let (nullifier_pubkey, viewing) = rest
            .split_first_chunk::<NULLIFIER_PUBKEY_LEN>()
            .ok_or(KeypairError::InvalidShieldedAddress)?;
        Ok(Self {
            signing_pubkey: SigningPubkey::from_bytes(*signing)?,
            nullifier_pubkey: NullifierPubkey::from_bytes(*nullifier_pubkey),
            viewing_pubkey: ViewingPubkey::from_bytes(viewing)?,
        })
    }
}

impl fmt::Display for ShieldedAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&bs58::encode(self.to_bytes()).into_string())
    }
}

impl FromStr for ShieldedAddress {
    type Err = KeypairError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; MAX_SHIELDED_ADDRESS_LEN];
        let len = bs58::decode(text.trim())
            .onto(&mut bytes)
            .map_err(|_| KeypairError::InvalidShieldedAddress)?;
        Self::from_bytes(
            bytes
                .get(..len)
                .ok_or(KeypairError::InvalidShieldedAddress)?,
        )
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CompressedShieldedAddress {
    pub owner_hash: [u8; 32],
    pub viewing_pubkey: ViewingPubkey,
}

impl CompressedShieldedAddress {
    /// The program verifier and the circuits recompute this from a 33-byte
    /// X25519 key only, so an ML-KEM address is refused.
    pub fn hash(&self) -> Result<[u8; 32], KeypairError> {
        let ViewingPubkey::X25519(key) = &self.viewing_pubkey else {
            return Err(KeypairError::MlKemAddressHashUnspecified);
        };
        poseidon(&[&self.owner_hash, &hash_bytes(key.as_bytes())?])
    }
}

impl TryFrom<&ShieldedAddress> for CompressedShieldedAddress {
    type Error = KeypairError;

    fn try_from(address: &ShieldedAddress) -> Result<Self, Self::Error> {
        Ok(Self {
            owner_hash: address.owner_hash()?,
            viewing_pubkey: address.viewing_pubkey.clone(),
        })
    }
}

/// The key version whose address and owner a [`ShieldedKeypair`] presents.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum KeyVersion {
    /// X25519 viewing key and the nullifier key from the `OffchainV0` seed.
    V1,
    /// ML-KEM viewing key and the nullifier key from the `OffchainV1` seed.
    V2,
}

/// A signing key with its V1 keys and, unless built with a shared viewing key,
/// its V2 keys. [`Self::shielded_address`], [`Self::owner_hash`] and
/// [`Self::compressed_address`] use [`Self::scheme`], chosen at construction;
/// every other operation names its version through [`Self::v1`] or
/// [`Self::v2`].
#[derive(Clone)]
pub struct ShieldedKeypair {
    signing_key: SigningKey,
    version: KeyVersion,
    v1: v1::Keys,
    /// Present whenever `version` is V2.
    v2: Option<v2::Keys>,
}

impl Signer for ShieldedKeypair {
    fn try_pubkey(&self) -> Result<solana_address::Address, SignerError> {
        if self.curve() != Curve::Ed25519 {
            return Err(KeypairError::NoSolanaAddress.into());
        }
        let bytes = self.signing_pubkey().as_ed25519()?;
        Ok(solana_address::Address::new_from_array(bytes))
    }

    fn try_sign_message(&self, message: &[u8]) -> Result<solana_keypair::Signature, SignerError> {
        if self.curve() != Curve::Ed25519 {
            return Err(KeypairError::NotEd25519.into());
        }
        Ok(solana_keypair::Signature::from(self.sign_message(message)?))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

impl ShieldedKeypair {
    /// A fresh random V2 keypair on the eddsa rail.
    pub fn new_ed25519() -> Result<Self, KeypairError> {
        Self::from_keypair(SigningKey::new_ed25519())
    }

    /// A fresh random V1 keypair on the eddsa rail.
    pub fn new_ed25519_v1() -> Result<Self, KeypairError> {
        Self::from_keypair_v1(SigningKey::new_ed25519())
    }

    /// A V2 keypair: both key versions expand from deterministic signatures
    /// over the derivation messages.
    pub fn from_keypair<K: Into<SigningKey>>(keypair: K) -> Result<Self, KeypairError> {
        Self::derive(keypair.into(), KeyVersion::V2)
    }

    /// A V1 keypair with the same derived keys as [`Self::from_keypair`]; its
    /// V2 keys stay available through [`Self::v2`].
    pub fn from_keypair_v1<K: Into<SigningKey>>(keypair: K) -> Result<Self, KeypairError> {
        Self::derive(keypair.into(), KeyVersion::V1)
    }

    fn derive(signing_key: SigningKey, version: KeyVersion) -> Result<Self, KeypairError> {
        let (nullifier_key, viewing_key) =
            v1::derivation::expand_roles(&signing_key.derivation_seed()?, signing_key.curve())?;
        let v2 = v2::Keys::from_derivation_seed(
            &signing_key.versioned_derivation_seed(DerivationVersion::OffchainV1)?,
        )?;
        Ok(Self {
            signing_key,
            version,
            v1: v1::Keys {
                nullifier_key,
                viewing_key,
            },
            v2: Some(v2),
        })
    }

    /// A V1 keypair with a shared viewing key in place of the derived one. The
    /// nullifier key is still derived from the signing key, so no argument can
    /// detach it. It has no V2 keys.
    pub fn with_v1_viewing_key(
        signing_key: SigningKey,
        viewing_key: ViewingKey,
    ) -> Result<Self, KeypairError> {
        let seed = signing_key.derivation_seed()?;
        let nullifier_key =
            RoleExpansion::new(&seed, Rail::from_curve(signing_key.curve())?).nullifier_key()?;
        Ok(Self {
            signing_key,
            version: KeyVersion::V1,
            v1: v1::Keys {
                nullifier_key,
                viewing_key,
            },
            v2: None,
        })
    }

    /// Publish `scheme` instead: X25519 for the V1 identity, an ML-KEM
    /// scheme for the V2 identity with that key. X25519 leaves the ML-KEM
    /// scheme of [`Self::v2`] as it is.
    pub fn with_scheme(mut self, scheme: ViewingScheme) -> Result<Self, KeypairError> {
        self.version = scheme.version();
        if self.version == KeyVersion::V2 {
            self.v2
                .as_mut()
                .ok_or(KeypairError::NoV2Keys)?
                .set_scheme(scheme);
        }
        Ok(self)
    }

    pub fn scheme(&self) -> ViewingScheme {
        self.versioned_v2()
            .map_or(ViewingScheme::X25519, |v2| v2.keys.scheme())
    }

    pub fn version(&self) -> KeyVersion {
        self.version
    }

    pub fn v1(&self) -> v1::ShieldedKeys<'_> {
        v1::ShieldedKeys {
            signing_key: &self.signing_key,
            keys: &self.v1,
        }
    }

    pub fn v2(&self) -> Option<v2::ShieldedKeys<'_>> {
        self.v2.as_ref().map(|keys| v2::ShieldedKeys {
            signing_key: &self.signing_key,
            keys,
        })
    }

    /// The V2 keys when [`Self::version`] is V2.
    fn versioned_v2(&self) -> Option<v2::ShieldedKeys<'_>> {
        match self.version() {
            KeyVersion::V1 => None,
            KeyVersion::V2 => self.v2(),
        }
    }

    /// The nullifier key of `version`. `None` for V2 on a keypair without V2
    /// keys.
    pub fn nullifier_key(&self, version: KeyVersion) -> Option<&NullifierKey> {
        match version {
            KeyVersion::V1 => Some(&self.v1.nullifier_key),
            KeyVersion::V2 => self.v2.as_ref().map(|keys| &keys.nullifier_key),
        }
    }

    /// The version whose nullifier key `nullifier_pubkey` names. A UTXO commits
    /// to one nullifier key, so this selects the key that spends it.
    pub fn version_of(
        &self,
        nullifier_pubkey: &NullifierPubkey,
    ) -> Result<KeyVersion, KeypairError> {
        for version in [KeyVersion::V2, KeyVersion::V1] {
            if let Some(key) = self.nullifier_key(version) {
                if key.pubkey()? == *nullifier_pubkey {
                    return Ok(version);
                }
            }
        }
        Err(KeypairError::UnknownNullifierKey)
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn signing_pubkey(&self) -> SigningPubkey {
        self.signing_key.pubkey()
    }

    pub fn curve(&self) -> Curve {
        self.signing_key.curve()
    }

    pub fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        match self.versioned_v2() {
            Some(v2) => v2.shielded_address(),
            None => self.v1().shielded_address(),
        }
    }

    pub fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        match self.versioned_v2() {
            Some(v2) => v2.owner_hash(),
            None => self.v1().owner_hash(),
        }
    }

    pub fn compressed_address(&self) -> Result<CompressedShieldedAddress, KeypairError> {
        CompressedShieldedAddress::try_from(&self.shielded_address()?)
    }

    pub fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], KeypairError> {
        self.signing_key.sign_message(message)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ShieldedAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(&self.to_bytes(), serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ShieldedAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(ShieldedAddressVisitor)
    }
}

#[cfg(feature = "serde")]
struct ShieldedAddressVisitor;

#[cfg(feature = "serde")]
impl<'de> serde::de::Visitor<'de> for ShieldedAddressVisitor {
    type Value = ShieldedAddress;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "at most {MAX_SHIELDED_ADDRESS_LEN} shielded address bytes"
        )
    }

    fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        ShieldedAddress::from_bytes(bytes).map_err(E::custom)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut bytes = Vec::with_capacity(MAX_SHIELDED_ADDRESS_LEN);
        while let Some(byte) = seq.next_element()? {
            if bytes.len() == MAX_SHIELDED_ADDRESS_LEN {
                return Err(serde::de::Error::invalid_length(bytes.len() + 1, &self));
            }
            bytes.push(byte);
        }
        self.visit_bytes(&bytes)
    }
}

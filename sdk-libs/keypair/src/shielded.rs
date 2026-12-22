use std::{fmt, str::FromStr};

use solana_signer::{Signer, SignerError};

use crate::{
    constants::SIGNING_PUBKEY_LEN,
    derivation::{DerivationVersion, Rail, RoleExpansion},
    error::KeypairError,
    hash::{owner_hash, poseidon},
    nullifier_key::{NullifierKey, NullifierPubkey},
    pubkey::{Curve, SigningPubkey, ViewingPubkey},
    signing_key::SigningKey,
    v1::{self, ViewingKey},
    v2,
};

const NULLIFIER_PUBKEY_LEN: usize = 32;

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

    /// The program public-input hash of the owner and viewing key.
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
        let bytes = bs58::decode(text.trim())
            .into_vec()
            .map_err(|_| KeypairError::InvalidShieldedAddress)?;
        Self::from_bytes(&bytes)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CompressedShieldedAddress {
    pub owner_hash: [u8; 32],
    pub viewing_pubkey: ViewingPubkey,
}

impl CompressedShieldedAddress {
    pub fn hash(&self) -> Result<[u8; 32], KeypairError> {
        poseidon(&[&self.owner_hash, &self.viewing_pubkey.hash()?])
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

/// A signing key with the V1 keys and, for a keypair derived from its signing
/// key, the V2 keys. [`Self::shielded_address`], [`Self::owner_hash`] and
/// [`Self::compressed_address`] use the latest version the keypair holds;
/// every other operation names its version through [`Self::v1`] or
/// [`Self::v2`].
#[derive(Clone)]
pub struct ShieldedKeypair {
    pub signing_key: SigningKey,
    pub(crate) v1: v1::Keys,
    /// From the `OffchainV1` derivation seed; `None` for a keypair built with
    /// a shared viewing key.
    v2: Option<v2::Keys>,
}

/// The V1 nullifier key, for the V1 transaction paths.
impl AsRef<NullifierKey> for ShieldedKeypair {
    fn as_ref(&self) -> &NullifierKey {
        &self.v1.nullifier_key
    }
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
    /// A fresh random keypair on the eddsa rail: both role keys expand from
    /// the deterministic signature over the derivation message, and the owner
    /// has a Solana address.
    pub fn new_ed25519() -> Result<Self, KeypairError> {
        Self::from_keypair(SigningKey::new_ed25519())
    }

    pub fn from_keypair<K>(keypair: K) -> Result<Self, KeypairError>
    where
        K: Into<SigningKey>,
    {
        let signing_key: SigningKey = keypair.into();
        let seed = signing_key.derivation_seed()?;
        let viewing_key =
            RoleExpansion::new(&seed, Rail::from_curve(signing_key.curve())?).viewing_key()?;
        let v2 = v2::Keys::from_derivation_seed(
            &signing_key.versioned_derivation_seed(DerivationVersion::OffchainV1)?,
        )?;
        Ok(Self {
            v2: Some(v2),
            ..Self::with_viewing_key(signing_key, viewing_key)?
        })
    }

    /// Same derivation as [`Self::from_keypair`] with a shared viewing key in
    /// place of the derived one; the nullifier key is still derived from the
    /// signing key, so no argument can detach it.
    pub fn with_viewing_key(
        signing_key: SigningKey,
        viewing_key: ViewingKey,
    ) -> Result<Self, KeypairError> {
        let seed = signing_key.derivation_seed()?;
        let expansion = RoleExpansion::new(&seed, Rail::from_curve(signing_key.curve())?);
        Ok(Self {
            v1: v1::Keys {
                nullifier_key: expansion.nullifier_key()?,
                viewing_key,
            },
            signing_key,
            v2: None,
        })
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

    pub fn signing_pubkey(&self) -> SigningPubkey {
        self.signing_key.pubkey()
    }

    pub fn curve(&self) -> Curve {
        self.signing_key.curve()
    }

    pub fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        match self.v2() {
            Some(v2) => v2.shielded_address(),
            None => self.v1().shielded_address(),
        }
    }

    pub fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        match self.v2() {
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
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

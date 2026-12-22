//! V1 keys: the nullifier key and X25519 viewing key that expand from the
//! [`OffchainV0`](crate::derivation::DerivationVersion::OffchainV0) derivation
//! seed, or a shared viewing key in place of the derived one.

pub mod derivation;
mod encryption;
mod shielded_keypair_trait;
mod viewing_key;
mod viewing_key_trait;
mod x25519;

pub use encryption::symmetric_apply;
pub use shielded_keypair_trait::ShieldedKeypairTrait;
pub use viewing_key::{SharedViewTags, ViewingKey};
pub use viewing_key_trait::ViewingKeyTrait;
pub use x25519::{X25519Keypair, X25519Pubkey, X25519_KEY_TAG, X25519_PUBKEY_LEN};

use crate::{
    hash::owner_hash,
    pubkey::ViewingPubkey,
    shielded::{CompressedShieldedAddress, ShieldedAddress},
    signing_key::SigningKey,
    KeypairError, NullifierKey,
};

#[derive(Clone)]
pub(crate) struct Keys {
    pub(crate) nullifier_key: NullifierKey,
    pub(crate) viewing_key: ViewingKey,
}

/// A keypair's V1 keys together with its signing key. It implements
/// [`ShieldedKeypairTrait`] and [`ViewingKeyTrait`] for the V1 transaction
/// paths.
#[derive(Clone, Copy)]
pub struct ShieldedKeys<'a> {
    pub(crate) signing_key: &'a SigningKey,
    pub(crate) keys: &'a Keys,
}

impl<'a> ShieldedKeys<'a> {
    /// The X25519 address with the V1 nullifier key.
    pub fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        Ok(ShieldedAddress {
            signing_pubkey: self.signing_key.pubkey(),
            nullifier_pubkey: self.keys.nullifier_key.pubkey()?,
            viewing_pubkey: ViewingPubkey::X25519(self.viewing_pubkey()),
        })
    }

    pub fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        owner_hash(
            &self.signing_key.pubkey(),
            &self.keys.nullifier_key.pubkey()?,
        )
    }

    pub fn compressed_address(&self) -> Result<CompressedShieldedAddress, KeypairError> {
        CompressedShieldedAddress::try_from(&self.shielded_address()?)
    }

    pub fn nullifier_key(&self) -> &'a NullifierKey {
        &self.keys.nullifier_key
    }

    pub fn nullifier(
        &self,
        utxo_hash: &[u8; 32],
        blinding: &[u8; 32],
    ) -> Result<[u8; 32], KeypairError> {
        self.keys.nullifier_key.nullifier(utxo_hash, blinding)
    }

    pub fn viewing_key(&self) -> &'a ViewingKey {
        &self.keys.viewing_key
    }

    pub fn viewing_pubkey(&self) -> X25519Pubkey {
        self.keys.viewing_key.pubkey()
    }
}

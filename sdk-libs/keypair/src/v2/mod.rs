//! Post-quantum V2 keys. They derive from the
//! [`OffchainV1`](crate::derivation::DerivationVersion::OffchainV1) derivation
//! seed, not the V0 seed the V1 keys use. See `docs/pq-encryption.md`,
//! sections "Key exchange", "Wallet restore" and "Output encryption".

mod confidential_aes;
mod derivation;
mod ml_kem;
mod view_root;

pub use confidential_aes::{TxKey, TX_KEY_LEN};
pub use ml_kem::{
    MlKemKeypair, MlKemPubkey, ML_KEM_1024_CIPHERTEXT_LEN, ML_KEM_1024_PUBKEY_LEN,
    ML_KEM_512_CIPHERTEXT_LEN, ML_KEM_512_PUBKEY_LEN, ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_PUBKEY_LEN,
};
pub use view_root::{PairSecret, ViewRoot, ENCRYPTED_PAIR_SECRET_LEN, PAIR_SECRET_LEN};

use crate::{
    derivation::{Rail, RoleExpansion},
    hash::owner_hash,
    pubkey::{ViewingPubkey, ViewingScheme},
    shielded::{CompressedShieldedAddress, ShieldedAddress},
    signing_key::SigningKey,
    KeypairError, NullifierKey,
};

/// The scheme a keypair publishes unless built otherwise, and the ML-KEM key
/// [`ShieldedKeys`] uses while the keypair publishes X25519.
pub const DEFAULT_ML_KEM_SCHEME: ViewingScheme = ViewingScheme::MlKem768;

/// The nullifier key and view root an ed25519 owner holds under V2.
#[derive(Clone)]
pub(crate) struct Keys {
    pub(crate) nullifier_key: NullifierKey,
    pub(crate) view_root: ViewRoot,
}

/// Expands the V2 roles from a `derivation_seed` produced by a
/// hardware-resident signing key: an ed25519 signature over the `OffchainV1`
/// derivation message. The nullifier key expands from it exactly as the V1
/// nullifier key expands from the `OffchainV0` seed.
pub fn expand_roles(derivation_seed: &[u8]) -> Result<(NullifierKey, ViewRoot), KeypairError> {
    let view_root = ViewRoot::from_derivation_seed(derivation_seed)?;
    let nullifier_key = RoleExpansion::new(derivation_seed, Rail::Ed25519).nullifier_key()?;
    Ok((nullifier_key, view_root))
}

/// A keypair's V2 keys together with its signing key.
#[derive(Clone, Copy)]
pub struct ShieldedKeys<'a> {
    pub(crate) signing_key: &'a SigningKey,
    pub(crate) keys: &'a Keys,
    /// Always an ML-KEM scheme.
    pub(crate) scheme: ViewingScheme,
}

impl<'a> ShieldedKeys<'a> {
    /// The address of [`Self::ml_kem_keypair`] with the V2 nullifier key.
    pub fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        Ok(ShieldedAddress {
            signing_pubkey: self.signing_key.pubkey(),
            nullifier_pubkey: self.keys.nullifier_key.pubkey()?,
            viewing_pubkey: ViewingPubkey::MlKem(self.ml_kem_keypair()?.pubkey()),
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

    pub fn view_root(&self) -> &'a ViewRoot {
        &self.keys.view_root
    }

    /// The ML-KEM keypair of the keypair's scheme, or of
    /// [`DEFAULT_ML_KEM_SCHEME`] while it publishes X25519.
    pub fn ml_kem_keypair(&self) -> Result<MlKemKeypair, KeypairError> {
        self.keys.view_root.ml_kem_keypair(self.scheme)
    }
}

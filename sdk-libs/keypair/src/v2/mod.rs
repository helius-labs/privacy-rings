//! Post-quantum V2 keys. They derive from the
//! [`OffchainV1`](crate::derivation::DerivationVersion::OffchainV1) derivation
//! seed, not the V0 seed the V1 keys use. See `docs/pq-encryption.md`,
//! sections "Key exchange", "Wallet restore" and "Output encryption".

mod confidential_aes;
mod derivation;
mod ml_kem;
mod view_root;

pub use confidential_aes::{TxKey, TX_KEY_LEN};
pub use ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemPubkey};
pub use view_root::{PairSecret, ViewRoot, ENCRYPTED_PAIR_SECRET_LEN, PAIR_SECRET_LEN};

use crate::{
    derivation::{Rail, RoleExpansion},
    KeypairError, NullifierKey,
};

/// The nullifier key and view root an ed25519 owner holds under V2.
#[derive(Clone)]
pub struct Keys {
    pub nullifier_key: NullifierKey,
    pub view_root: ViewRoot,
}

impl Keys {
    /// `derivation_seed` is the ed25519 signature over the `OffchainV1`
    /// derivation message. The nullifier key expands from it exactly as the
    /// V1 nullifier key expands from the V0 seed.
    pub fn from_derivation_seed(derivation_seed: &[u8]) -> Result<Self, KeypairError> {
        Ok(Self {
            nullifier_key: RoleExpansion::new(derivation_seed, Rail::Ed25519).nullifier_key()?,
            view_root: ViewRoot::from_derivation_seed(derivation_seed)?,
        })
    }
}

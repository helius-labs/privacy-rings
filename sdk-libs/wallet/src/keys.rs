use std::fmt;

use solana_pubkey::Pubkey;
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::LocalShieldedKeys;
use zeroize::{Zeroize, Zeroizing};

use crate::error::WalletError;

/// Off-chain message `owner` signs once with Ed25519 to derive its shielded keys.
pub fn derivation_message(owner: &Pubkey) -> Vec<u8> {
    derivation::ed25519_derivation_message(&owner.to_bytes())
}

/// Exportable viewing and nullifier keys. Private fields are zeroized on drop
/// and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct WalletKeys {
    pub viewing_private_key: [u8; 32],
    pub viewing_public_key: [u8; 33],
    pub nullifier_private_key: [u8; 31],
    pub nullifier_public_key: [u8; 32],
    pub retired_viewing_private_keys: Vec<[u8; 32]>,
}

impl Drop for WalletKeys {
    fn drop(&mut self) {
        self.viewing_private_key.zeroize();
        self.nullifier_private_key.zeroize();
        for key in &mut self.retired_viewing_private_keys {
            key.zeroize();
        }
    }
}

impl fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKeys")
            .field("viewing_private_key", &"<redacted>")
            .field("viewing_public_key", &self.viewing_public_key)
            .field("nullifier_private_key", &"<redacted>")
            .field("nullifier_public_key", &self.nullifier_public_key)
            .field(
                "retired_viewing_private_keys",
                &format!("<{} redacted>", self.retired_viewing_private_keys.len()),
            )
            .finish()
    }
}

pub(crate) fn derive_keys(
    owner: &Pubkey,
    signature: &[u8],
) -> Result<LocalShieldedKeys, WalletError> {
    let seed: Zeroizing<[u8; derivation::ED25519_SEED_LEN]> = Zeroizing::new(
        signature
            .try_into()
            .map_err(|_| WalletError::InvalidDerivationSignature)?,
    );
    let message = derivation_message(owner);
    if !PublicKey::from_ed25519(&owner.to_bytes()).verify_message(&message, &seed) {
        return Err(WalletError::InvalidDerivationSignature);
    }
    let (nullifier, viewing) = derivation::expand_roles(seed.as_slice(), Curve::Ed25519)
        .map_err(|_| WalletError::InvalidDerivationSignature)?;
    build_local_keys(owner, nullifier, vec![viewing])
}

pub(crate) fn import_keys(
    owner: &Pubkey,
    saved: WalletKeys,
) -> Result<LocalShieldedKeys, WalletError> {
    let viewing = ViewingKey::from_canonical_bytes(&saved.viewing_private_key)
        .map_err(|_| WalletError::InvalidWalletKeys)?;
    let nullifier = NullifierKey::from_secret(saved.nullifier_private_key);
    let nullifier_pubkey = nullifier
        .pubkey()
        .map_err(|_| WalletError::InvalidWalletKeys)?;
    if *viewing.pubkey().as_bytes() != saved.viewing_public_key
        || nullifier_pubkey != saved.nullifier_public_key
    {
        return Err(WalletError::InvalidWalletKeys);
    }
    let mut viewing_keys = Vec::with_capacity(1 + saved.retired_viewing_private_keys.len());
    viewing_keys.push(viewing);
    for raw in &saved.retired_viewing_private_keys {
        let retired =
            ViewingKey::from_canonical_bytes(raw).map_err(|_| WalletError::InvalidWalletKeys)?;
        if !viewing_keys.iter().any(|k| k.pubkey() == retired.pubkey()) {
            viewing_keys.push(retired);
        }
    }
    build_local_keys(owner, nullifier, viewing_keys)
}

pub(crate) fn export_keys(keys: &LocalShieldedKeys) -> WalletKeys {
    let address = keys.shielded_address();
    let retired_viewing_private_keys = keys
        .viewing_keys()
        .iter()
        .filter(|key| key.pubkey() != address.viewing_pubkey)
        .map(|key| *key.secret_bytes())
        .collect();
    WalletKeys {
        viewing_private_key: *keys.viewing_key().secret_bytes(),
        viewing_public_key: *address.viewing_pubkey.as_bytes(),
        nullifier_private_key: *keys.nullifier_key().secret(),
        nullifier_public_key: address.nullifier_pubkey,
        retired_viewing_private_keys,
    }
}

fn build_local_keys(
    owner: &Pubkey,
    nullifier: NullifierKey,
    viewing: Vec<ViewingKey>,
) -> Result<LocalShieldedKeys, WalletError> {
    let active_viewing = viewing
        .first()
        .ok_or(WalletError::InvalidWalletKeys)?
        .pubkey();
    let address = ShieldedAddress {
        signing_pubkey: PublicKey::from_ed25519(&owner.to_bytes()),
        nullifier_pubkey: nullifier
            .pubkey()
            .map_err(|_| WalletError::InvalidWalletKeys)?,
        viewing_pubkey: active_viewing,
    };
    LocalShieldedKeys::new(address, viewing, nullifier).map_err(|_| WalletError::InvalidWalletKeys)
}

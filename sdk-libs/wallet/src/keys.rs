//! The wallet's shielded keys: expanded from one signature of its Solana
//! account, or imported from the application's storage.

use solana_pubkey::Pubkey;
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::LocalShieldedKeys;
use zeroize::Zeroizing;

use crate::{asset::parse_pubkey, error::WalletError};

/// The Zolana derivation message the wallet's signer signs once to open it.
pub fn derivation_message(solana_pubkey: String) -> Result<Vec<u8>, WalletError> {
    let owner = parse_pubkey(&solana_pubkey)?;
    Ok(derivation::ed25519_derivation_message(&owner.to_bytes()))
}

/// The wallet's derived keys, for the application's secure storage.
///
/// They open the wallet with
/// [`Wallet::open_with_keys`](crate::Wallet::open_with_keys) without a
/// derivation signature. They cannot move funds, but they show the wallet's
/// balances and history and link its spends.
///
/// - `viewing_private_key`: 32 bytes, the clamped X25519 secret.
/// - `viewing_public_key`: 33 bytes, `0x04` and the X25519 u-coordinate.
/// - `nullifier_private_key`: 31 bytes.
/// - `nullifier_public_key`: 32 bytes, the Poseidon hash of the private key.
pub struct WalletKeys {
    pub viewing_private_key: Vec<u8>,
    pub viewing_public_key: Vec<u8>,
    pub nullifier_private_key: Vec<u8>,
    pub nullifier_public_key: Vec<u8>,
}

/// The keys that read the wallet's UTXOs and complete its proof requests.
pub(crate) struct Keys {
    pub address: ShieldedAddress,
    /// The same keys, as the SDK's readers and builders take them.
    pub shielded: LocalShieldedKeys,
    /// Completes the spent inputs' nullifiers when proving.
    pub nullifier: NullifierKey,
    pub viewing: ViewingKey,
}

impl Keys {
    /// The keys `owner`'s signature over [`derivation_message`] expands to.
    pub fn derive(owner: &Pubkey, signature: &[u8]) -> Result<Self, WalletError> {
        let seed: Zeroizing<[u8; derivation::ED25519_SEED_LEN]> = Zeroizing::new(
            signature
                .try_into()
                .map_err(|_| WalletError::InvalidDerivationSignature)?,
        );
        let message = derivation::ed25519_derivation_message(&owner.to_bytes());
        if !PublicKey::from_ed25519(&owner.to_bytes()).verify_message(&message, &seed) {
            return Err(WalletError::InvalidDerivationSignature);
        }
        let (nullifier, viewing) = derivation::expand_roles(seed.as_slice(), Curve::Ed25519)
            .map_err(|_| WalletError::InvalidDerivationSignature)?;
        Self::new(owner, nullifier, viewing)
    }

    /// `saved` as [`Self::export`] returned it, each private key checked
    /// against its public key.
    pub fn import(owner: &Pubkey, saved: WalletKeys) -> Result<Self, WalletError> {
        let viewing_secret = Zeroizing::new(saved.viewing_private_key);
        let nullifier_secret = Zeroizing::new(saved.nullifier_private_key);
        let viewing = ViewingKey::from_canonical_bytes(
            viewing_secret.as_slice().try_into().map_err(invalid_keys)?,
        )
        .map_err(invalid_keys)?;
        let nullifier = NullifierKey::from_secret(
            nullifier_secret
                .as_slice()
                .try_into()
                .map_err(invalid_keys)?,
        );
        if viewing.pubkey().as_bytes().as_slice() != saved.viewing_public_key
            || nullifier.pubkey().map_err(invalid_keys)?.as_slice() != saved.nullifier_public_key
        {
            return Err(WalletError::InvalidWalletKeys);
        }
        Self::new(owner, nullifier, viewing)
    }

    pub fn export(&self) -> WalletKeys {
        WalletKeys {
            viewing_private_key: self.viewing.secret_bytes().to_vec(),
            viewing_public_key: self.address.viewing_pubkey.as_bytes().to_vec(),
            nullifier_private_key: self.nullifier.secret().to_vec(),
            nullifier_public_key: self.address.nullifier_pubkey.to_vec(),
        }
    }

    fn new(
        owner: &Pubkey,
        nullifier: NullifierKey,
        viewing: ViewingKey,
    ) -> Result<Self, WalletError> {
        let address = ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(&owner.to_bytes()),
            nullifier_pubkey: nullifier.pubkey().map_err(invalid_keys)?,
            viewing_pubkey: viewing.pubkey(),
        };
        Ok(Self {
            address,
            shielded: LocalShieldedKeys::new(address, vec![viewing.clone()], nullifier.clone())?,
            nullifier,
            viewing,
        })
    }
}

/// Saved keys that are malformed or do not match their public keys.
fn invalid_keys<E>(_: E) -> WalletError {
    WalletError::InvalidWalletKeys
}

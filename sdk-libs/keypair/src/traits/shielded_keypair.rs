use crate::{
    error::KeypairError,
    nullifier_key::{NullifierKey, NullifierPubkey},
    pubkey::{Curve, SigningPubkey},
    shielded::{CompressedShieldedAddress, ShieldedAddress, ShieldedKeypair},
    v1::X25519Pubkey,
};

/// The keypair-level operations a shielded wallet needs that are *not* covered by
/// [`crate::v1::ViewingKeyTrait`] — signing identity, address derivation,
/// spend signing, and nullifier derivation. View-tag derivation and UTXO
/// encryption/decryption live on `ViewingKeyTrait`; a backend exposes both.
///
/// Custody boundary: only the signing key can be hardware-resident — the
/// signing methods are fallible for that reason, and the nullifier and viewing
/// secrets are derivable from the device-produced seed alone
/// ([`crate::SigningKey::derivation_seed`]).
/// Both secrets stay host-side by design: both are private proof inputs, so
/// `nullifier_key()` returning the raw key is part of the minimal surface.
/// Construction is intentionally excluded, and so is signing-key ECDH: its
/// only consumer is role derivation at bootstrap, which every backend covers
/// through its own seed derivation.
pub trait ShieldedKeypairTrait {
    // --- identity ---

    fn signing_pubkey(&self) -> SigningPubkey;

    fn viewing_pubkey(&self) -> X25519Pubkey;

    /// The owner scheme selects signature or PDA authority checks.
    fn curve(&self) -> Curve;

    fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError>;

    fn owner_hash(&self) -> Result<[u8; 32], KeypairError>;

    fn compressed_address(&self) -> Result<CompressedShieldedAddress, KeypairError>;

    // --- signing ---

    /// The scheme's native message signature: ed25519 over the raw bytes
    /// (RFC 8032). PDA owners cannot sign.
    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], KeypairError>;

    // --- nullifiers ---

    fn nullifier(
        &self,
        utxo_hash: &[u8; 32],
        blinding: &[u8; 32],
    ) -> Result<[u8; 32], KeypairError>;

    /// The owner's nullifier key, used to build spendable inputs.
    fn nullifier_key(&self) -> NullifierKey;

    fn nullifier_pubkey(&self) -> Result<NullifierPubkey, KeypairError> {
        self.nullifier_key().pubkey()
    }
}

/// The V1 keys: the transaction paths behind this trait build V1 outputs.
/// Inherent methods win method resolution over trait methods of the same
/// name, so `self.foo()` calls the concrete impl, not the trait method being
/// defined.
impl ShieldedKeypairTrait for ShieldedKeypair {
    fn signing_pubkey(&self) -> SigningPubkey {
        self.signing_pubkey()
    }

    fn viewing_pubkey(&self) -> X25519Pubkey {
        self.v1().viewing_pubkey()
    }

    fn curve(&self) -> Curve {
        self.curve()
    }

    fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        self.v1().shielded_address()
    }

    fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        self.v1().owner_hash()
    }

    fn compressed_address(&self) -> Result<CompressedShieldedAddress, KeypairError> {
        self.v1().compressed_address()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], KeypairError> {
        self.sign_message(message)
    }

    fn nullifier(
        &self,
        utxo_hash: &[u8; 32],
        blinding: &[u8; 32],
    ) -> Result<[u8; 32], KeypairError> {
        self.v1().nullifier(utxo_hash, blinding)
    }

    fn nullifier_key(&self) -> NullifierKey {
        self.v1().nullifier_key().clone()
    }
}

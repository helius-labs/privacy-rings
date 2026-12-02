//! Minimal contract harness for verifying hardware-wallet compatibility with
//! `spr-keypair`'s Ed25519 role derivation (`ed25519_derivation_message` ->
//! `expand_roles`).
//!
//! To onboard a new hardware wallet (Ledger, Trezor, Keystone, SeedVault, ...),
//! implement [`HardwareWallet`] and run [`assert_derivation_flow`] (and
//! [`assert_derivation_deterministic`]) against it.

#[cfg(feature = "aws-kms")]
pub mod kms;

#[cfg(feature = "ledger")]
pub mod ledger;

use solana_address::Address;
use spr_keypair::{
    derivation::{ed25519_derivation_message, expand_roles},
    Curve, KeypairError, NullifierKey, PublicKey, ShieldedAddress, ViewingKey, X25519Pubkey,
};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum HwWalletError {
    #[error("no supported hardware wallet found")]
    DeviceNotFound,

    #[error("device is locked; unlock it and open the Solana app")]
    LockedDevice,

    #[error("user rejected the request on the device")]
    UserRejected,

    #[error("device requires blind signing to be enabled (0x6808)")]
    BlindSigningRequired,

    #[error("Solana app is not open on the device (status 0x{0:04x})")]
    AppNotOpen(u16),

    #[error("device returned status word 0x{0:04x}")]
    StatusWord(u16),

    #[error("invalid BIP32 derivation path: {0}")]
    InvalidPath(String),

    #[error("unsupported key configuration: {0}")]
    UnsupportedKey(String),

    #[error("malformed response from device: {0}")]
    Protocol(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("keypair error: {0}")]
    Keypair(#[from] KeypairError),
}

/// Minimal surface a hardware wallet needs to bootstrap a shielded identity.
pub trait HardwareWallet {
    /// Human-readable backend name for test diagnostics.
    fn name(&self) -> &'static str;

    /// Returns the 32-byte Ed25519 public key for the active account.
    fn pubkey(&self) -> Result<[u8; 32], HwWalletError>;

    /// Signs a serialized Solana off-chain message and returns the 64-byte
    /// RFC 8032 Ed25519 signature.
    fn sign_offchain_message(&self, message: &[u8]) -> Result<Zeroizing<[u8; 64]>, HwWalletError>;
}

/// Public identity material produced by [`assert_derivation_flow`].
/// Secret keys stay zeroized inside the harness and are never logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedIdentity {
    pub solana_address: Address,
    pub shielded_address: ShieldedAddress,
    pub owner_hash: [u8; 32],
    pub nullifier_pubkey: [u8; 32],
    pub viewing_pubkey: X25519Pubkey,
}

fn derive_roles_from_wallet(
    wallet: &dyn HardwareWallet,
) -> Result<(DerivedIdentity, NullifierKey, ViewingKey), HwWalletError> {
    let raw_pubkey = wallet.pubkey()?;
    let signing_pubkey = PublicKey::from_ed25519(&raw_pubkey);
    let envelope = ed25519_derivation_message(&raw_pubkey);

    let seed = wallet.sign_offchain_message(&envelope)?;
    assert!(
        signing_pubkey.verify_message(&envelope, &seed),
        "{}: Ed25519 signature did not verify over the exact 99-byte derivation envelope",
        wallet.name()
    );

    let (nullifier_key, viewing_key) = expand_roles(seed.as_slice(), Curve::Ed25519)?;
    let nullifier_pubkey = nullifier_key.pubkey()?;
    let viewing_pubkey = viewing_key.pubkey();
    let shielded_address = ShieldedAddress {
        signing_pubkey,
        nullifier_pubkey,
        viewing_pubkey,
    };
    let owner_hash = shielded_address.owner_hash()?;

    let identity = DerivedIdentity {
        solana_address: Address::new_from_array(raw_pubkey),
        shielded_address,
        owner_hash,
        nullifier_pubkey,
        viewing_pubkey,
    };
    Ok((identity, nullifier_key, viewing_key))
}

/// Runs the full derivation contract against `wallet`:
/// 1. Reads the Ed25519 pubkey and builds `ed25519_derivation_message`.
/// 2. Has the device sign the off-chain message and verifies the Ed25519
///    signature over those exact bytes.
/// 3. Expands `(NullifierKey, ViewingKey)` via `spr_keypair::derivation::expand_roles`.
/// 4. Smoke-tests the derived `ViewingKey` (transaction viewing key + slot
///    encrypt/decrypt round-trip) and `NullifierKey`.
pub fn assert_derivation_flow(
    wallet: &dyn HardwareWallet,
) -> Result<DerivedIdentity, HwWalletError> {
    let (identity, nullifier_key, viewing_key) = derive_roles_from_wallet(wallet)?;

    // Smoke-test the derived ViewingKey end-to-end (tx viewing key + UTXO cipher).
    let first_nullifier = nullifier_key.nullifier(&[1u8; 32], &[2u8; 32])?;
    let tx_vk = viewing_key.get_transaction_viewing_key(&first_nullifier)?;
    let salt = [7u8; 16];
    let plaintext = b"hw-wallet-viewing-key-check";
    let ciphertext = tx_vk.encrypt_slot(&identity.viewing_pubkey, plaintext, salt, 0)?;
    let decrypted = viewing_key.decrypt_utxo(&ciphertext, &tx_vk.pubkey(), salt, 0)?;
    assert_eq!(
        decrypted,
        plaintext,
        "{}: derived viewing key failed slot encrypt/decrypt round-trip",
        wallet.name()
    );

    Ok(identity)
}

/// Signs the derivation message twice and asserts the wallet is RFC 8032
/// deterministic (identical `DerivedIdentity` across both signatures).
pub fn assert_derivation_deterministic(
    wallet: &dyn HardwareWallet,
) -> Result<DerivedIdentity, HwWalletError> {
    let first = assert_derivation_flow(wallet)?;
    let second = assert_derivation_flow(wallet)?;
    assert_eq!(
        first,
        second,
        "{}: derivation is not deterministic across repeated off-chain signatures",
        wallet.name()
    );
    Ok(first)
}

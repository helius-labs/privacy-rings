//! Swift and Kotlin bindings for reading a Zolana private wallet.
//!
//! [UniFFI](https://mozilla.github.io/uniffi-rs/) generates a Swift module
//! and a Kotlin package from this crate: for a native iOS or Android app, or
//! for a React Native or Kotlin Multiplatform module on top of them. Note
//! decryption is the SDK's own Rust (`spr-client`, `spr-transaction`), so it
//! runs at native speed and off the application's threads.
//!
//! The SDK's API is generic over its RPC, indexer and keys, which a binding
//! generator cannot export. This crate fixes those choices and exports one
//! object, [`SprWallet`]:
//!
//! - every call that reads, or handles the keys, is `async` and runs on a
//!   thread of this library's own, so no caller's thread is held while the
//!   wallet reads and decrypts;
//! - the application's HTTP client is a [`SprTransport`] it implements, and
//!   the library opens no connection of its own;
//! - failures arrive as [`WalletError`].
//!
//! It reads, and it builds the wallet's transactions: registration,
//! deposits, private transfers and withdrawals, each returned unsigned for
//! the application's signers. It holds no Solana key, signs nothing and
//! sends nothing; a spend is proved by the prover the application names,
//! never on the device.

mod actions;
mod activity;
mod error;
mod ledger;
mod transport;
mod types;
mod wallet;
mod worker;

pub use error::WalletError;
pub use transport::{SprTransport, TransportError};
pub use types::*;
pub use wallet::SprWallet;

uniffi::setup_scaffolding!();

/// The version of the Zolana SDK these bindings were built with: this
/// crate's own, which is released with the SDK's.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The Zolana derivation message the wallet's signer signs once, with
/// Ed25519, to open the wallet of `solana_pubkey`. Never sign it for anyone
/// else: the signature is the seed of the wallet's nullifier and viewing
/// keys.
#[uniffi::export]
pub fn derivation_message(solana_pubkey: String) -> Result<Vec<u8>, WalletError> {
    let owner: solana_pubkey::Pubkey =
        solana_pubkey
            .parse()
            .map_err(|_| WalletError::InvalidAddress {
                address: solana_pubkey,
            })?;
    Ok(spr_keypair::derivation::ed25519_derivation_message(
        &owner.to_bytes(),
    ))
}

/// The transaction of `message`, an [`UnsignedTransaction`]'s, with
/// `signatures` in their signers' slots: the bytes an RPC or a sponsor
/// takes. A signer without a signature keeps an empty slot for whoever
/// signs next, as a sponsor does. Each signature is checked first.
#[uniffi::export]
pub fn signed_transaction(
    message: Vec<u8>,
    signatures: Vec<TransactionSignature>,
) -> Result<Vec<u8>, WalletError> {
    actions::signed_transaction(&message, &signatures)
}

/// The address of the shielded pool's registration of `mint`: an account
/// that exists once the pool has registered the mint, which is what a
/// deposit of it needs.
#[uniffi::export]
pub fn asset_registry_address(mint: String) -> Result<String, WalletError> {
    let mint: solana_pubkey::Pubkey = mint
        .parse()
        .map_err(|_| WalletError::InvalidAddress { address: mint })?;
    Ok(spr_interface::pda::spl_asset_registry(&mint).to_string())
}

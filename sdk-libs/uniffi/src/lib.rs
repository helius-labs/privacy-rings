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
//! It reads only. It builds no transaction and holds no prover.

mod activity;
mod error;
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

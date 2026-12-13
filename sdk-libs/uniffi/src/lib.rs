//! Swift and Kotlin bindings for a Zolana private wallet.
//!
//! [UniFFI](https://mozilla.github.io/uniffi-rs/) generates a Swift module
//! and a Kotlin package from this crate: for a native iOS or Android app, or
//! for a React Native or Kotlin Multiplatform module on top of them.
//!
//! The wallet is `spr-wallet`'s. This crate adds what a binding needs and no
//! wallet behaviour:
//!
//! - one object, [`SprWallet`], whose calls are `async` and run on a thread
//!   of this library's own, so no caller's thread is held;
//! - the application's HTTP client as a [`SprTransport`] it implements, with
//!   every request bounded;
//! - the wallet's records, enums and [`WalletError`], declared again for the
//!   generator and checked against `spr-wallet`'s by the compiler.
//!
//! The wallet holds no Solana key and signs nothing; a spend is proved by the
//! prover the application names, never on the device.

mod error;
mod signing;
mod transport;
mod types;
mod wallet;
mod worker;

pub use error::WalletError;
pub use signing::signed_transaction;
pub use transport::{SprTransport, TransportError};
pub use types::*;
pub use wallet::{CachedOutput, PreparedTransaction, SprWallet};

uniffi::setup_scaffolding!();

/// The version of the Zolana SDK these bindings were built with: this
/// crate's own, which is released with the SDK's.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The Zolana derivation message the wallet's signer signs once, with
/// Ed25519, to open the wallet of `solana_pubkey`.
///
/// Never sign it for anyone else: the signature is the seed of the wallet's
/// nullifier and viewing keys.
#[uniffi::export]
pub fn derivation_message(solana_pubkey: String) -> Result<Vec<u8>, WalletError> {
    spr_wallet::derivation_message(solana_pubkey)
}

/// The address of the cache account `target` names, base58.
#[uniffi::export]
pub fn cache_address(target: CacheTarget) -> Result<String, WalletError> {
    target.cache_address()
}

/// The Poseidon hash of 1 to 12 inputs of 32 bytes each.
#[uniffi::export]
pub fn poseidon_hash(inputs: Vec<Vec<u8>>) -> Result<Vec<u8>, WalletError> {
    spr_wallet::poseidon_hash(inputs)
}

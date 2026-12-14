//! Swift and Kotlin bindings for [`spr_wallet::Wallet`], generated with UniFFI.
//!
//! This crate owns only the binding boundary:
//! - [`SprWallet`]: async Swift/Kotlin wrapper running blocking wallet calls on
//!   worker threads, with explicit [`SprWallet::discard`];
//! - [`SprTransport`]: foreign HTTP callback adapted into `SprClient<SolanaRpc>`;
//! - string/byte UniFFI records, enums and [`WalletError`].

mod error;
mod transport;
mod types;
mod wallet;
mod worker;

pub use error::WalletError;
pub use transport::{SprTransport, TransportError};
pub use types::*;
pub use wallet::{PreparedTransaction, SprWallet};

uniffi::setup_scaffolding!();

/// The version of the Zolana SDK these bindings were built with.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The Zolana off-chain derivation message `solana_pubkey` signs once with
/// Ed25519 to open its wallet.
#[uniffi::export]
pub fn derivation_message(solana_pubkey: String) -> Result<Vec<u8>, WalletError> {
    let owner = types::parse_pubkey(&solana_pubkey)?;
    Ok(spr_wallet::derivation_message(&owner))
}

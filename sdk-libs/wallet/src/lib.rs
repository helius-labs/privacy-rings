//! A private wallet over the SDK, for an application or a binding to wrap.
//!
//! The SDK's API is generic over its RPC, indexer and keys and holds nothing
//! between calls. [`Wallet`] fixes those choices and holds what a wallet keeps
//! while it is open: its keys, the asset registry its reads learned and the
//! UTXOs its prepared spends reserve. Every request goes through the
//! application's [`Transport`], and every call is blocking.
//!
//! Its API takes and returns strings, bytes and integers, so a binding wraps
//! it without logic of its own. By default the crate names no binding
//! generator; the `frb` feature adds the Flutter bridge's annotations.

mod activity;
mod asset;
mod error;
mod transport;
mod wallet;

pub use activity::{
    ActivityEntry, ActivityKind, TransactionLookup, TransactionLookupStatus, TransactionOutput,
};
pub use asset::MintConfig;
pub use error::WalletError;
pub use transport::{
    ProverTeeNetwork, Transport, TransportFailure, TransportFuture, TransportOutcome,
    TransportRequest, TransportResponse,
};
pub use wallet::{
    derivation_message, CacheTarget, CachedOutput, Operation, Output, OutputOpening,
    PreparedTransaction, RegistrationStatus, SpendLimit, SpendableUtxo, TokenBalance,
    TransactionSignature, UnresolvedAssets, Wallet, WalletConfig, WalletKeys, WalletOverview,
};

pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The Poseidon hash of 1 to 12 inputs, each a big-endian field element.
pub fn poseidon_hash(inputs: Vec<Vec<u8>>) -> Result<Vec<u8>, WalletError> {
    let inputs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    Ok(spr_keypair::hash::poseidon(&inputs)?.to_vec())
}

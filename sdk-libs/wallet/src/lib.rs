//! A private wallet over the SDK, for an application or a binding to wrap.
//!
//! The SDK's API is generic over its RPC, indexer and keys and holds nothing
//! between calls. [`Wallet`] fixes those choices and holds what a wallet keeps
//! while it is open: its keys, the asset registry its reads learned and the
//! UTXOs its prepared spends reserve. Every request goes through the
//! application's [`Transport`], and every call is blocking.
//!
//! The wallet's Solana key never enters this library. The application's
//! signer (a platform keystore, a wallet adapter, a remote custodian) signs
//! two kinds of bytes:
//!
//! 1. once, the Zolana derivation message from [`derivation_message`]. The
//!    signature is the seed of the wallet's nullifier and viewing keys, which
//!    stay in this process for reading UTXOs and building proof requests. An
//!    application that saved them with [`Wallet::export_keys`] opens the
//!    wallet from them instead, without a signature.
//! 2. each [`PreparedTransaction::message`], the v1 Solana message this
//!    library built, proved and returned unsigned.
//!
//! The wallet keeps no balance between calls. Balances, spends and history
//! read the wallet's UTXOs from the indexer when they run, so they see a
//! spend by another client, or by the last transaction, as soon as the
//! indexer has it. Only a spend within [`WalletConfig::reuse_utxos_ms`] of a
//! read selects from that read.
//!
//! Every proof comes from the prover at [`WalletConfig::prover_url`], which
//! the SDK's prover client asks through the application's transport. The
//! shielded pool takes a proof only with that prover's signature over it, so
//! nothing is proved on the device. The client verifies each proof against
//! the pinned verifying key before the wallet builds the message.
//!
//! The API takes and returns strings, bytes and integers, so a binding wraps
//! it without logic of its own. By default the crate names no binding
//! generator; the `frb` feature adds the Flutter bridge's annotations.

// What a wallet is opened with.
mod asset;
mod error;
mod keys;
mod transport;
mod wallet;

// Reads.
mod activity;
mod balance;
mod block_time;
mod lookup;
mod scan;
mod utxos;

// Prepared transactions.
mod cache;
mod deposit;
mod merge;
mod operation;
mod prepared;
mod registration;
mod reservations;
mod snapshot;
mod spend;

// Sending.
mod submission;

#[cfg(test)]
mod tests;

pub use activity::{ActivityEntry, ActivityKind};
pub use asset::MintConfig;
pub use balance::{SpendLimit, TokenBalance, UnresolvedAssets, WalletOverview};
pub use cache::{CacheTarget, CachedOutput, MergeInputs};
pub use error::WalletError;
pub use keys::{derivation_message, WalletKeys};
pub use lookup::{TransactionLookup, TransactionLookupStatus, TransactionPayment};
pub use operation::{Operation, OutputOpening, Payment};
pub use prepared::{PreparedTransaction, TransactionSignature};
pub use registration::RegistrationStatus;
pub use transport::{
    ProverTeeNetwork, Transport, TransportFailure, TransportFuture, TransportRequest,
    TransportResponse,
};
pub use utxos::SpendableUtxo;
pub use wallet::{Wallet, WalletConfig};

pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The Poseidon hash of 1 to 12 inputs, each a big-endian field element.
pub fn poseidon_hash(inputs: Vec<Vec<u8>>) -> Result<Vec<u8>, WalletError> {
    let inputs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    Ok(spr_keypair::hash::poseidon(&inputs)?.to_vec())
}

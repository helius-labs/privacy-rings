//! Shared shielded-pool test fixtures and backend helpers.
//!
//! - [`runtime`]: LiteSVM setup and account sizing.
//! - [`fixtures`]: initialized pool environments and builders.
//! - [`functional_vectors`]: runs the functional transact catalog on the default ring.
//! - [`transact`]: transact fixtures and tree helpers.
//! - [`cache`]: a transact that spends from a cache instead of the state tree.
//! - [`merge`]: real merge proofs at every supported shape.
//! - [`public_withdraw`]: a deposited UTXO and the inputs that withdraw it.
//! - [`ring`]: real ring transact proofs on both policy-ring rails.
//! - [`localnet`]: Solana RPC and indexing helpers.
//! - [`mollusk`]: Mollusk snapshot fixtures.
//! - [`forester`]: local-validator nullifier-tree driver.

pub mod cache;
pub mod fixtures;
pub mod functional_vectors;
pub mod merge;
pub mod mollusk;
pub mod public_withdraw;
pub mod ring;
pub mod runtime;
pub mod transact;

#[cfg(feature = "localnet")]
pub mod forester;
#[cfg(feature = "localnet")]
pub mod localnet;

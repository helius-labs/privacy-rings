//! The prover server: proves transfer and merge requests with zopro inside an
//! AWS Nitro Enclave and signs each verified proof with the attester key.
//! `docs/prover-server.md` is its specification.

pub mod api;
mod capped;
pub mod config;
pub mod egress;
pub mod nitro;
pub mod photon;
pub mod proving;
pub mod secrets;
pub mod transport;

pub use transport::Error;

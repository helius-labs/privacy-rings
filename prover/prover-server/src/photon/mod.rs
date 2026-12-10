//! Turns an indexed proof request into a direct proof request: the server
//! fetches the Merkle proofs of the inputs and the non-inclusion proofs of
//! their nullifiers from Photon, checks them, writes them and the roots into
//! the prepared inputs, and computes the public input hash.

mod resolve;
mod rpc;

pub use resolve::{IndexedRequest, Resolved, MAX_INDEXED_BODY};
pub use rpc::Photon;

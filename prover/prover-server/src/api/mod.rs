//! The API of `docs/prover-server.md`: each request is authorized, opened and
//! dispatched to the handler of its method.

mod attestation;
mod dispatch;
mod health;
mod prove;
mod proving_keys;

pub use attestation::{Attestor, ATTESTATION_CONCURRENCY};
pub use dispatch::{bind, serve, App, GATEWAY_PREFIX};

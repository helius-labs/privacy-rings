//! The transport of `docs/prover-server.md`: encryption, authorization and
//! errors, and the answer every request gets.

mod authorization;
mod encryption;
mod error;
mod response;

pub(crate) use authorization::authorize;
pub(crate) use authorization::ApiKey;
pub use encryption::{check_version, open, MAX_ENCRYPTED_BODY};
pub use error::Error;
pub(crate) use response::answer;

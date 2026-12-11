//! Wire version 2, which the Rust prover server speaks from an AWS Nitro
//! Enclave: X-Wing HPKE, and a policy that names enclave images alone.

mod attestation;
#[cfg(feature = "verify")]
mod policy;
#[cfg(feature = "verify")]
mod verify;

pub use attestation::{report_data, Attestation, NitroEvidence};
#[cfg(feature = "verify")]
pub use policy::TeePolicy;
#[cfg(feature = "verify")]
pub use verify::{inspect, inspect_with, verify, verify_with, AttestedIdentity, AttestedProver};

pub const VERSION: &str = "v2";
/// An X-Wing public key.
pub const HPKE_PUBLIC_KEY_LEN: usize = 1216;
/// An X-Wing encapsulated key, sent in `Spr-Tee-Enc`.
pub const ENC_LEN: usize = 1120;

/// The key requests are encrypted to.
pub type HpkePublicKey = [u8; HPKE_PUBLIC_KEY_LEN];
/// The prover's key pair.
pub type ProverKeyPair = crate::ProverKeyPair<HpkePublicKey>;

const REPORT_DOMAIN: &[u8] = b"zolana/prover-tee/v2/report";

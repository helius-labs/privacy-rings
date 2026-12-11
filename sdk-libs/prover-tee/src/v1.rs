//! Wire version 1, which the Go prover speaks from a dstack TDX VM or an AWS
//! Nitro Enclave: X25519 HPKE, and a policy that names its platform.

#[cfg(feature = "verify")]
pub use crate::{
    attestation::Attestation,
    dstack::{DstackIdentity, DstackPolicy, KeyProvider, TdxMeasurement},
    nitro::NitroPolicy,
    platform::{Platform, PlatformIdentity, PlatformPolicy},
    policy::{GpuRequirement, TeePolicy},
    verify::{inspect, verify, verify_with, AttestedIdentity, AttestedProver},
};

pub const VERSION: &str = "v1";

#[cfg(feature = "verify")]
pub(crate) const REPORT_DOMAIN: &[u8] = b"zolana/prover-tee/v1/report";

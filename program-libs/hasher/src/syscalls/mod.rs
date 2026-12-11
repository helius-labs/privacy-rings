//! Solana hashing syscalls for each supported SBF version.

#[cfg(target_os = "solana")]
pub use solana_define_syscall::definitions::{sol_keccak256, sol_poseidon, sol_sha256};

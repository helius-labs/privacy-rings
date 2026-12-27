//! Client keypairs for the TSPP shielded protocol. They sign spends, derive
//! nullifiers, encrypt UTXOs, derive view tags, and hash shielded addresses.
//!
//! A shielded address is the triple `(signing_pk, nullifier_pk, viewing_pk)`.
//! Its owner is the `owner_hash` of the first two:
//!
//! ```text
//! owner_hash = Poseidon(pk_field(signing_pk), nullifier_pk)
//! ```
//!
//! # Keys
//! - [`SigningKey`] — Ed25519 spend-authorizing key.
//! - [`NullifierKey`] — derives `nullifier_pk` and the per-UTXO nullifiers that
//!   prevent double-spends.
//! - [`v1::ViewingKey`] — X25519 key for HPKE-style UTXO encryption and
//!   labelled HKDF derivation of the view-tag secrets a wallet scans for.
//!   Secrets expand from a `view_root`, HKDF-Extract over the clamped secret
//!   with the salt `TSPP/view_root/x25519/v1`, so no ECDH with a fixed peer
//!   reaches it.
//! - [`v2::ViewRoot`] — the post-quantum viewing root: the ML-KEM key and the
//!   pair secrets of the AES output encryption.
//!
//! # Addresses
//! - [`ShieldedKeypair`] — the signing key with its [`v1`] and [`v2`] keys;
//!   builds the [`ShieldedAddress`] and compressed
//!   [`CompressedShieldedAddress`] of its [`KeyVersion`]: V2 by default, V1
//!   through the V1 constructors.
//! - [`SigningPubkey`], [`Curve`] — scheme-tagged owner signing
//!   keys. [`ViewingPubkey`] identifies a viewing key separately: X25519 in
//!   V1, ML-KEM in V2.
//!
//! # Hashing
//! - [`hash`] — Poseidon helpers plus [`SigningPubkey::owner_proof_input_hash`] and
//!   [`hash::owner_hash`], which compress an address into its `owner_hash`.
//!
//! # Wallet flow
//! ```text
//!  Signing Key ─┐
//!               ├─ owner_hash = Poseidon(pk_field(signing_pk), nullifier_pk)
//!  Nullifier ───┘   └─ nullifier(utxo) spends a UTXO, inserted into the
//!  Key                  nullifier tree
//!
//!  Viewing Key ── encrypt_slot ──→ ciphertexts + view tags
//!             └── decrypt_utxo  ←── scan view tags at the indexer
//! ```

mod aes_ctr;
pub mod constants;
pub mod derivation;
pub mod error;
pub mod hash;
pub mod nullifier_key;
pub mod pubkey;
mod random;
#[cfg(feature = "serde")]
pub mod serde_helpers;
pub mod shielded;
pub mod signing_key;
pub mod v1;
pub mod v2;

pub use error::KeypairError;
pub use nullifier_key::{NullifierKey, NullifierPubkey};
pub use pubkey::{Curve, SigningPubkey, ViewingPubkey, ViewingScheme};
pub use random::{random_blinding, random_salt};
pub use shielded::{CompressedShieldedAddress, KeyVersion, ShieldedAddress, ShieldedKeypair};
pub use signing_key::SigningKey;

pub type Signature = [u8; 64];

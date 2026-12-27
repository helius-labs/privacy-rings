//! Derivation code both versions use: the derivation seed and the nullifier
//! key expanded from it, plus the HKDF-SHA256 helpers every V1 derivation
//! goes through. The tags of the V1 viewing keys live in `v1::derivation`; the
//! V2 keys run HKDF over SHA3-512 and keep their tags in `v2::derivation`.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    constants::BLINDING_LEN, error::KeypairError, nullifier_key::NullifierKey, pubkey::Curve,
};

pub const INFO_NF_KEY_ED25519: &[u8] = b"TSPP/nf_key/ed25519/v1";

/// Payload of the off-chain message an ed25519 owner signs (RFC 8032,
/// deterministic) to obtain the derivation seed, the root of the ed25519
/// rail's nullifier and viewing secrets. The signed bytes are
/// [`ed25519_derivation_message`], never this bare payload.
pub const ED25519_DERIVATION_MSG: &[u8] = b"TSPP/derive/v1";

/// An ed25519 `derivation_seed` is the RFC 8032 signature over
/// [`ed25519_derivation_message`].
pub const ED25519_SEED_LEN: usize = 64;

/// Every payload under this prefix is a derivation-seed payload (the PDA
/// payload family carries an address, so the guard matches the prefix).
pub const DERIVATION_PAYLOAD_PREFIX: &[u8] = b"TSPP/derive/";

pub const OFFCHAIN_MESSAGE_MAGIC: [u8; 16] = *b"\xffsolana offchain";

/// `sha256(ED25519_DERIVATION_MSG)`; pinned by a test.
pub const TSPP_APPLICATION_DOMAIN: [u8; 32] = [
    0x1d, 0x32, 0xa8, 0x85, 0x33, 0xaf, 0x12, 0xd3, 0x5e, 0x5a, 0xc6, 0xfc, 0xe8, 0x17, 0xa4, 0xcb,
    0x81, 0x0b, 0xcc, 0x41, 0x15, 0x38, 0x6b, 0x14, 0xa7, 0x8e, 0x8b, 0x2e, 0xf0, 0x9d, 0x86, 0x4c,
];

/// Solana off-chain message v0: magic || version=0 || application_domain ||
/// format=0 (restricted ASCII) || signer_count=1 || signer || len u16 LE ||
/// payload. This is the exact byte string the eddsa rail signs.
pub fn ed25519_derivation_message(signer_pubkey: &[u8; 32]) -> Vec<u8> {
    let payload = ED25519_DERIVATION_MSG;
    let mut message = Vec::with_capacity(85 + payload.len());
    message.extend_from_slice(&OFFCHAIN_MESSAGE_MAGIC);
    message.push(0);
    message.extend_from_slice(&TSPP_APPLICATION_DOMAIN);
    message.push(0);
    message.push(1);
    message.extend_from_slice(signer_pubkey);
    message.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    message.extend_from_slice(payload);
    message
}

/// The off-chain message format a `derivation_seed` is signed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DerivationVersion {
    /// [`ed25519_derivation_message`].
    OffchainV0 = 0,
    /// Solana off-chain message v1: magic || version=1 || signer_count=1 ||
    /// signer || payload.
    OffchainV1 = 1,
}

/// The exact byte string an ed25519 owner signs for `version`.
pub fn derivation_message(version: DerivationVersion, signer_pubkey: &[u8; 32]) -> Vec<u8> {
    match version {
        DerivationVersion::OffchainV0 => ed25519_derivation_message(signer_pubkey),
        DerivationVersion::OffchainV1 => [
            OFFCHAIN_MESSAGE_MAGIC.as_slice(),
            &[1, 1],
            signer_pubkey,
            ED25519_DERIVATION_MSG,
        ]
        .concat(),
    }
}

/// True when signing `message` would produce a derivation seed: the payload,
/// bare or off-chain encoded, begins with [`DERIVATION_PAYLOAD_PREFIX`].
pub fn is_derivation_input(message: &[u8]) -> bool {
    message.starts_with(DERIVATION_PAYLOAD_PREFIX)
        || offchain_v0_payload(message)
            .or_else(|| offchain_v1_payload(message))
            .is_some_and(|payload| payload.starts_with(DERIVATION_PAYLOAD_PREFIX))
}

fn offchain_v1_payload(message: &[u8]) -> Option<&[u8]> {
    let rest = message
        .strip_prefix(OFFCHAIN_MESSAGE_MAGIC.as_slice())?
        .strip_prefix(&[1])?;
    let (&signer_count, rest) = rest.split_first()?;
    rest.get(32 * usize::from(signer_count)..)
}

fn offchain_v0_payload(message: &[u8]) -> Option<&[u8]> {
    let rest = message.strip_prefix(OFFCHAIN_MESSAGE_MAGIC.as_slice())?;
    let (version, rest) = rest.split_first()?;
    if *version != 0 {
        return None;
    }
    let rest = rest.get(32..)?;
    let (_format, rest) = rest.split_first()?;
    let (signer_count, rest) = rest.split_first()?;
    let rest = rest.get(32 * usize::from(*signer_count)..)?;
    let declared: [u8; 2] = rest.get(..2)?.try_into().ok()?;
    let payload = rest.get(2..)?;
    (payload.len() == usize::from(u16::from_le_bytes(declared))).then_some(payload)
}

/// Domain separators (32-bit ASCII tags) for the deterministic merge-output
/// recovery scheme, mirroring `circuits/spp_merge/shared/derivation.go`.
pub const DOMAIN_MERGE_OUTPUT_BLINDING_V1: u32 = 0x544d_4f42; // "TMOB"
pub const DOMAIN_MERGE_DUMMY_NULLIFIER: u32 = 0x544d_444e; // "TMDN"

pub(crate) fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let (mut prk, _) = Hkdf::<Sha256>::extract(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

pub(crate) fn hkdf_expand(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), KeypairError> {
    Hkdf::<Sha256>::new(salt, ikm)
        .expand_multi_info(info, out)
        .map_err(|_| KeypairError::Hkdf)
}

pub(crate) fn hkdf_expand_prk(
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), KeypairError> {
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| KeypairError::Hkdf)?
        .expand_multi_info(info, out)
        .map_err(|_| KeypairError::Hkdf)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Rail {
    Ed25519,
}

impl Rail {
    pub(crate) fn from_curve(curve: Curve) -> Result<Self, KeypairError> {
        match curve {
            Curve::Ed25519 => Ok(Self::Ed25519),
            Curve::Pda => Err(KeypairError::PdaCannotSign),
        }
    }

    pub(crate) fn seed_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SEED_LEN,
        }
    }

    fn nullifier_info(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => INFO_NF_KEY_ED25519,
        }
    }
}

/// One HKDF-Extract over `derivation_seed`, then one Expand per role with the
/// rail's tag. Every identity constructor funnels through this type.
pub(crate) struct RoleExpansion {
    prk: Zeroizing<[u8; 32]>,
    rail: Rail,
}

impl RoleExpansion {
    pub(crate) fn new(seed: &[u8], rail: Rail) -> Self {
        Self {
            prk: hkdf_extract(None, seed),
            rail,
        }
    }

    pub(crate) fn rail(&self) -> Rail {
        self.rail
    }

    /// One role secret, expanded under `info`.
    pub(crate) fn expand(&self, info: &[u8], out: &mut [u8]) -> Result<(), KeypairError> {
        hkdf_expand_prk(self.prk.as_slice(), &[info], out)
    }

    pub(crate) fn nullifier_key(&self) -> Result<NullifierKey, KeypairError> {
        let mut secret = Zeroizing::new([0u8; BLINDING_LEN]);
        self.expand(self.rail.nullifier_info(), secret.as_mut_slice())?;
        Ok(NullifierKey::from_zeroizing_secret(secret))
    }
}

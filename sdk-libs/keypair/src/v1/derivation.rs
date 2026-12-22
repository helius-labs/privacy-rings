//! Domain-separation tags and derivations of the V1 viewing keys: the X25519
//! view root, view tags and the X25519 UTXO encryption. The tags both
//! versions use live in [`crate::derivation`].

use zeroize::Zeroizing;

use super::{
    viewing_key::ViewingKey,
    x25519::{X25519Keypair, X25519Pubkey},
};
use crate::{
    constants::{ViewTag, BLINDING_LEN},
    derivation::{hkdf_expand, hkdf_expand_prk, hkdf_extract, Rail, RoleExpansion},
    error::KeypairError,
    nullifier_key::NullifierKey,
    pubkey::Curve,
};

pub(crate) const DST_X25519_VIEW_ROOT: &[u8] = b"TSPP/view_root/x25519/v1";

pub(crate) const DST_X25519_PDA_ROOT: &[u8] = b"TSPP/pda_root/x25519/v1";

pub const INFO_VIEW_KEY_ED25519_X25519: &[u8] = b"TSPP/view_key/ed25519/x25519/v1";

pub const INFO_PDA_NF_KEY: &[u8] = b"TSPP/pda_nf/v1";

pub const INFO_PDA_VIEW_KEY: &[u8] = b"TSPP/pda_view/v1";

pub const INFO_SENDER_VIEW_TAG_SECRET: &[u8] = b"TSPP/sender_view_tag";

pub const INFO_RECIPIENT_VIEW_TAG_SECRET: &[u8] = b"TSPP/recipient_view_tag";

pub const INFO_TX_VIEWING_X25519: &[u8] = b"TSPP/tx_viewing/x25519/v1";

pub const INFO_SENDER_VIEW_TAG_PREFIX: &[u8] = b"TSPP/sender_view_tag/";

pub const INFO_RECIPIENT_REQUEST_VIEW_TAG_PREFIX: &[u8] = b"TSPP/recipient_request_view_tag/";

pub const INFO_PAIR_DOMAIN_PREFIX: &[u8] = b"TSPP/pair-domain/";

pub const INFO_PAIR_HINT_PREFIX: &[u8] = b"TSPP/pair-hint/";

pub const HPKE_PREFIX: &[u8] = b"TSPP/hpke/";

pub const ENC_INFO_TRANSFER: &[u8] = b"TSPP/tx";

pub const ENC_INFO_RING_DEPOSIT: &[u8] = b"TSPP/ring_deposit";

/// HPKE-style key-schedule info string bound into the KDF (spec Merge Proof).
/// Shared by schemes that encrypt with a pre-shared secret via
/// [`super::symmetric_apply`].
pub const MERGE_INFO: &[u8; 10] = b"TSPP/merge";

/// Domain separators (32-bit ASCII tags) for the Poseidon key schedule,
/// mirroring `circuits/encryption/poseidon_kdf.go`.
pub const DOM_SEP_SILO: u32 = 0x544d_5349; // "TMSI"
pub const DOM_SEP_KEY: u32 = 0x544d_534b; // "TMSK" (key_1 = DOM_SEP_KEY + 1 = "TMSL")
pub const DOM_SEP_NONCE: u32 = 0x544d_534e; // "TMSN"

pub(crate) fn expand_view_tag(ikm: &[u8], info: &[&[u8]]) -> Result<ViewTag, KeypairError> {
    let mut out = ViewTag::default();
    hkdf_expand(None, ikm, info, &mut out[1..])?;
    Ok(out)
}

pub(crate) fn sender_view_tag(secret: &[u8; 32], tx_count: u64) -> Result<ViewTag, KeypairError> {
    expand_view_tag(
        secret,
        &[INFO_SENDER_VIEW_TAG_PREFIX, &tx_count.to_be_bytes()],
    )
}

pub(crate) fn recipient_request_view_tag(
    secret: &[u8; 32],
    request_count: u64,
) -> Result<ViewTag, KeypairError> {
    expand_view_tag(
        secret,
        &[
            INFO_RECIPIENT_REQUEST_VIEW_TAG_PREFIX,
            &request_count.to_be_bytes(),
        ],
    )
}

pub(crate) fn pair_domain(
    ecdh_shared: &[u8; 32],
    r_pubkey: &X25519Pubkey,
) -> Result<Zeroizing<[u8; 32]>, KeypairError> {
    let mut domain = Zeroizing::new([0u8; 32]);
    hkdf_expand(
        None,
        ecdh_shared,
        &[INFO_PAIR_DOMAIN_PREFIX, r_pubkey.as_bytes()],
        domain.as_mut_slice(),
    )?;
    Ok(domain)
}

pub(crate) fn pair_hint_view_tag(domain: &[u8; 32], i: u64) -> Result<ViewTag, KeypairError> {
    expand_view_tag(domain, &[INFO_PAIR_HINT_PREFIX, &i.to_be_bytes()])
}

/// Derives viewing roles from the canonical secret with a dedicated salt.
/// Raw ECDH cannot reveal this input. Fixed-peer ECDH roots are unsafe because
/// a caller can query a multiple of the peer and invert that multiplication.
pub(crate) fn view_root(secret: &X25519Keypair) -> Zeroizing<[u8; 32]> {
    hkdf_extract(Some(DST_X25519_VIEW_ROOT), secret.secret_bytes().as_slice())
}

/// Expands both role secrets from a `derivation_seed` produced by a
/// hardware-resident signing key: an ed25519 signature over
/// [`crate::derivation::ed25519_derivation_message`].
pub fn expand_roles(seed: &[u8], curve: Curve) -> Result<(NullifierKey, ViewingKey), KeypairError> {
    let rail = Rail::from_curve(curve)?;
    let expected = rail.seed_len();
    if seed.len() != expected {
        return Err(KeypairError::InvalidDerivationSeed {
            got: seed.len(),
            expected,
        });
    }
    let expansion = RoleExpansion::new(seed, rail);
    Ok((expansion.nullifier_key()?, expansion.viewing_key()?))
}

impl Rail {
    fn viewing_info(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => INFO_VIEW_KEY_ED25519_X25519,
        }
    }
}

impl RoleExpansion {
    pub(crate) fn viewing_key(&self) -> Result<ViewingKey, KeypairError> {
        let mut okm = Zeroizing::new([0u8; 32]);
        self.expand(self.rail().viewing_info(), okm.as_mut_slice())?;
        Ok(ViewingKey::from_bytes(&okm))
    }
}

/// Expands a holder secret or shared ECDH seed into PDA-bound roles.
/// The dedicated salt separates viewing roots and the PDA in each Expand
/// prevents reusing one identity across different program addresses.
pub struct PdaRoleExpansion {
    prk: Zeroizing<[u8; 32]>,
    pda: [u8; 32],
}

impl PdaRoleExpansion {
    pub fn new(seed: &[u8; 32], pda: [u8; 32]) -> Self {
        Self {
            prk: hkdf_extract(Some(DST_X25519_PDA_ROOT), seed),
            pda,
        }
    }

    pub fn nullifier_key(&self) -> Result<NullifierKey, KeypairError> {
        let mut secret = Zeroizing::new([0u8; BLINDING_LEN]);
        hkdf_expand_prk(
            self.prk.as_slice(),
            &[INFO_PDA_NF_KEY, &self.pda],
            secret.as_mut_slice(),
        )?;
        Ok(NullifierKey::from_zeroizing_secret(secret))
    }

    pub fn viewing_key(&self) -> Result<ViewingKey, KeypairError> {
        let mut okm = Zeroizing::new([0u8; 32]);
        hkdf_expand_prk(
            self.prk.as_slice(),
            &[INFO_PDA_VIEW_KEY, &self.pda],
            okm.as_mut_slice(),
        )?;
        Ok(ViewingKey::from_bytes(&okm))
    }
}

//! `ShieldedKeypair::v2`: the V2 keys root in the OffchainV1 derivation seed
//! while the V1 keys keep rooting in the V0 seed.

use hkdf::Hkdf;
use sha2::Sha256;
use spr_keypair::{
    derivation::{DerivationVersion, INFO_NF_KEY_ED25519, INFO_VIEW_KEY_ED25519_X25519},
    v2::{MlKemParameterSet, ViewRoot},
    NullifierKey, ShieldedKeypair, SigningKey, ViewingKey,
};

const RECIPIENT_TAG: [u8; 32] = [2; 32];

/// HKDF-SHA256 over `seed` with no salt, expanded under `info`.
fn expand<const N: usize>(seed: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(None, seed)
        .expand(info, &mut out)
        .unwrap();
    out
}

#[test]
fn from_keypair_derives_v2_keys_from_the_offchain_v1_seed() {
    let signing_key = SigningKey::from_ed25519_bytes(&[9; 32]);
    let keypair = ShieldedKeypair::from_keypair(signing_key.clone()).unwrap();
    let v2 = keypair.v2.as_ref().unwrap();

    let v0_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV0)
        .unwrap();
    let v1_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV1)
        .unwrap();
    let view_root = ViewRoot::from_derivation_seed(&v1_seed).unwrap();
    let ml_kem_pubkey = |view_root: &ViewRoot| {
        view_root
            .ml_kem_keypair(MlKemParameterSet::MlKem768)
            .unwrap()
            .pubkey()
            .to_bytes()
    };
    let v1_nullifier_pubkey = keypair.nullifier_key.pubkey().unwrap();
    let v2_nullifier_pubkey = v2.nullifier_key.pubkey().unwrap();

    assert_eq!(
        (
            v1_nullifier_pubkey,
            keypair.viewing_pubkey(),
            v2_nullifier_pubkey,
            ml_kem_pubkey(&v2.view_root),
            *v2.view_root
                .pair_secret(&RECIPIENT_TAG)
                .unwrap()
                .secret_bytes(),
            v1_nullifier_pubkey == v2_nullifier_pubkey,
        ),
        (
            NullifierKey::from_secret(expand(&v0_seed, INFO_NF_KEY_ED25519))
                .pubkey()
                .unwrap(),
            ViewingKey::from_bytes(&expand(&v0_seed, INFO_VIEW_KEY_ED25519_X25519)).pubkey(),
            NullifierKey::from_secret(expand(&v1_seed, INFO_NF_KEY_ED25519))
                .pubkey()
                .unwrap(),
            ml_kem_pubkey(&view_root),
            *view_root
                .pair_secret(&RECIPIENT_TAG)
                .unwrap()
                .secret_bytes(),
            false,
        ),
    );
}

#[test]
fn a_shared_viewing_key_keypair_has_no_v2_keys() {
    let keypair = ShieldedKeypair::with_viewing_key(
        SigningKey::from_ed25519_bytes(&[9; 32]),
        ViewingKey::new(),
    )
    .unwrap();
    assert!(keypair.v2.is_none());
}

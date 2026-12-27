//! `ShieldedKeypair::v2`: the V2 keys root in the OffchainV1 derivation seed
//! while the V1 keys keep rooting in the V0 seed.

use hkdf::Hkdf;
use sha2::Sha256;
use spr_keypair::v1::derivation::INFO_VIEW_KEY_ED25519_X25519;
use spr_keypair::v1::ViewingKey;
use spr_keypair::{
    derivation::{DerivationVersion, INFO_NF_KEY_ED25519},
    hash::owner_hash,
    v2::ViewRoot,
    KeyVersion, KeypairError, NullifierKey, ShieldedAddress, ShieldedKeypair, SigningKey,
    ViewingPubkey, ViewingScheme,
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
    let v2 = keypair.v2().unwrap();

    let v0_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV0)
        .unwrap();
    let v1_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV1)
        .unwrap();
    let view_root = ViewRoot::from_derivation_seed(&v1_seed).unwrap();
    let ml_kem_pubkey = |view_root: &ViewRoot| {
        view_root
            .ml_kem_keypair(ViewingScheme::MlKem768)
            .unwrap()
            .pubkey()
            .to_bytes()
    };
    let v1_nullifier_pubkey = keypair.v1().nullifier_key().pubkey().unwrap();
    let v2_nullifier_pubkey = v2.nullifier_key().pubkey().unwrap();

    assert_eq!(
        (
            v1_nullifier_pubkey,
            keypair.v1().viewing_pubkey(),
            v2_nullifier_pubkey,
            ml_kem_pubkey(v2.view_root()),
            *v2.view_root()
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
fn a_shared_viewing_key_keypair_has_no_v2_keys_and_publishes_its_v1_address() {
    let keypair = ShieldedKeypair::with_v1_viewing_key(
        SigningKey::from_ed25519_bytes(&[9; 32]),
        ViewingKey::new(),
    )
    .unwrap();
    let v1 = keypair.v1();
    assert_eq!(
        (
            keypair.v2().is_none(),
            keypair.shielded_address().unwrap(),
            keypair.owner_hash().unwrap(),
        ),
        (
            true,
            v1.shielded_address().unwrap(),
            v1.owner_hash().unwrap()
        ),
    );
}

#[test]
fn the_latest_address_is_the_ml_kem_768_key_with_the_v2_nullifier_key() {
    let keypair = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[9; 32])).unwrap();
    let v2 = keypair.v2().unwrap();
    let address = keypair.shielded_address().unwrap();
    let ml_kem_pubkey = v2.ml_kem_keypair().unwrap().pubkey();
    let viewing_bytes = address.viewing_pubkey.to_bytes();

    assert_eq!(
        (
            address.clone(),
            keypair.owner_hash().unwrap(),
            address.address_hash().unwrap_err(),
            viewing_bytes.first().copied(),
            viewing_bytes.clone(),
            ViewingPubkey::from_bytes(&viewing_bytes).unwrap(),
            address.viewing_pubkey.as_x25519().unwrap_err(),
        ),
        (
            ShieldedAddress {
                signing_pubkey: keypair.signing_pubkey(),
                nullifier_pubkey: v2.nullifier_key().pubkey().unwrap(),
                viewing_pubkey: ViewingPubkey::MlKem(ml_kem_pubkey.clone()),
            },
            owner_hash(
                &keypair.signing_pubkey(),
                &v2.nullifier_key().pubkey().unwrap()
            )
            .unwrap(),
            KeypairError::MlKemAddressHashUnspecified,
            Some(ViewingScheme::MlKem768.tag()),
            ml_kem_pubkey.to_bytes(),
            ViewingPubkey::MlKem(ml_kem_pubkey),
            KeypairError::UnsupportedViewingScheme,
        ),
    );
    assert_ne!(
        keypair.owner_hash().unwrap(),
        keypair.v1().owner_hash().unwrap()
    );
}

#[test]
fn the_v1_constructor_publishes_the_v1_identity_and_keeps_the_same_v2_keys() {
    let signing_key = SigningKey::from_ed25519_bytes(&[9; 32]);
    let latest = ShieldedKeypair::from_keypair(signing_key.clone()).unwrap();
    let legacy = ShieldedKeypair::from_keypair_v1(signing_key.clone()).unwrap();
    let v1_seed = signing_key
        .versioned_derivation_seed(DerivationVersion::OffchainV1)
        .unwrap();
    let (nullifier_key, view_root) = spr_keypair::v2::expand_roles(&v1_seed).unwrap();
    let legacy_v2 = legacy.v2().unwrap();

    assert_eq!(
        (
            latest.version(),
            legacy.version(),
            legacy.shielded_address().unwrap(),
            legacy.owner_hash().unwrap(),
            legacy_v2.shielded_address().unwrap(),
            legacy_v2.nullifier_key().pubkey().unwrap(),
            *legacy_v2
                .view_root()
                .pair_secret(&RECIPIENT_TAG)
                .unwrap()
                .secret_bytes(),
            latest
                .shielded_address()
                .unwrap()
                .viewing_pubkey
                .as_ml_kem()
                .unwrap()
                .clone(),
        ),
        (
            KeyVersion::V2,
            KeyVersion::V1,
            legacy.v1().shielded_address().unwrap(),
            legacy.v1().owner_hash().unwrap(),
            latest.shielded_address().unwrap(),
            nullifier_key.pubkey().unwrap(),
            *view_root
                .pair_secret(&RECIPIENT_TAG)
                .unwrap()
                .secret_bytes(),
            legacy_v2.ml_kem_keypair().unwrap().pubkey(),
        ),
    );
}

#[test]
fn a_nullifier_public_key_selects_its_version_whatever_the_keypair_publishes() {
    let signing_key = SigningKey::from_ed25519_bytes(&[9; 32]);
    let keypair = ShieldedKeypair::from_keypair_v1(signing_key.clone()).unwrap();
    let shared = ShieldedKeypair::with_v1_viewing_key(signing_key, ViewingKey::new()).unwrap();
    let v1_pubkey = keypair.v1().nullifier_key().pubkey().unwrap();
    let v2_pubkey = keypair.v2().unwrap().nullifier_key().pubkey().unwrap();
    let foreign = NullifierKey::from_secret([8; 31]).pubkey().unwrap();

    assert_eq!(
        (
            keypair
                .nullifier_key(KeyVersion::V1)
                .map(|key| key.pubkey().unwrap()),
            keypair
                .nullifier_key(KeyVersion::V2)
                .map(|key| key.pubkey().unwrap()),
            shared.nullifier_key(KeyVersion::V2).is_none(),
            keypair.version_of(&v1_pubkey),
            keypair.version_of(&v2_pubkey),
            keypair.version_of(&foreign),
            shared.version_of(&v1_pubkey),
            shared.version_of(&v2_pubkey),
        ),
        (
            Some(v1_pubkey),
            Some(v2_pubkey),
            true,
            Ok(KeyVersion::V1),
            Ok(KeyVersion::V2),
            Err(KeypairError::UnknownNullifierKey),
            Ok(KeyVersion::V1),
            Err(KeypairError::UnknownNullifierKey),
        ),
    );
}

#[test]
fn a_keypair_publishes_the_viewing_scheme_it_is_given() {
    let signing_key = SigningKey::from_ed25519_bytes(&[9; 32]);
    let keypair = ShieldedKeypair::from_keypair(signing_key.clone()).unwrap();
    // Generates the ML-KEM-768 key, which the scheme change must not keep.
    let ml_kem_768_address = keypair.shielded_address().unwrap();
    let ml_kem_1024 = keypair
        .clone()
        .with_scheme(ViewingScheme::MlKem1024)
        .unwrap();
    let x25519 = ml_kem_1024
        .clone()
        .with_scheme(ViewingScheme::X25519)
        .unwrap();
    let shared = ShieldedKeypair::with_v1_viewing_key(signing_key, ViewingKey::new()).unwrap();
    let schemes = [
        ViewingScheme::X25519,
        ViewingScheme::MlKem512,
        ViewingScheme::MlKem768,
        ViewingScheme::MlKem1024,
    ];

    assert_eq!(
        (
            keypair.scheme(),
            ml_kem_1024
                .shielded_address()
                .unwrap()
                .viewing_pubkey
                .scheme(),
            ml_kem_1024.version(),
            x25519.scheme(),
            x25519.shielded_address().unwrap(),
            x25519.v2().unwrap().shielded_address().unwrap(),
            x25519
                .with_scheme(ViewingScheme::MlKem768)
                .unwrap()
                .shielded_address()
                .unwrap(),
            shared.with_scheme(ViewingScheme::MlKem768).err(),
            schemes.map(ViewingScheme::tag),
            schemes.map(|scheme| ViewingScheme::from_tag(scheme.tag())),
        ),
        (
            ViewingScheme::MlKem768,
            ViewingScheme::MlKem1024,
            KeyVersion::V2,
            ViewingScheme::X25519,
            keypair.v1().shielded_address().unwrap(),
            ml_kem_1024.shielded_address().unwrap(),
            ml_kem_768_address,
            Some(KeypairError::NoV2Keys),
            [4, 5, 6, 7],
            schemes.map(Some),
        ),
    );
}

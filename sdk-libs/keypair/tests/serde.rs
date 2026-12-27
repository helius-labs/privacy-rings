use serde::Deserialize;
use solana_address::Address;
use spr_keypair::{ShieldedAddress, ShieldedKeypair, SigningKey, SigningPubkey, ViewingScheme};

#[derive(Deserialize)]
struct Holder {
    #[serde(with = "spr_keypair::serde_helpers::address")]
    address: Address,
    #[serde(default, with = "spr_keypair::serde_helpers::option_address")]
    ring_program_id: Option<Address>,
}

fn keypair() -> ShieldedKeypair {
    ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[7; 32])).unwrap()
}

fn address() -> ShieldedAddress {
    keypair().shielded_address().unwrap()
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_value(serde_json::json!(bytes)).map_err(|error| error.to_string())
}

#[test]
fn a_shielded_address_decodes_only_from_its_valid_bytes() {
    let address = address();
    let bytes = address.to_bytes();
    let mut bad_curve = bytes.clone();
    if let Some(tag) = bad_curve.first_mut() {
        *tag = 9;
    }

    assert_eq!(
        (
            decode::<ShieldedAddress>(&bytes).ok(),
            decode::<ShieldedAddress>(&bytes[..bytes.len() - 1]).is_err(),
            decode::<ShieldedAddress>(&bad_curve).is_err(),
            serde_json::to_value(&address).unwrap(),
        ),
        (Some(address), true, true, serde_json::json!(bytes)),
    );
}

#[test]
fn a_shielded_address_of_every_scheme_decodes_from_its_bytes() {
    for (scheme, len) in [
        (ViewingScheme::X25519, 99),
        (ViewingScheme::MlKem512, 867),
        (ViewingScheme::MlKem768, 1251),
        (ViewingScheme::MlKem1024, 1635),
    ] {
        let address = keypair()
            .with_scheme(scheme)
            .unwrap()
            .shielded_address()
            .unwrap();
        let bytes = address.to_bytes();
        assert_eq!(
            (bytes.len(), decode::<ShieldedAddress>(&bytes)),
            (len, Ok(address)),
            "{scheme:?}",
        );
    }
}

#[test]
fn a_shielded_address_decoder_reads_at_most_the_largest_address() {
    let keypair = keypair();
    let v1 = keypair.v1().shielded_address().unwrap();
    let largest = keypair
        .with_scheme(ViewingScheme::MlKem1024)
        .unwrap()
        .shielded_address()
        .unwrap();
    let too_long = [largest.to_bytes(), vec![0; 2]].concat();

    assert_eq!(
        (
            decode::<ShieldedAddress>(&v1.to_bytes()),
            decode::<ShieldedAddress>(&largest.to_bytes()),
            decode::<ShieldedAddress>(&too_long).unwrap_err(),
        ),
        (
            Ok(v1),
            Ok(largest),
            "invalid length 1636, expected at most 1635 shielded address bytes".to_string(),
        ),
    );
}

#[test]
fn a_public_key_decodes_the_dummy_owner_and_rejects_invalid_keys() {
    let signing_pubkey = address().signing_pubkey;
    let mut invalid = [0u8; 34];
    if let Some(tag) = invalid.first_mut() {
        *tag = 1;
    }
    if let Some(last) = invalid.last_mut() {
        *last = 1;
    }

    assert_eq!(
        (
            decode::<SigningPubkey>(&[0u8; 34]).ok(),
            decode::<SigningPubkey>(signing_pubkey.as_bytes()).ok(),
            decode::<SigningPubkey>(&invalid).is_err(),
        ),
        (Some(SigningPubkey::zeroed()), Some(signing_pubkey), true),
    );
}

#[test]
fn addresses_decode_from_base58_text() {
    let address = Address::new_from_array([3; 32]);
    let holder: Holder = serde_json::from_value(serde_json::json!({
        "address": address.to_string(),
        "ring_program_id": address.to_string(),
    }))
    .unwrap();
    let without_ring: Holder =
        serde_json::from_value(serde_json::json!({ "address": address.to_string() })).unwrap();
    let invalid = serde_json::from_value::<Holder>(serde_json::json!({ "address": "0OIl" }));

    assert_eq!(
        (
            holder.address,
            holder.ring_program_id,
            without_ring.ring_program_id,
            invalid.is_err(),
        ),
        (address, Some(address), None, true),
    );
}

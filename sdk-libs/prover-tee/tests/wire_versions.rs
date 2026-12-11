//! A client holds a policy of either wire version and speaks that version.

use ciborium::Value;
use spr_prover_tee::{v2, AttestedProver, NitroFixture, ProverKeyPair, TeeError, TeePolicy};

const SEED: [u8; 32] = [7; 32];

fn v1_key() -> [u8; 32] {
    *ProverKeyPair::<[u8; 32]>::derive(&SEED).public_key()
}

fn fixture() -> NitroFixture {
    NitroFixture::default().with_hpke_public_key(*v2::ProverKeyPair::derive(&SEED).public_key())
}

fn verify(
    fixture: &NitroFixture,
    policy: &TeePolicy,
    attestation: &serde_json::Value,
) -> Result<AttestedProver, TeeError> {
    policy.verify(
        attestation.to_string().as_bytes(),
        &fixture.nonce,
        fixture.now,
        &fixture.anchors(),
    )
}

#[test]
fn a_policy_accepts_only_an_attestation_of_its_wire_version() {
    let fixture = fixture();
    let (v1, v2) = (
        fixture.v1_attestation_json(&v1_key()),
        fixture.attestation_json(),
    );
    let v1_policy = TeePolicy::from(fixture.v1_policy());
    let v2_policy = TeePolicy::from(fixture.policy().clone());

    for (policy, attestation, version, key) in [
        (&v1_policy, &v1, "v1", v1_key().to_vec()),
        (&v2_policy, &v2, "v2", fixture.hpke_public_key.to_vec()),
    ] {
        assert_eq!(policy.version(), version);
        let prover = verify(&fixture, policy, attestation).unwrap();
        assert_eq!(prover.hpke_public_key(), key);
        let request = prover.encrypt("POST", "/prove/merge_8_1", b"{}").unwrap();
        assert_eq!(request.version, version);
    }
    for (policy, attestation) in [(&v1_policy, &v2), (&v2_policy, &v1)] {
        assert!(matches!(
            verify(&fixture, policy, attestation),
            Err(TeeError::MalformedAttestation(_))
        ));
    }
}

fn is_public_key(key: &Value) -> bool {
    key.as_text() == Some("public_key")
}

#[test]
fn a_v1_document_must_name_the_key_its_report_data_binds() {
    let named = |name: fn(&mut Vec<(Value, Value)>)| {
        let fixture = NitroFixture {
            edit_document: name,
            ..fixture()
        };
        let policy = TeePolicy::from(fixture.v1_policy());
        verify(&fixture, &policy, &fixture.v1_attestation_json(&v1_key()))
    };
    assert!(named(|_| {}).is_ok());
    for refused in [
        named(|fields| fields.retain(|(key, _)| !is_public_key(key))),
        named(|fields| {
            let named = fields.iter_mut().find(|(key, _)| is_public_key(key));
            named.unwrap().1 = Value::Bytes(vec![9; 32]);
        }),
    ] {
        assert!(matches!(
            refused,
            Err(TeeError::NitroDocument(reason)) if reason == "public_key is not hpke_public_key"
        ));
    }
}

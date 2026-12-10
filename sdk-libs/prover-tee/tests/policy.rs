use serde_json::{json, Value};
use spr_prover_tee::{TeeError, TeePolicy, HPKE_PUBLIC_KEY_LEN};

fn policy_json() -> Value {
    json!({
        "measurements": [{"pcr0": "01".repeat(48), "pcr1": "02".repeat(48), "pcr2": "03".repeat(48)}],
        "max_age_secs": 60,
    })
}

fn refusal(json: &str) -> String {
    match TeePolicy::from_file_json(json) {
        Err(TeeError::Policy(reason)) => reason,
        other => panic!("{json} gave {other:?}"),
    }
}

#[test]
fn a_key_pin_is_optional_and_written_only_when_set() {
    let key = "ab".repeat(HPKE_PUBLIC_KEY_LEN);
    let mut policy = policy_json();
    let unpinned = TeePolicy::from_json(&policy.to_string()).unwrap();
    assert_eq!(unpinned.hpke_public_key, None);
    assert!(serde_json::to_value(&unpinned)
        .unwrap()
        .get("hpke_public_key")
        .is_none());

    policy["hpke_public_key"] = key.clone().into();
    let pinned = TeePolicy::from_json(&policy.to_string()).unwrap();
    assert_eq!(pinned.hpke_public_key, Some([0xab; HPKE_PUBLIC_KEY_LEN]));
    assert_eq!(
        serde_json::to_value(&pinned).unwrap()["hpke_public_key"],
        key
    );

    for refused in [
        Value::Null,
        "ab".repeat(32).into(),
        "ab".repeat(HPKE_PUBLIC_KEY_LEN - 1).into(),
        "AB".repeat(HPKE_PUBLIC_KEY_LEN).into(),
        7.into(),
    ] {
        policy["hpke_public_key"] = refused;
        assert!(matches!(
            TeePolicy::from_json(&policy.to_string()),
            Err(TeeError::Policy(_))
        ));
    }
}

#[test]
fn a_policy_refuses_a_v1_field_an_unknown_field_or_a_missing_one() {
    let edits: [(&str, Option<Value>); 6] = [
        ("platform", Some("aws-nitro".into())),
        ("gpu", Some("optional".into())),
        ("app_id", Some("00".repeat(20).into())),
        ("unknown", Some(true.into())),
        ("measurements", None),
        ("max_age_secs", None),
    ];
    for (key, value) in edits {
        let mut policy = policy_json();
        let fields = policy.as_object_mut().unwrap();
        match value {
            Some(value) => fields.insert(key.into(), value),
            None => fields.remove(key),
        };
        assert!(
            matches!(
                TeePolicy::from_json(&policy.to_string()),
                Err(TeeError::Policy(_))
            ),
            "{key}"
        );
    }
}

#[test]
fn a_policy_file_is_a_pin_file_or_a_bare_policy() {
    let policy = policy_json().to_string();
    let bare = TeePolicy::from_file_json(&policy).unwrap();
    let pinned = TeePolicy::from_file_json(&format!(r#"{{"deployment":{policy}}}"#)).unwrap();
    assert_eq!(bare, pinned);
    assert_eq!(bare, TeePolicy::from_json(&policy).unwrap());

    assert!(refusal(r#"{"deployment":null}"#).contains("pins no deployment"));
    assert!(refusal(r#"{"deployment":{"measurements":7}}"#).starts_with("pin file"));
    assert!(refusal(&policy.replacen("\"max_age_secs\"", "\"max_age\"", 1)).contains("max_age"));
    refusal("not json");
}

/// The published pins are `v1` and name a 32-byte key and a platform; a `v2`
/// client refuses them until they are republished.
#[test]
fn the_v1_deployment_pins_are_refused() {
    for pin in [
        include_str!("../../../prover/tee/deployments/nitro-c7a.json"),
        include_str!("../../../prover/tee/deployments/devnet-d-v0.5.0-alpha.json"),
        include_str!("../../../prover/tee/deployments/devnet-e-v0.6.0-alpha.json"),
        include_str!("../../../prover/tee/deployments/mainnet-v0.6.0-alpha.json"),
    ] {
        assert!(refusal(pin).starts_with("pin file"));
    }
}

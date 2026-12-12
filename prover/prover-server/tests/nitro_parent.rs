//! The `ParentConfig` line the host sends over vsock.

use serde_json::{json, Value};
use spr_prover_server::nitro::{ParentConfig, MAX_KMS_CIPHERTEXT};

fn config() -> Value {
    json!({
        "ciphertext": "c2VlZA==",
        "access_key_id": "AKIDEXAMPLE",
        "secret_access_key": "secret",
        "session_token": "token",
        "seed_context": "0f".repeat(32),
    })
}

fn line(config: &Value) -> Vec<u8> {
    format!("{config}\n").into_bytes()
}

#[test]
fn a_parent_config_line_parses() {
    let config = ParentConfig::parse(&line(&config())).expect("parses");
    assert_eq!(config.ciphertext, b"seed");
    assert_eq!(config.access_key_id, "AKIDEXAMPLE");
    assert_eq!(config.secret_access_key.as_str(), "secret");
    assert_eq!(config.session_token.as_str(), "token");
    assert_eq!(config.seed_context, "0f".repeat(32));
}

#[test]
fn a_parent_config_that_breaks_a_rule_is_refused() {
    let with = |field: &str, value: Value| {
        let mut config = config();
        config[field] = value;
        line(&config)
    };
    let without = |field: &str| {
        let mut config = config();
        config.as_object_mut().map(|fields| fields.remove(field));
        line(&config)
    };
    let oversized = base64_of(MAX_KMS_CIPHERTEXT + 1);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("not newline terminated", config().to_string().into_bytes()),
        (
            "trailing characters",
            [line(&config()), line(&config())].concat(),
        ),
        ("unknown field", with("platform", json!("aws-nitro"))),
        // The attester key comes with the image, not from the host.
        (
            "unknown field",
            with("attester_ciphertext", json!("YXR0ZXN0ZXI=")),
        ),
        ("missing field", without("ciphertext")),
        ("ciphertext is not base64", with("ciphertext", json!("!!"))),
        ("ciphertext has 0 bytes", with("ciphertext", json!(""))),
        (
            "ciphertext has 6145 bytes",
            with("ciphertext", json!(oversized)),
        ),
        ("lacks credentials", with("session_token", json!(""))),
        ("seed context", with("seed_context", json!("0F".repeat(32)))),
        ("seed context", with("seed_context", json!("0f".repeat(31)))),
        ("exceeds", vec![b' '; (64 << 10) + 1]),
    ];
    for (want, received) in cases {
        match ParentConfig::parse(&received) {
            Ok(_) => panic!("{want}: parsed"),
            Err(e) => assert!(e.contains(want), "{want}: {e}"),
        }
    }
}

fn base64_of(len: usize) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(vec![0u8; len])
}

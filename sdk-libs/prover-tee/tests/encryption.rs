use serde::Deserialize;
use sha2::{Digest, Sha256};
use spr_prover_tee::{
    decrypt_response, request_aad, seal_response,
    v2::{report_data, ProverKeyPair, ENC_LEN},
    EncryptedRequest,
};

/// Shared with the Go prover and the TypeScript client. The AAD cases hold
/// for both wire versions; the rest of the file pins the `v1` suite.
const VECTORS: &str = include_str!("../../../prover/tee/testdata/vectors.json");

#[derive(Deserialize)]
struct Vectors {
    aad_cases: Vec<AadCase>,
}

#[derive(Deserialize)]
struct AadCase {
    method: String,
    request_target: String,
    aad: String,
}

#[test]
fn the_aad_drops_every_credential_as_the_go_prover_does() {
    let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
    assert!(!vectors.aad_cases.is_empty());
    for case in vectors.aad_cases {
        assert_eq!(
            request_aad(&case.method, &case.request_target),
            case.aad,
            "{}",
            case.request_target
        );
    }
}

#[test]
fn a_sealed_request_opens_only_on_its_route_and_its_answer_reads_back() {
    let prover = ProverKeyPair::derive(&[0x5a; 32]);
    for api_key_name in [
        "api-key",
        "api%2Dkey",
        "%61pi-%6bey",
        "%61%70%69%2d%6b%65%79",
    ] {
        let request = EncryptedRequest::encrypt(
            prover.public_key(),
            "POST",
            &format!("/v1/spr/prove/transfer_2_2?{api_key_name}=k&jobId=%61%31&q=a%20b+c"),
            br#"{"inputs":["secret"]}"#,
        )
        .unwrap();
        let enc = hex::decode(&request.enc).unwrap();
        assert_eq!(enc.len(), ENC_LEN);

        let opened = prover
            .open(
                "POST",
                "/v1/spr/prove/transfer_2_2?jobId=%61%31&q=a%20b+c",
                &enc,
                &request.body,
            )
            .unwrap();
        assert_eq!(opened.plaintext, br#"{"inputs":["secret"]}"#);
        assert_eq!(&*opened.response_key, request.response_key());
        for other_route in [
            "/v1/spr/prove/merge_8_1",
            "/v1/spr/prove/transfer_2_2?jobId=a1&q=a%20b+c",
        ] {
            assert!(
                prover
                    .open("POST", other_route, &enc, &request.body)
                    .is_err(),
                "{other_route}"
            );
        }

        let answer = seal_response(&opened.response_key, 200, br#"{"proof":"ok"}"#).unwrap();
        assert_eq!(
            request.decrypt(&answer).unwrap(),
            (200, br#"{"proof":"ok"}"#.to_vec())
        );
    }
}

#[test]
fn a_request_to_another_key_does_not_open() {
    let prover = ProverKeyPair::derive(&[1; 32]);
    let other = ProverKeyPair::derive(&[2; 32]);
    let request =
        EncryptedRequest::encrypt(other.public_key(), "GET", "/prove/status", b"").unwrap();
    let enc = hex::decode(&request.enc).unwrap();
    assert!(prover
        .open("GET", "/prove/status", &enc, &request.body)
        .is_err());
    assert!(prover
        .open("GET", "/prove/status", enc.get(1..).unwrap(), &request.body)
        .is_err());
}

#[test]
fn a_request_does_not_open_under_another_method() {
    let prover = ProverKeyPair::derive(&[3; 32]);
    let request =
        EncryptedRequest::encrypt(prover.public_key(), "POST", "/prove/merge_8_1", b"{}").unwrap();
    let enc = hex::decode(&request.enc).unwrap();
    assert!(prover
        .open("POST", "/prove/merge_8_1", &enc, &request.body)
        .is_ok());
    assert!(prover
        .open("GET", "/prove/merge_8_1", &enc, &request.body)
        .is_err());
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeriveKeyPairVector {
    ikm_r: String,
    pk_rm: String,
}

/// An outside reference for the key a seed gives: the X-Wing `DeriveKeyPair`
/// vector of the HPKE post-quantum draft, as the hpke crate's tests carry it.
#[test]
fn the_key_pair_of_a_seed_matches_the_x_wing_draft_vector() {
    let vector: DeriveKeyPairVector = serde_json::from_str(include_str!(
        "../../../prover/tee/testdata/xwing_derive_keypair.json"
    ))
    .unwrap();
    let seed: [u8; 32] = hex::decode(vector.ikm_r).unwrap().try_into().unwrap();
    assert_eq!(
        hex::encode(ProverKeyPair::derive(&seed).public_key()),
        vector.pk_rm
    );
}

#[test]
fn encrypted_responses_reject_tampering_and_truncation() {
    let response_key = [7; 32];
    let body = br#"{"proof":"ok"}"#;
    let encrypted = seal_response(&response_key, 200, body).unwrap();
    assert_eq!(encrypted.len(), 12 + 2 + body.len() + 16);
    for offset in [0, 12, encrypted.len() - 1] {
        let mut tampered = encrypted.clone();
        if let Some(byte) = tampered.get_mut(offset) {
            *byte ^= 1;
        }
        assert!(
            decrypt_response(&response_key, &tampered).is_err(),
            "{offset}"
        );
    }
    for end in 0..encrypted.len() {
        assert!(decrypt_response(&response_key, encrypted.get(..end).unwrap()).is_err());
    }
    assert!(decrypt_response(&[8; 32], &encrypted).is_err());
}

/// Pins the X-Wing `DeriveKeyPair` output and the report data, so a change of
/// suite or domain fails here before it reaches a deployment.
#[test]
fn the_key_pair_and_report_data_of_a_seed_are_pinned() {
    let prover = ProverKeyPair::derive(&[0x5a; 32]);
    assert_eq!(
        prover.public_key(),
        ProverKeyPair::derive(&[0x5a; 32]).public_key()
    );
    assert_ne!(
        prover.public_key(),
        ProverKeyPair::derive(&[0x5b; 32]).public_key()
    );
    assert_eq!(
        hex::encode(Sha256::digest(prover.public_key())),
        "bdb70428024df0abeba2bd171c4a605eb109b15660e24e53da33c882a82e5a62"
    );
    assert_eq!(
        hex::encode(report_data(&[0x11; 32], prover.public_key())),
        "a309112c44a504dacfe32abd9f47bdfae8913ab29ea692106023304f816aea90813b11950301d72944bbf7ac915bc7a6ec83ea96179bd67a468ba6bf8e3d2b97"
    );
    // The TypeScript client pins the same value for the same inputs.
    assert_eq!(
        hex::encode(report_data(&[0x11; 32], &[0x22; 1216])),
        "7957b017deebf7eb9b2c53b05f7aaf8099daf768a94692d4f165c37b700690f02a7f8a41f606dcc05c31708b44cd1353ba578a300ebc974bc51041dee5557ffc"
    );
}

/// One request and its answer, shared with the TypeScript client: it opens
/// the request with `private_key` through its own HPKE library, so the two
/// X-Wing suites are checked against each other.
const REQUEST_VECTOR: &str = include_str!("../../../prover/tee/testdata/xwing_request.json");
const REQUEST_VECTOR_SEED: [u8; 32] = [0x5a; 32];

#[derive(Deserialize, serde::Serialize)]
struct RequestVector {
    description: String,
    /// The X-Wing decapsulation key `ProverKeyPair::derive` gives the seed.
    private_key: String,
    public_key: String,
    method: String,
    request_uri: String,
    plaintext: String,
    enc: String,
    body: String,
    response_key: String,
    response_status: u16,
    response_body: String,
    response: String,
}

fn x_wing_private_key(seed: &[u8; 32]) -> String {
    use hpke::{kem::XWingRejectNonContrib, Kem, Serializable};
    hex::encode(XWingRejectNonContrib::derive_keypair(seed).0.to_bytes())
}

#[test]
fn the_shared_request_vector_opens_and_its_answer_reads_back() {
    let vector: RequestVector = serde_json::from_str(REQUEST_VECTOR).unwrap();
    let prover = ProverKeyPair::derive(&REQUEST_VECTOR_SEED);
    assert_eq!(hex::encode(prover.public_key()), vector.public_key);
    assert_eq!(x_wing_private_key(&REQUEST_VECTOR_SEED), vector.private_key);
    let opened = prover
        .open(
            &vector.method,
            &vector.request_uri,
            &hex::decode(&vector.enc).unwrap(),
            &hex::decode(&vector.body).unwrap(),
        )
        .unwrap();
    assert_eq!(opened.plaintext, vector.plaintext.as_bytes());
    assert_eq!(hex::encode(*opened.response_key), vector.response_key);
    assert_eq!(
        decrypt_response(
            &opened.response_key,
            &hex::decode(&vector.response).unwrap()
        )
        .unwrap(),
        (vector.response_status, vector.response_body.into_bytes())
    );
}

#[test]
#[ignore = "regenerates prover/tee/testdata/xwing_request.json; run with --nocapture and commit the output"]
fn print_request_vector() {
    let prover = ProverKeyPair::derive(&REQUEST_VECTOR_SEED);
    let (method, request_uri) = ("POST", "/prove/transfer_confidential_2_2?api-key=secret");
    let (plaintext, response_status, response_body) = (r#"{"circuitType":"transfer"}"#, 200, "{}");
    let request = EncryptedRequest::encrypt(
        prover.public_key(),
        method,
        request_uri,
        plaintext.as_bytes(),
    )
    .unwrap();
    let response = seal_response(
        request.response_key(),
        response_status,
        response_body.as_bytes(),
    )
    .unwrap();
    let vector = RequestVector {
        description: "A v2 request sealed by the Rust client to the X-Wing key of seed 5a..5a, and its sealed answer. Regenerate with `cargo test -p spr-prover-tee --test encryption print_request_vector -- --ignored --nocapture`.".into(),
        private_key: x_wing_private_key(&REQUEST_VECTOR_SEED),
        public_key: hex::encode(prover.public_key()),
        method: method.into(),
        request_uri: request_uri.into(),
        plaintext: plaintext.into(),
        enc: request.enc.clone(),
        body: hex::encode(&request.body),
        response_key: hex::encode(request.response_key()),
        response_status,
        response_body: response_body.into(),
        response: hex::encode(response),
    };
    println!("{}", serde_json::to_string_pretty(&vector).unwrap());
}

/// The request of the shared vector, sealed by the TypeScript client.
const TS_REQUEST_VECTOR: &str = include_str!("../../../prover/tee/testdata/xwing_request_ts.json");

#[derive(Deserialize)]
struct SealedRequest {
    method: String,
    request_uri: String,
    plaintext: String,
    enc: String,
    body: String,
}

#[test]
fn a_request_sealed_by_the_typescript_client_opens() {
    let request: SealedRequest = serde_json::from_str(TS_REQUEST_VECTOR).unwrap();
    let opened = ProverKeyPair::derive(&REQUEST_VECTOR_SEED)
        .open(
            &request.method,
            &request.request_uri,
            &hex::decode(&request.enc).unwrap(),
            &hex::decode(&request.body).unwrap(),
        )
        .unwrap();
    assert_eq!(opened.plaintext, request.plaintext.as_bytes());
}

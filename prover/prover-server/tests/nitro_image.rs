//! The settings of an enclave image and the record its measurement tooling
//! keeps of them.

use serde_json::json;
use spr_prover_server::{
    egress::FIRST_EGRESS_PORT,
    nitro::{Image, IMAGE_SETTINGS, INGRESS_PORT},
};

const KMS_KEY_ARN: &str =
    "arn:aws:kms:eu-north-1:123456789012:key/0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9";
const KEYS_URL: &str = "https://keys.example.net/zopro/v1";
const INDEXER_URL: &str = "https://photon.example.org:8443/";

fn image(indexer_url: Option<&str>) -> Result<Image, String> {
    Image::new(KMS_KEY_ARN, "c2VlZA==", KEYS_URL, indexer_url, 2)
}

#[test]
fn the_host_and_the_tooling_rely_on_these_names() {
    assert_eq!(IMAGE_SETTINGS, "image-settings");
    assert_eq!(INGRESS_PORT, 3001);
}

#[test]
fn the_record_holds_the_settings_and_a_route_per_origin() {
    let image = image(Some(INDEXER_URL)).expect("image");
    assert_eq!(image.attester_seed, b"seed");
    assert_eq!(
        image.record(),
        json!({
            "backend": "zopro",
            "concurrency": 2,
            "kms_key_arn": KMS_KEY_ARN,
            "attester_seed": "c2VlZA==",
            "indexer_url": INDEXER_URL,
            "routes": [
                {"host": "keys.example.net", "port": 443, "vsock_port": FIRST_EGRESS_PORT},
                {"host": "photon.example.org", "port": 8443, "vsock_port": FIRST_EGRESS_PORT + 1},
                {"host": "kms.eu-north-1.amazonaws.com", "port": 443, "vsock_port": FIRST_EGRESS_PORT + 2},
            ],
        })
    );
}

#[test]
fn an_image_without_an_indexer_routes_kms_second() {
    let record = image(None).expect("image").record();
    assert_eq!(record["indexer_url"], "");
    assert_eq!(
        record["routes"],
        json!([
            {"host": "keys.example.net", "port": 443, "vsock_port": FIRST_EGRESS_PORT},
            {"host": "kms.eu-north-1.amazonaws.com", "port": 443, "vsock_port": FIRST_EGRESS_PORT + 1},
        ])
    );
}

#[test]
fn the_settings_are_read_without_the_whitespace_around_them() {
    let image = Image::new(
        &format!(" {KMS_KEY_ARN}\n"),
        "c2VlZA==\n",
        KEYS_URL,
        None,
        2,
    )
    .expect("image");
    assert_eq!(image.record()["kms_key_arn"], KMS_KEY_ARN);
    assert_eq!(image.record()["attester_seed"], "c2VlZA==");
}

#[test]
fn settings_the_server_cannot_start_with_are_refused() {
    let refused = |image: Result<Image, String>| image.err().expect("refused");
    assert!(refused(Image::new(
        "arn:aws:kms:eu-north-1:1:key/x",
        "c2VlZA==",
        KEYS_URL,
        None,
        2
    ))
    .contains("is not a key ARN"));
    assert_eq!(
        refused(Image::new(KMS_KEY_ARN, "not base64", KEYS_URL, None, 2)),
        "ATTESTER_SEED is not base64"
    );
    assert_eq!(
        refused(Image::new(KMS_KEY_ARN, "", KEYS_URL, None, 2)),
        "ATTESTER_SEED has 0 bytes"
    );
    assert_eq!(
        refused(image(Some("http://photon.example.org/"))),
        "egress to photon.example.org is not HTTPS"
    );
    assert_eq!(
        refused(image(Some("https://keys.example.net/other"))),
        "egress to keys.example.net has two routes"
    );
}

//! The KMS `Decrypt` request: the key ARN, the signed request, and the TLS
//! configuration that offers only the post-quantum hybrid key exchange.

use std::{
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::{Duration, SystemTime},
};

use rustls::{
    crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    ClientConnection, RootCertStore, ServerConfig, ServerConnection,
};
use spr_prover_server::nitro::{kms_tls_config, KmsDecrypt, KmsKey, ParentConfig};
use zeroize::Zeroizing;

const KEY_ARN: &str = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
/// Self-signed for `localhost`, ECDSA P-256.
const TLS_SERVER_CERT: &[u8] = include_bytes!("fixtures/nitro/tls_server_cert.der");
const TLS_SERVER_KEY: &[u8] = include_bytes!("fixtures/nitro/tls_server_key.der");

#[test]
fn a_kms_key_is_a_key_arn() {
    let key = KmsKey::parse(KEY_ARN).expect("key ARN");
    assert_eq!(key.region(), "us-east-1");
    assert_eq!(key.endpoint(), "https://kms.us-east-1.amazonaws.com/");
    assert_eq!(
        KmsKey::parse(
            "arn:aws:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        )
        .map(|key| key.region().to_owned()),
        Ok("us-gov-west-1".to_owned())
    );
    for arn in [
        "",
        "arn:aws:kms:us-east-1:111122223333:alias/seed",
        "arn:aws:kms:us-east-1:11112222333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:useast1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:us-east-1:111122223333:key/1234ABCD-12ab-34cd-56ef-1234567890ab",
        "arn:aws:s3:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:evil.example/x-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    ] {
        assert!(KmsKey::parse(arn).is_err(), "{arn}");
    }
}

/// The expected `Authorization` was computed from the SigV4 specification
/// with Python's `hmac` and `hashlib`, independently of `aws-sigv4`.
#[test]
fn the_decrypt_request_is_signed_with_the_session_credentials() {
    let parent = ParentConfig {
        ciphertext: b"seed-ciphertext".to_vec(),
        attester_ciphertext: b"attester-ciphertext".to_vec(),
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
        session_token: Zeroizing::new("session-token".into()),
        seed_context: "ab".repeat(32),
    };
    let key = KmsKey::parse(KEY_ARN).expect("key ARN");
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_440_938_160);
    let request = KmsDecrypt {
        key: &key,
        ciphertext: &parent.ciphertext,
        attestation_document: b"document",
        parent: &parent,
    }
    .signed_request(time)
    .expect("signed request");

    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri(), "https://kms.us-east-1.amazonaws.com/");
    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok());
    assert_eq!(header("content-type"), Some("application/x-amz-json-1.1"));
    assert_eq!(header("x-amz-target"), Some("TrentService.Decrypt"));
    assert_eq!(header("x-amz-date"), Some("20150830T123600Z"));
    assert_eq!(header("x-amz-security-token"), Some("session-token"));
    assert_eq!(
        header("authorization"),
        Some(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/kms/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, \
             Signature=04037068fc95ea6c0e5ae26fb5298a4574a15a244ab6565f0902e77542fed066"
        )
    );
    assert_eq!(
        String::from_utf8(request.body().clone()).expect("UTF-8"),
        format!(
            "{{\"CiphertextBlob\":\"c2VlZC1jaXBoZXJ0ZXh0\",\"KeyId\":\"{KEY_ARN}\",\
             \"EncryptionContext\":{{\"zolana-seed\":\"{}\"}},\
             \"Recipient\":{{\"KeyEncryptionAlgorithm\":\"RSAES_OAEP_SHA_256\",\
             \"AttestationDocument\":\"ZG9jdW1lbnQ=\"}}}}",
            "ab".repeat(32)
        )
    );
}

/// A TLS 1.3 handshake of the KMS configuration with a local server that
/// offers `groups`.
fn handshake_with_server_offering(
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Result<(), rustls::Error> {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TLS_SERVER_CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TLS_SERVER_KEY.to_vec())),
            )
            .expect("server certificate"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let server_thread = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut connection = ServerConnection::new(server).expect("server connection");
        while connection.is_handshaking() {
            if connection.complete_io(&mut socket).is_err() {
                return;
            }
        }
    });

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TLS_SERVER_CERT.to_vec()))
        .expect("root");
    let client = kms_tls_config(roots).expect("KMS TLS configuration");
    let mut connection = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from("localhost").expect("server name"),
    )?;
    let mut socket = TcpStream::connect(address).expect("connect");
    let result = (|| {
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).map_err(|e| {
                match e
                    .into_inner()
                    .map(|inner| inner.downcast::<rustls::Error>())
                {
                    Some(Ok(error)) => *error,
                    _ => rustls::Error::General("I/O".into()),
                }
            })?;
        }
        Ok(())
    })();
    drop(socket);
    server_thread.join().expect("server thread");
    result
}

#[test]
fn the_kms_connection_needs_the_post_quantum_key_exchange() {
    assert_eq!(
        handshake_with_server_offering(vec![aws_lc_rs::kx_group::X25519MLKEM768]),
        Ok(())
    );
    let refused = handshake_with_server_offering(vec![
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
    ]);
    assert!(
        matches!(refused, Err(rustls::Error::AlertReceived(_))),
        "{refused:?}"
    );
}

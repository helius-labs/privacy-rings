//! KMS `Decrypt` with a recipient: the request is signed with SigV4 and sent
//! over TLS 1.3 offering the X25519MLKEM768 key exchange only.

use std::{sync::Arc, time::Duration, time::SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{sign, SignableBody, SignableRequest, SigningSettings},
    sign::v4,
};
use aws_smithy_runtime_api::client::identity::Identity;
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    ClientConfig, RootCertStore,
};
use serde::{Deserialize, Serialize};

use super::{cms::MAX_KMS_CIPHERTEXT, parent::ParentConfig};

/// Limit for one KMS `Decrypt` call.
pub const KMS_TIMEOUT: Duration = Duration::from_secs(30);
const KEY_ENCRYPTION_ALGORITHM: &str = "RSAES_OAEP_SHA_256";
const DECRYPT_TARGET: &str = "TrentService.Decrypt";
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const MAX_KMS_RESPONSE: usize = 64 << 10;

/// A KMS key ARN, `arn:aws:kms:<region>:<account>:key/<uuid>`.
pub struct KmsKey {
    arn: String,
    region: String,
}

impl KmsKey {
    pub fn parse(arn: &str) -> Result<Self, String> {
        let not_arn = || format!("KMS key {arn:?} is not a key ARN");
        let mut parts = arn.splitn(6, ':');
        let (Some("arn"), Some("aws"), Some("kms"), Some(region), Some(account), Some(key)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(not_arn());
        };
        let key_id = key.strip_prefix("key/").ok_or_else(not_arn)?;
        if !is_region(region)
            || account.len() != 12
            || !account.bytes().all(|b| b.is_ascii_digit())
            || !is_uuid(key_id)
        {
            return Err(not_arn());
        }
        Ok(Self {
            arn: arn.to_owned(),
            region: region.to_owned(),
        })
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// The image routes only this host.
    pub fn endpoint(&self) -> String {
        format!("https://kms.{}.amazonaws.com/", self.region)
    }
}

/// `us-east-1`, `ap-southeast-2`, `us-gov-west-1`: two letters, words, a number.
fn is_region(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    let is_word = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase());
    match parts.as_slice() {
        [first, words @ .., number] if !words.is_empty() => {
            first.len() == 2
                && is_word(first)
                && words.iter().all(is_word)
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

/// Lowercase `8-4-4-4-12` hex.
fn is_uuid(id: &str) -> bool {
    let lengths: Vec<usize> = id.split('-').map(str::len).collect();
    lengths == [8, 4, 4, 4, 12]
        && id
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One `Decrypt` call whose answer is encrypted to the RSA key in
/// `attestation_document`.
pub struct KmsDecrypt<'a> {
    pub key: &'a KmsKey,
    pub ciphertext: &'a [u8],
    pub attestation_document: &'a [u8],
    pub parent: &'a ParentConfig,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DecryptRequest<'a> {
    ciphertext_blob: String,
    /// KMS refuses a ciphertext made under any other key.
    key_id: &'a str,
    encryption_context: EncryptionContext<'a>,
    recipient: Recipient,
}

/// The deployment binds the KMS key policy to one random value of
/// `zolana-seed`.
#[derive(Serialize)]
struct EncryptionContext<'a> {
    #[serde(rename = "zolana-seed")]
    seed_context: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Recipient {
    key_encryption_algorithm: &'static str,
    attestation_document: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DecryptResponse {
    ciphertext_for_recipient: String,
}

#[derive(Deserialize)]
struct KmsError {
    #[serde(rename = "__type", default)]
    kind: String,
    #[serde(alias = "Message", default)]
    message: String,
}

impl KmsDecrypt<'_> {
    /// The request signed at `time`.
    pub fn signed_request(&self, time: SystemTime) -> Result<http::Request<Vec<u8>>, String> {
        let body = serde_json::to_vec(&DecryptRequest {
            ciphertext_blob: STANDARD.encode(self.ciphertext),
            key_id: &self.key.arn,
            encryption_context: EncryptionContext {
                seed_context: &self.parent.seed_context,
            },
            recipient: Recipient {
                key_encryption_algorithm: KEY_ENCRYPTION_ALGORITHM,
                attestation_document: STANDARD.encode(self.attestation_document),
            },
        })
        .map_err(|e| format!("KMS request: {e}"))?;
        let identity: Identity = Credentials::new(
            self.parent.access_key_id.as_str(),
            self.parent.secret_access_key.as_str(),
            Some(self.parent.session_token.to_string()),
            None,
            "nitro parent",
        )
        .into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(self.key.region())
            .name("kms")
            .time(time)
            .settings(SigningSettings::default())
            .build()
            .map_err(|e| format!("KMS signing: {e}"))?
            .into();
        let url = self.key.endpoint();
        let headers = [
            (http::header::CONTENT_TYPE.as_str(), CONTENT_TYPE),
            ("x-amz-target", DECRYPT_TARGET),
        ];
        let signable = SignableRequest::new(
            "POST",
            url.as_str(),
            headers.iter().copied(),
            SignableBody::Bytes(&body),
        )
        .map_err(|e| format!("KMS signing: {e}"))?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|e| format!("KMS signing: {e}"))?
            .into_parts();
        let mut request = http::Request::post(url.as_str())
            .header(http::header::CONTENT_TYPE, CONTENT_TYPE)
            .header("x-amz-target", DECRYPT_TARGET)
            .body(body)
            .map_err(|e| format!("KMS request: {e}"))?;
        instructions.apply_to_request_http1x(&mut request);
        Ok(request)
    }

    /// `CiphertextForRecipient`.
    pub async fn send(self, client: &reqwest::Client) -> Result<Vec<u8>, String> {
        let request = reqwest::Request::try_from(self.signed_request(SystemTime::now())?)
            .map_err(|e| format!("KMS request: {e}"))?;
        let response = client
            .execute(request)
            .await
            .map_err(|e| format!("KMS Decrypt: {e}"))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| format!("KMS Decrypt: {e}"))?;
        if body.len() > MAX_KMS_RESPONSE {
            return Err(format!(
                "KMS Decrypt answer exceeds {MAX_KMS_RESPONSE} bytes"
            ));
        }
        if !status.is_success() {
            let error: KmsError = serde_json::from_slice(&body).unwrap_or(KmsError {
                kind: String::new(),
                message: String::new(),
            });
            return Err(format!(
                "KMS Decrypt: {status} {} {}",
                error.kind, error.message
            ));
        }
        let answer: DecryptResponse =
            serde_json::from_slice(&body).map_err(|e| format!("KMS Decrypt answer: {e}"))?;
        let envelope = STANDARD
            .decode(answer.ciphertext_for_recipient)
            .map_err(|_| "KMS Decrypt: CiphertextForRecipient is not base64".to_string())?;
        if envelope.len() > MAX_KMS_CIPHERTEXT {
            return Err(format!(
                "KMS Decrypt: CiphertextForRecipient exceeds {MAX_KMS_CIPHERTEXT} bytes"
            ));
        }
        Ok(envelope)
    }
}

/// TLS 1.3 with X25519MLKEM768 as the only key exchange: a server that does
/// not accept it fails the handshake.
pub fn kms_tls_config(roots: RootCertStore) -> Result<ClientConfig, String> {
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("KMS TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The client for KMS calls, trusting the web PKI roots.
pub fn kms_client() -> Result<reqwest::Client, String> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    reqwest::Client::builder()
        .use_preconfigured_tls(kms_tls_config(roots)?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(KMS_TIMEOUT)
        .build()
        .map_err(|e| format!("KMS client: {e}"))
}

//! The `ParentConfig` the host serves over vsock: the KMS ciphertexts, the
//! KMS credentials and the seed context. None of it is measured; KMS checks
//! the attestation document before it releases anything.

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::cms::MAX_KMS_CIPHERTEXT;

/// vsock address of the host.
#[cfg(target_os = "linux")]
const PARENT_CID: u32 = 3;
/// vsock port the host serves the `ParentConfig` on.
#[cfg(target_os = "linux")]
const PARENT_CONFIG_PORT: u32 = 8200;
/// Limit for reading the `ParentConfig`.
const PARENT_CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PARENT_CONFIG: usize = 64 << 10;

pub struct ParentConfig {
    /// KMS ciphertext of the HPKE seed.
    pub ciphertext: Vec<u8>,
    /// KMS ciphertext of the attester key.
    pub attester_ciphertext: Vec<u8>,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
    /// 32 bytes of lowercase hex; the KMS key policy binds this value.
    pub seed_context: String,
}

/// The ciphertexts are standard base64, as Go's `encoding/json` writes bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentConfigJson {
    ciphertext: String,
    attester_ciphertext: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    seed_context: String,
}

impl ParentConfig {
    /// What the host sent: one JSON object and a newline, then the host closes.
    pub fn parse(received: &[u8]) -> Result<Self, String> {
        if received.len() > MAX_PARENT_CONFIG {
            return Err(format!("parent config exceeds {MAX_PARENT_CONFIG} bytes"));
        }
        let line = received
            .strip_suffix(b"\n")
            .ok_or("parent config is not newline terminated")?;
        let json: ParentConfigJson =
            serde_json::from_slice(line).map_err(|e| format!("parent config: {e}"))?;
        let config = Self {
            ciphertext: ciphertext("ciphertext", &json.ciphertext)?,
            attester_ciphertext: ciphertext("attester_ciphertext", &json.attester_ciphertext)?,
            access_key_id: json.access_key_id,
            secret_access_key: Zeroizing::new(json.secret_access_key),
            session_token: Zeroizing::new(json.session_token),
            seed_context: json.seed_context,
        };
        if config.access_key_id.is_empty()
            || config.secret_access_key.is_empty()
            || config.session_token.is_empty()
        {
            return Err("parent config lacks credentials".into());
        }
        let is_lower_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if config.seed_context.len() != 64 || !config.seed_context.bytes().all(is_lower_hex) {
            return Err("parent config seed context is not 32 bytes of lowercase hex".into());
        }
        Ok(config)
    }

    /// Connects to the host and reads the `ParentConfig` within
    /// `PARENT_CONFIG_TIMEOUT`.
    pub async fn read() -> Result<Self, String> {
        let received = tokio::time::timeout(
            PARENT_CONFIG_TIMEOUT,
            tokio::task::spawn_blocking(read_from_parent),
        )
        .await
        .map_err(|_| "parent config: timed out".to_string())?
        .map_err(|e| format!("parent config: {e}"))??;
        Self::parse(&received)
    }
}

fn ciphertext(name: &str, value: &str) -> Result<Vec<u8>, String> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| format!("parent config {name} is not base64"))?;
    if bytes.is_empty() || bytes.len() > MAX_KMS_CIPHERTEXT {
        return Err(format!("parent config {name} has {} bytes", bytes.len()));
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn read_from_parent() -> Result<Vec<u8>, String> {
    use std::io::Read;

    let stream = vsock::VsockStream::connect_with_cid_port(PARENT_CID, PARENT_CONFIG_PORT)
        .map_err(|e| format!("parent config: {e}"))?;
    stream
        .set_read_timeout(Some(PARENT_CONFIG_TIMEOUT))
        .map_err(|e| format!("parent config: {e}"))?;
    let mut received = Vec::new();
    stream
        .take(MAX_PARENT_CONFIG as u64 + 1)
        .read_to_end(&mut received)
        .map_err(|e| format!("parent config: {e}"))?;
    Ok(received)
}

#[cfg(not(target_os = "linux"))]
fn read_from_parent() -> Result<Vec<u8>, String> {
    Err("aws-nitro mode runs only on Linux".into())
}

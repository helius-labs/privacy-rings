//! Live AWS KMS Ed25519 backend (`ECC_NIST_EDWARDS25519` / `ED25519_SHA_512`).
//!
//! Uses the standard AWS SDK credential chain (`aws_config::load_defaults`), so
//! `AWS_PROFILE`, `AWS_REGION`, `aws login` / SSO, environment credentials, and
//! `AWS_ENDPOINT_URL` all work automatically.

use aws_config::BehaviorVersion;
use aws_sdk_kms::{
    primitives::Blob,
    types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec},
    Client,
};
use zeroize::Zeroizing;

use crate::{HardwareWallet, HwWalletError};

/// RFC 8410 DER SubjectPublicKeyInfo prefix for a 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsKeyInfo {
    pub key_id: String,
    pub key_spec: KeySpec,
    pub key_usage: KeyUsageType,
    pub signing_algorithms: Vec<SigningAlgorithmSpec>,
    pub pubkey: [u8; 32],
}

pub struct KmsWallet {
    runtime: tokio::runtime::Runtime,
    client: Client,
    key_id: String,
}

impl KmsWallet {
    /// Connects to AWS KMS using the default AWS credential/region chain.
    pub fn connect(key_id: impl Into<String>) -> Result<Self, HwWalletError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| HwWalletError::Transport(format!("build tokio runtime: {e}")))?;
        let config = runtime.block_on(aws_config::load_defaults(BehaviorVersion::latest()));
        let client = Client::new(&config);
        Ok(Self {
            runtime,
            client,
            key_id: key_id.into(),
        })
    }

    /// Fetches and validates the KMS public key metadata (`ECC_NIST_EDWARDS25519`,
    /// `SIGN_VERIFY`, `ED25519_SHA_512`).
    pub fn key_info(&self) -> Result<KmsKeyInfo, HwWalletError> {
        let output = self
            .runtime
            .block_on(self.client.get_public_key().key_id(&self.key_id).send())
            .map_err(|e| HwWalletError::Transport(format!("KMS GetPublicKey failed: {e:?}")))?;

        let key_spec = output
            .key_spec()
            .cloned()
            .ok_or_else(|| HwWalletError::Protocol("GetPublicKey missing key_spec".into()))?;
        if key_spec != KeySpec::EccNistEdwards25519 {
            return Err(HwWalletError::UnsupportedKey(format!(
                "expected KeySpec::EccNistEdwards25519, got {key_spec:?}"
            )));
        }

        let key_usage = output
            .key_usage()
            .cloned()
            .ok_or_else(|| HwWalletError::Protocol("GetPublicKey missing key_usage".into()))?;
        if key_usage != KeyUsageType::SignVerify {
            return Err(HwWalletError::UnsupportedKey(format!(
                "expected KeyUsageType::SignVerify, got {key_usage:?}"
            )));
        }

        let signing_algorithms = output.signing_algorithms().to_vec();
        if !signing_algorithms.contains(&SigningAlgorithmSpec::Ed25519Sha512) {
            return Err(HwWalletError::UnsupportedKey(format!(
                "key does not advertise Ed25519Sha512: {signing_algorithms:?}"
            )));
        }

        let spki = output
            .public_key()
            .ok_or_else(|| HwWalletError::Protocol("GetPublicKey missing public_key".into()))?;
        let pubkey = parse_ed25519_spki(spki.as_ref())?;

        Ok(KmsKeyInfo {
            key_id: output.key_id().unwrap_or(&self.key_id).to_string(),
            key_spec,
            key_usage,
            signing_algorithms,
            pubkey,
        })
    }

    /// Signs arbitrary raw message bytes via KMS `Sign(RAW, ED25519_SHA_512)`.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Zeroizing<[u8; 64]>, HwWalletError> {
        let output = self
            .runtime
            .block_on(
                self.client
                    .sign()
                    .key_id(&self.key_id)
                    .message(Blob::new(message))
                    .message_type(MessageType::Raw)
                    .signing_algorithm(SigningAlgorithmSpec::Ed25519Sha512)
                    .send(),
            )
            .map_err(|e| HwWalletError::Transport(format!("KMS Sign failed: {e:?}")))?;

        let raw = output
            .signature()
            .ok_or_else(|| HwWalletError::Protocol("KMS Sign response missing signature".into()))?;
        let sig: [u8; 64] = raw.as_ref().try_into().map_err(|_| {
            HwWalletError::Protocol(format!(
                "expected 64-byte Ed25519 signature, got {} bytes",
                raw.as_ref().len()
            ))
        })?;
        Ok(Zeroizing::new(sig))
    }
}

impl HardwareWallet for KmsWallet {
    fn name(&self) -> &'static str {
        "AWS KMS (ECC_NIST_EDWARDS25519)"
    }

    fn pubkey(&self) -> Result<[u8; 32], HwWalletError> {
        Ok(self.key_info()?.pubkey)
    }

    fn sign_offchain_message(&self, message: &[u8]) -> Result<Zeroizing<[u8; 64]>, HwWalletError> {
        self.sign_raw(message)
    }
}

fn parse_ed25519_spki(der: &[u8]) -> Result<[u8; 32], HwWalletError> {
    let raw = der
        .strip_prefix(ED25519_SPKI_PREFIX.as_slice())
        .ok_or_else(|| {
            HwWalletError::Protocol("public key is not an RFC 8410 Ed25519 SPKI".into())
        })?;
    raw.try_into().map_err(|_| {
        HwWalletError::Protocol(format!(
            "expected 32-byte Ed25519 key in SPKI, got {} bytes",
            raw.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc8410_ed25519_spki() {
        let mut der = ED25519_SPKI_PREFIX.to_vec();
        der.extend_from_slice(&[0x55; 32]);
        assert_eq!(parse_ed25519_spki(&der).unwrap(), [0x55; 32]);
    }

    #[test]
    fn rejects_invalid_spki_prefix_or_length() {
        let mut bad_prefix = ED25519_SPKI_PREFIX.to_vec();
        bad_prefix[8] ^= 0x01;
        bad_prefix.extend_from_slice(&[0x55; 32]);
        assert!(matches!(
            parse_ed25519_spki(&bad_prefix),
            Err(HwWalletError::Protocol(_))
        ));

        let mut truncated = ED25519_SPKI_PREFIX.to_vec();
        truncated.extend_from_slice(&[0x55; 31]);
        assert!(matches!(
            parse_ed25519_spki(&truncated),
            Err(HwWalletError::Protocol(_))
        ));
    }
}

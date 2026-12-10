//! `aws-nitro` mode: KMS releases the secrets to this enclave's attestation
//! document.

use std::sync::Arc;

use super::Secrets;
use crate::nitro::{kms_client, KmsDecrypt, KmsKey, Nsm, ParentConfig, RecipientKey};

impl Secrets {
    /// Reads the `ParentConfig`, attests a fresh RSA key and has KMS decrypt
    /// the HPKE seed under `KMS_KEY_ARN` and the attester key under
    /// `ATTESTER_KMS_KEY_ARN` to it.
    pub async fn from_kms(nsm: &Arc<Nsm>) -> Result<Self, String> {
        let seed_key = KmsKey::parse(&image_setting("KMS_KEY_ARN")?)?;
        let attester_key = KmsKey::parse(&image_setting("ATTESTER_KMS_KEY_ARN")?)?;
        let parent = ParentConfig::read().await?;
        let nsm = Arc::clone(nsm);
        let (recipient, document) = tokio::task::spawn_blocking(move || {
            let recipient = RecipientKey::generate()?;
            let document = nsm.document(None, None, Some(recipient.public_key_der().to_vec()))?;
            Ok::<_, String>((recipient, document))
        })
        .await
        .map_err(|e| format!("attest the RSA key: {e}"))??;
        let client = kms_client()?;
        let decrypt = |key, ciphertext| KmsDecrypt {
            key,
            ciphertext,
            attestation_document: &document,
            parent: &parent,
        };
        let hpke_seed =
            recipient.open(&decrypt(&seed_key, &parent.ciphertext).send(&client).await?)?;
        let attester_key = recipient.open(
            &decrypt(&attester_key, &parent.attester_ciphertext)
                .send(&client)
                .await?,
        )?;
        Ok(Self {
            hpke_seed,
            attester_key,
        })
    }
}

/// A setting of the enclave image, which its measurements cover.
fn image_setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

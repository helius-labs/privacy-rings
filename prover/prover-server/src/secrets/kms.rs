//! `aws-nitro` mode: KMS releases the secrets to this enclave's attestation
//! document.

use std::sync::Arc;

use super::Secrets;
use crate::nitro::{
    ciphertext_from_base64, kms_client, KmsCiphertext, KmsDecrypt, KmsKey, Nsm, ParentConfig,
    RecipientKey,
};

impl Secrets {
    /// Reads the `ParentConfig`, attests a fresh RSA key and has KMS decrypt
    /// to it the host's HPKE seed under `KMS_KEY_ARN` and the image's
    /// `ATTESTER_SEED` under the key that ciphertext names.
    pub async fn from_kms(nsm: &Arc<Nsm>) -> Result<Self, String> {
        let key = KmsKey::parse(&image_setting("KMS_KEY_ARN")?)?;
        let attester_seed =
            ciphertext_from_base64("ATTESTER_SEED", &image_setting("ATTESTER_SEED")?)?;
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
        // The secret is named around both steps: KMS answering and the answer
        // opening to 32 bytes.
        let release = |what: &'static str, ciphertext| {
            let decrypt = KmsDecrypt {
                key: &key,
                ciphertext,
                attestation_document: &document,
                parent: &parent,
            };
            let (client, recipient) = (&client, &recipient);
            async move {
                recipient
                    .open(&decrypt.send(client).await?)
                    .map_err(|e| format!("{what}: {e}"))
            }
        };
        let hpke_seed = release("HPKE seed", KmsCiphertext::HpkeSeed(&parent.ciphertext)).await?;
        let attester_key =
            release("attester key", KmsCiphertext::AttesterSeed(&attester_seed)).await?;
        Ok(Self {
            hpke_seed,
            attester_key,
        })
    }
}

/// A setting of the enclave image, which its measurements cover, without the
/// whitespace around it.
fn image_setting(name: &str) -> Result<String, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    Ok(value.trim().to_owned())
}

//! `aws-nitro` mode: KMS releases the secrets to this enclave's attestation
//! document.

use std::sync::Arc;

use super::Secrets;
use crate::{
    egress::Egress,
    nitro::{
        ciphertext_from_base64, kms_client, KmsCiphertext, KmsDecrypt, KmsKey, Nsm, ParentConfig,
        RecipientKey,
    },
};

impl Secrets {
    /// Reads the `ParentConfig`, attests a fresh RSA key and has KMS decrypt
    /// to it the host's HPKE seed under `KMS_KEY_ARN` and the image's
    /// `ATTESTER_SEED` under the key that ciphertext names.
    pub async fn from_kms(nsm: &Arc<Nsm>, egress: &Egress) -> Result<Self, String> {
        let key = image_key()?;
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
        let client = kms_client(egress, &key)?;
        let decrypt = |ciphertext| KmsDecrypt {
            key: &key,
            ciphertext,
            attestation_document: &document,
            parent: &parent,
        };
        let hpke_seed = recipient.open_answer(
            "HPKE seed",
            decrypt(KmsCiphertext::HpkeSeed(&parent.ciphertext))
                .send(&client)
                .await,
        )?;
        let attester_key = recipient.open_answer(
            "attester key",
            decrypt(KmsCiphertext::AttesterSeed(&attester_seed))
                .send(&client)
                .await,
        )?;
        Ok(Self {
            hpke_seed,
            attester_key,
        })
    }

    /// The KMS endpoint both secrets are decrypted at, for the egress routes.
    pub fn kms_endpoint() -> Result<String, String> {
        Ok(image_key()?.endpoint())
    }
}

/// The key of the HPKE seed, whose region is also the attester key's.
fn image_key() -> Result<KmsKey, String> {
    KmsKey::parse(&image_setting("KMS_KEY_ARN")?)
}

/// A setting of the enclave image, which its measurements cover, without the
/// whitespace around it.
fn image_setting(name: &str) -> Result<String, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    Ok(value.trim().to_owned())
}

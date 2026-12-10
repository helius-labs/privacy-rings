//! `aws-nitro` mode: KMS releases the secrets to this enclave's attestation
//! document.

use std::sync::Arc;

use super::Secrets;
use crate::{
    egress::Egress,
    nitro::{kms_client, Image, KmsCiphertext, KmsDecrypt, Nsm, ParentConfig, RecipientKey},
};

impl Secrets {
    /// Reads the `ParentConfig`, attests a fresh RSA key and has KMS decrypt
    /// to it the host's HPKE seed under the image's `KMS_KEY_ARN` and the
    /// image's `ATTESTER_SEED` under the key that ciphertext names.
    pub async fn from_kms(nsm: &Arc<Nsm>, egress: &Egress, image: &Image) -> Result<Self, String> {
        let key = &image.kms_key;
        let parent = ParentConfig::read().await?;
        let nsm = Arc::clone(nsm);
        let (recipient, document) = tokio::task::spawn_blocking(move || {
            let recipient = RecipientKey::generate()?;
            let document = nsm.document(None, None, Some(recipient.public_key_der().to_vec()))?;
            Ok::<_, String>((recipient, document))
        })
        .await
        .map_err(|e| format!("attest the RSA key: {e}"))??;
        let client = kms_client(egress, key)?;
        let decrypt = |ciphertext| KmsDecrypt {
            key,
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
            decrypt(KmsCiphertext::AttesterSeed(&image.attester_seed))
                .send(&client)
                .await,
        )?;
        Ok(Self {
            hpke_seed,
            attester_key,
        })
    }
}

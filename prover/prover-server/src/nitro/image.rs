//! The settings an enclave image starts the server with. The image's
//! measurements cover them, so they are public and no host can change them.

use serde_json::{json, Value};

use super::{ciphertext_from_base64, KmsKey};
use crate::egress::Route;

/// Argument that makes the binary print `Image::record` and exit.
pub const IMAGE_SETTINGS: &str = "image-settings";
/// vsock port the server listens on in an enclave. The host forwards its
/// own port to it.
pub const INGRESS_PORT: u32 = 3001;

pub struct Image {
    /// KMS key of the HPKE seed. Its region is also the attester key's.
    pub kms_key: KmsKey,
    /// KMS ciphertext of the attester key.
    pub attester_seed: Vec<u8>,
    /// One per origin, in this order: the proving keys, the indexer when the
    /// image names one, KMS. The host runs its proxies for the same list.
    pub routes: Vec<Route>,
    attester_seed_base64: String,
    indexer_url: Option<String>,
    proving_concurrency: usize,
}

impl Image {
    /// From `KMS_KEY_ARN` and `ATTESTER_SEED` in the environment, which the
    /// image sets, and the settings already read from it.
    pub fn from_env(
        keys_url: &str,
        indexer_url: Option<&str>,
        proving_concurrency: usize,
    ) -> Result<Self, String> {
        Self::new(
            &setting("KMS_KEY_ARN")?,
            &setting("ATTESTER_SEED")?,
            keys_url,
            indexer_url,
            proving_concurrency,
        )
    }

    pub fn new(
        kms_key_arn: &str,
        attester_seed: &str,
        keys_url: &str,
        indexer_url: Option<&str>,
        proving_concurrency: usize,
    ) -> Result<Self, String> {
        let kms_key = KmsKey::parse(kms_key_arn.trim())?;
        let attester_seed_base64 = attester_seed.trim().to_owned();
        let attester_seed = ciphertext_from_base64("ATTESTER_SEED", &attester_seed_base64)?;
        let mut origins = vec![keys_url.to_owned()];
        origins.extend(indexer_url.map(str::to_owned));
        origins.push(kms_key.endpoint());
        Ok(Self {
            routes: Route::measured(&origins)?,
            kms_key,
            attester_seed,
            attester_seed_base64,
            indexer_url: indexer_url.map(str::to_owned),
            proving_concurrency,
        })
    }

    /// What the measurement tooling records next to an image's PCRs: it runs
    /// the image's own binary with its own environment, so the record is
    /// what the server reads. The host configures its proxies from `routes`.
    pub fn record(&self) -> Value {
        json!({
            "backend": "zopro",
            "concurrency": self.proving_concurrency,
            "kms_key_arn": self.kms_key.arn(),
            "attester_seed": self.attester_seed_base64,
            "indexer_url": self.indexer_url.as_deref().unwrap_or_default(),
            "routes": self.routes,
        })
    }
}

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

/// Listens on `INGRESS_PORT` for the host.
#[cfg(target_os = "linux")]
pub fn listen() -> Result<tokio_vsock::VsockListener, String> {
    use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};

    VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, INGRESS_PORT))
        .map_err(|e| format!("listen on vsock port {INGRESS_PORT}: {e}"))
}

#[cfg(not(target_os = "linux"))]
pub fn listen() -> Result<tokio::net::TcpListener, String> {
    Err("aws-nitro mode runs only on Linux".into())
}

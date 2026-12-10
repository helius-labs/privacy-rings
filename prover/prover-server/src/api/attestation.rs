//! `GET /attestation`: a Nitro attestation document that commits to the HPKE
//! public key and the caller's nonce.

use spr_prover_tee::{Attestation, HpkePublicKey, NONCE_SIZE};

use super::dispatch::App;
use crate::Error;

#[cfg(not(feature = "insecure-local"))]
pub use nitro::Attestor;

#[cfg(feature = "insecure-local")]
pub use local::Attestor;

#[cfg(not(feature = "insecure-local"))]
mod nitro {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    use super::*;
    use crate::nitro::Nsm;

    /// Most `attestation` requests in progress at once.
    const ATTESTATION_CONCURRENCY: usize = 4;

    pub struct Attestor {
        permits: Semaphore,
        nsm: Arc<Nsm>,
    }

    impl Attestor {
        pub fn new(nsm: Arc<Nsm>) -> Self {
            Self {
                permits: Semaphore::new(ATTESTATION_CONCURRENCY),
                nsm,
            }
        }

        /// The document carries `report_data` as its user data and no public
        /// key: that field holds at most 1024 bytes, and the report data
        /// already commits to the HPKE key.
        pub async fn attest(
            &self,
            nonce: &[u8; NONCE_SIZE],
            hpke_public_key: &HpkePublicKey,
        ) -> Result<Attestation, Error> {
            let _permit = self
                .permits
                .try_acquire()
                .map_err(|_| Error::AttestationBusy)?;
            let user_data = spr_prover_tee::report_data(nonce, hpke_public_key).to_vec();
            let nonce = nonce.to_vec();
            let nsm = Arc::clone(&self.nsm);
            let document = tokio::task::spawn_blocking(move || {
                nsm.document(Some(user_data), Some(nonce), None)
            })
            .await
            .map_err(|e| Error::AttestationUnavailable(e.to_string()))?
            .map_err(Error::AttestationUnavailable)?;
            Ok(Attestation::nitro(*hpke_public_key, document))
        }
    }
}

#[cfg(feature = "insecure-local")]
mod local {
    use super::*;

    /// `local` mode has no Nitro Secure Module and attests nothing.
    pub struct Attestor;

    impl Attestor {
        pub async fn attest(
            &self,
            _nonce: &[u8; NONCE_SIZE],
            _hpke_public_key: &HpkePublicKey,
        ) -> Result<Attestation, Error> {
            Err(Error::AttestationUnavailable(
                "local mode has no Nitro Secure Module".into(),
            ))
        }
    }
}

pub(super) async fn attestation(
    app: &App,
    query: Option<&str>,
) -> Result<spr_prover_tee::Attestation, Error> {
    let nonce = form_urlencoded::parse(query.unwrap_or("").as_bytes())
        .find(|(key, _)| key == "nonce")
        .and_then(|(_, value)| {
            let mut nonce = [0u8; NONCE_SIZE];
            hex::decode_to_slice(value.as_bytes(), &mut nonce).ok()?;
            Some(nonce)
        })
        .ok_or(Error::InvalidNonce)?;
    app.attestor.attest(&nonce, app.key_pair.public_key()).await
}

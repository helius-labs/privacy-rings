use std::fmt;

use sha2::{Digest, Sha512};

use crate::{
    platform::Anchors, Attestation, Platform, PlatformIdentity, TeeError, TeePolicy, NONCE_SIZE,
    REPORT_DOMAIN,
};

/// A prover that passed [`verify`] for one session nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedProver {
    pub platform: Platform,
    pub hpke_public_key: [u8; 32],
    /// The Nitro PCR0.
    pub image_id: Vec<u8>,
}

/// What verified evidence proves about the prover, before any policy applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedIdentity {
    pub hpke_public_key: [u8; 32],
    pub report_data: [u8; 64],
    pub platform: PlatformIdentity,
}

/// Binds the session nonce and encryption key into the attestation document.
/// The trailing 32 zero bytes are part of the v1 wire contract.
pub fn report_data(nonce: &[u8; NONCE_SIZE], hpke_public_key: &[u8; 32]) -> [u8; 64] {
    Sha512::new()
        .chain_update(REPORT_DOMAIN)
        .chain_update(nonce)
        .chain_update(hpke_public_key)
        .chain_update([0u8; 32])
        .finalize()
        .into()
}

/// Checks only what the platform vendor proves at `now_secs`, before any pin applies.
pub fn inspect(attestation: Attestation, now_secs: u64) -> Result<AttestedIdentity, TeeError> {
    Trust::at(now_secs).inspect(attestation)
}

/// Accepts the attestation only if its platform evidence, pins and report_data
/// all match `policy` and `nonce` at `now_secs`.
pub fn verify(
    attestation: Attestation,
    policy: &TeePolicy,
    nonce: &[u8; NONCE_SIZE],
    now_secs: u64,
) -> Result<AttestedProver, TeeError> {
    verify_with(attestation, policy, nonce, now_secs, &Anchors::PRODUCTION)
}

/// [`verify`] against `anchors` in place of the vendor roots.
pub fn verify_with(
    attestation: Attestation,
    policy: &TeePolicy,
    nonce: &[u8; NONCE_SIZE],
    now_secs: u64,
    anchors: &Anchors,
) -> Result<AttestedProver, TeeError> {
    Trust { now_secs, anchors }.verify(attestation, Session { policy, nonce })
}

impl fmt::Display for AttestedProver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}, image {}",
            self.platform,
            hex::encode(&self.image_id)
        )
    }
}

#[derive(Clone, Copy)]
pub(super) struct Trust<'a> {
    pub now_secs: u64,
    pub anchors: &'a Anchors,
}

pub(super) struct Session<'a> {
    pub policy: &'a TeePolicy,
    pub nonce: &'a [u8; NONCE_SIZE],
}

pub struct Claims<'a> {
    pub hpke_public_key: &'a [u8; 32],
    pub nonce: &'a [u8; NONCE_SIZE],
}

pub struct Measured<I> {
    pub identity: I,
    pub report_data: [u8; 64],
}

impl Trust<'static> {
    fn at(now_secs: u64) -> Self {
        Self {
            now_secs,
            anchors: &Anchors::PRODUCTION,
        }
    }
}

impl Trust<'_> {
    pub(super) fn inspect(self, attestation: Attestation) -> Result<AttestedIdentity, TeeError> {
        let Attestation {
            hpke_public_key,
            gpu,
            evidence,
        } = attestation;
        let platform = evidence.platform();
        if gpu.is_some() {
            return Err(TeeError::MalformedAttestation(format!(
                "{platform} hosts no GPU, gpu must be null"
            )));
        }
        let measured = evidence.inspect(self)?;
        Ok(AttestedIdentity {
            hpke_public_key,
            report_data: measured.report_data,
            platform: measured.identity,
        })
    }

    pub(super) fn verify(
        self,
        attestation: Attestation,
        session: Session<'_>,
    ) -> Result<AttestedProver, TeeError> {
        let Session { policy, nonce } = session;
        let identity = self.inspect(attestation)?;
        let platform = identity.platform.platform();
        let claims = Claims {
            hpke_public_key: &identity.hpke_public_key,
            nonce,
        };
        identity.platform.check(policy.pins(), &claims)?;
        if identity.report_data != report_data(nonce, &identity.hpke_public_key) {
            return Err(TeeError::ReportDataMismatch);
        }
        Ok(AttestedProver {
            platform,
            hpke_public_key: identity.hpke_public_key,
            image_id: identity.platform.image_id(),
        })
    }
}

impl<I> Measured<I> {
    pub(super) fn map<J>(self, wrap: impl FnOnce(I) -> J) -> Measured<J> {
        Measured {
            identity: wrap(self.identity),
            report_data: self.report_data,
        }
    }
}

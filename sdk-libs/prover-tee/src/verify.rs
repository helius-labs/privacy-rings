use std::fmt;

use sha2::{Digest, Sha512};

use crate::{
    attestation::Evidence, nitro::AWS_NITRO_ROOT_G1, Attestation, HpkePublicKey, NitroIdentity,
    TeeError, TeePolicy, NONCE_SIZE, REPORT_DOMAIN,
};

/// The root a document's `cabundle` must start at; a test may trust its own.
pub struct Anchors {
    /// DER of the root certificate.
    pub nitro: &'static [u8],
}

impl Anchors {
    pub const PRODUCTION: Self = Self {
        nitro: AWS_NITRO_ROOT_G1,
    };
}

/// A prover that passed [`verify`] for one session nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedProver {
    pub hpke_public_key: HpkePublicKey,
    /// The enclave image's PCR0.
    pub image_id: Vec<u8>,
}

/// What verified evidence proves about the prover, before any policy applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedIdentity {
    pub hpke_public_key: HpkePublicKey,
    pub report_data: [u8; 64],
    pub identity: NitroIdentity,
}

/// Binds the session nonce and the encryption key into the evidence. The last
/// 32 bytes stand for a GPU, which a Nitro enclave does not have.
pub fn report_data(nonce: &[u8; NONCE_SIZE], hpke_public_key: &HpkePublicKey) -> [u8; 64] {
    Sha512::new()
        .chain_update(REPORT_DOMAIN)
        .chain_update(nonce)
        .chain_update(hpke_public_key)
        .chain_update([0u8; 32])
        .finalize()
        .into()
}

/// Checks only what AWS proves at `now_secs`, before any pin applies.
pub fn inspect(attestation: &Attestation, now_secs: u64) -> Result<AttestedIdentity, TeeError> {
    inspect_with(attestation, now_secs, &Anchors::PRODUCTION)
}

/// Accepts the attestation only if its document, pins and report data all
/// match `policy` and `nonce` at `now_secs`.
pub fn verify(
    attestation: &Attestation,
    policy: &TeePolicy,
    nonce: &[u8; NONCE_SIZE],
    now_secs: u64,
) -> Result<AttestedProver, TeeError> {
    verify_with(attestation, policy, nonce, now_secs, &Anchors::PRODUCTION)
}

/// [`verify`] against `anchors` in place of the AWS root.
pub fn verify_with(
    attestation: &Attestation,
    policy: &TeePolicy,
    nonce: &[u8; NONCE_SIZE],
    now_secs: u64,
    anchors: &Anchors,
) -> Result<AttestedProver, TeeError> {
    let attested = inspect_with(attestation, now_secs, anchors)?;
    attested
        .identity
        .check(policy, nonce, &attested.hpke_public_key)?;
    if attested.report_data != report_data(nonce, &attested.hpke_public_key) {
        return Err(TeeError::ReportDataMismatch);
    }
    Ok(AttestedProver {
        hpke_public_key: attested.hpke_public_key,
        image_id: attested.identity.measurement.pcr0.to_vec(),
    })
}

/// [`inspect`] against `anchors` in place of the AWS root.
pub fn inspect_with(
    attestation: &Attestation,
    now_secs: u64,
    anchors: &Anchors,
) -> Result<AttestedIdentity, TeeError> {
    if attestation.gpu.is_some() {
        return Err(TeeError::MalformedAttestation(
            "aws-nitro hosts no GPU, gpu must be null".into(),
        ));
    }
    let Evidence::Nitro(evidence) = &attestation.evidence;
    let (identity, report_data) = evidence.inspect(anchors.nitro, now_secs)?;
    Ok(AttestedIdentity {
        hpke_public_key: attestation.hpke_public_key,
        report_data,
        identity,
    })
}

impl fmt::Display for AttestedProver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "aws-nitro, image {}", hex::encode(&self.image_id))
    }
}

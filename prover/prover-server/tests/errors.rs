//! The error codes, statuses and `Retry-After` values against the two error
//! tables of `docs/prover-server.md`, so neither drifts from the other.

use std::{collections::BTreeMap, time::Duration};

use spr_prover_server::Error;

/// One value of every variant.
fn every_error() -> Vec<Error> {
    let s = || "x".to_owned();
    vec![
        Error::Unauthorized,
        Error::NotFound(s()),
        Error::TeeRequired,
        Error::TeeVersionUnsupported,
        Error::TeeEncMissing,
        Error::TeeEncMalformed,
        Error::TeeCiphertextMissing,
        Error::TeeCiphertextMalformed,
        Error::TeeBodyTooLarge,
        Error::TeeDecryptionFailed,
        Error::InvalidNonce,
        Error::AttestationBusy,
        Error::AttestationUnavailable(s()),
        Error::UnknownProvingKey(s()),
        Error::ProvingKeyNotServed(s()),
        Error::ProvingKeyMismatch(s()),
        Error::ProvingKeyUnavailable(s()),
        Error::AttesterSigningFailed,
        Error::MalformedBody(s()),
        Error::CircuitUnsatisfied(0),
        Error::ProofVerificationFailed(s()),
        Error::ProverBusy,
        Error::IndexerUnconfigured,
        Error::IndexerNotReady,
        Error::IndexerUnavailable(s()),
        Error::IndexerProofInvalid(s()),
        Error::ProofTimeout,
        Error::JobNotFound,
        Error::ResponseEncryptionFailed,
    ]
}

/// Codes the server answers that the specification does not list.
const NOT_IN_SPEC: [&str; 3] = [
    "not_found",
    "indexer_unconfigured",
    "response_encryption_failed",
];

/// `| <status> | \`<code>\` | <cause> |` rows of the specification.
fn spec_rows() -> BTreeMap<String, u16> {
    include_str!("../../../docs/prover-server.md")
        .lines()
        .filter_map(|line| {
            let mut cells = line.split('|').map(str::trim).skip(1);
            let status = cells.next()?.parse::<u16>().ok()?;
            let code = cells.next()?.strip_prefix('`')?.strip_suffix('`')?;
            Some((code.to_owned(), status))
        })
        .collect()
}

#[test]
fn every_code_and_status_matches_the_specification() {
    let implemented: BTreeMap<String, u16> = every_error()
        .iter()
        .filter(|error| !NOT_IN_SPEC.contains(&error.code()))
        .map(|error| (error.code().to_owned(), error.status().as_u16()))
        .collect();
    assert_eq!(implemented, spec_rows());
}

#[test]
fn every_variant_has_its_own_code() {
    let errors = every_error();
    let codes: std::collections::BTreeSet<&str> = errors.iter().map(Error::code).collect();
    assert_eq!(codes.len(), errors.len());
}

#[test]
fn busy_and_not_ready_errors_carry_retry_after() {
    let retry: Vec<(&str, Duration)> = every_error()
        .iter()
        .filter_map(|error| Some((error.code(), error.retry_after()?)))
        .collect();
    assert_eq!(
        retry,
        [
            ("attestation_busy", Duration::from_secs(1)),
            ("prover_busy", Duration::from_secs(1)),
            ("indexer_not_ready", Duration::from_secs(5)),
        ]
    );
}

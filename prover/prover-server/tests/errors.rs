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
        Error::RequestTimeout,
        Error::InvalidNonce,
        Error::AttestationBusy,
        Error::AttestationUnavailable(s()),
        Error::UnknownProvingKey(s()),
        Error::ProvingKeyNotServed(s()),
        Error::ProvingKeyMismatch(s()),
        Error::ProvingKeyUnavailable(s()),
        Error::ProvingKeyLoading(s()),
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

/// The position of `error` in `every_error`. Exhaustive, so a new variant
/// does not compile until it has a position, and then fails
/// `every_variant_is_listed` until `every_error` lists it.
fn position(error: &Error) -> usize {
    match error {
        Error::Unauthorized => 0,
        Error::NotFound(_) => 1,
        Error::TeeRequired => 2,
        Error::TeeVersionUnsupported => 3,
        Error::TeeEncMissing => 4,
        Error::TeeEncMalformed => 5,
        Error::TeeCiphertextMissing => 6,
        Error::TeeCiphertextMalformed => 7,
        Error::TeeBodyTooLarge => 8,
        Error::TeeDecryptionFailed => 9,
        Error::RequestTimeout => 10,
        Error::InvalidNonce => 11,
        Error::AttestationBusy => 12,
        Error::AttestationUnavailable(_) => 13,
        Error::UnknownProvingKey(_) => 14,
        Error::ProvingKeyNotServed(_) => 15,
        Error::ProvingKeyMismatch(_) => 16,
        Error::ProvingKeyUnavailable(_) => 17,
        Error::ProvingKeyLoading(_) => 18,
        Error::AttesterSigningFailed => 19,
        Error::MalformedBody(_) => 20,
        Error::CircuitUnsatisfied(_) => 21,
        Error::ProofVerificationFailed(_) => 22,
        Error::ProverBusy => 23,
        Error::IndexerUnconfigured => 24,
        Error::IndexerNotReady => 25,
        Error::IndexerUnavailable(_) => 26,
        Error::IndexerProofInvalid(_) => 27,
        Error::ProofTimeout => 28,
        Error::JobNotFound => 29,
        Error::ResponseEncryptionFailed => 30,
    }
}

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
fn every_variant_is_listed() {
    let positions: Vec<usize> = every_error().iter().map(position).collect();
    let expected: Vec<usize> = (0..positions.len()).collect();
    assert_eq!(positions, expected);
}

#[test]
fn every_code_and_status_matches_the_specification() {
    let implemented: BTreeMap<String, u16> = every_error()
        .iter()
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
            ("proving_key_unavailable", Duration::from_secs(30)),
            ("proving_key_loading", Duration::from_secs(5)),
            ("prover_busy", Duration::from_secs(1)),
            ("indexer_not_ready", Duration::from_secs(5)),
        ]
    );
}

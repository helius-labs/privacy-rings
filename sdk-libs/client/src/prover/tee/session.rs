use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use http::StatusCode;
use rand_core::{OsRng, TryRngCore};

use super::{
    Anchors, AttestedProver, EncryptedRequest, PolicySigners, SignedPolicyFile, SignedTeePolicy,
    TeeError, TeePolicy, VerifiedPolicy, WireVersion, MAX_ATTESTATION_BYTES, NONCE_SIZE,
};
use crate::error::ClientError;

type AttestResult = Result<AttestedProver, ClientError>;

const DECRYPTION_FAILED: &str = "tee_decryption_failed";
/// The refusal of a signed policy file that its URL does not serve.
const NOT_PUBLISHED: &str = "not published";

/// Attestation state one prover client shares across its requests.
pub(crate) struct TeeSession {
    policy: Policy,
    anchors: Anchors,
    // An attestation counts only under the policy that accepted it.
    attested: Mutex<Option<(AttestedProver, Instant, Arc<TeePolicy>)>>,
    // The server answers only a few attestations at once.
    attesting: Flight<Arc<TeePolicy>>,
}

enum Policy {
    #[cfg(any(test, feature = "fixed-tee-policy"))]
    Fixed(Arc<TeePolicy>),
    /// The files of a signed policy, the preferred wire version first.
    Signed(Vec<Downloaded>),
}

/// One signed policy file and what its downloads found.
struct Downloaded {
    url: String,
    signers: PolicySigners,
    /// The one wire version taken, any when `None`.
    wire: Option<WireVersion>,
    current: Mutex<Option<Current>>,
    downloading: Flight<()>,
}

/// Runs one at a time. A call that waited on a run that failed under the same
/// `K` takes that failure instead of running again.
struct Flight<K> {
    running: tokio::sync::Mutex<()>,
    // Bumped per finished run.
    last: Mutex<(u64, Option<(SharedFailure, K)>)>,
}

/// The accepted file's policy, release version and payload, freshness issue
/// time, and the earlier of its two expiries.
struct Current {
    policy: Arc<TeePolicy>,
    version: u64,
    payload: Vec<u8>,
    issued_at: u64,
    expires_at: u64,
    checked: Instant,
}

#[derive(Clone)]
enum SharedFailure {
    Tee(TeeError),
    Other(String),
}

impl From<&ClientError> for SharedFailure {
    fn from(error: &ClientError) -> Self {
        match error {
            ClientError::Tee(error) => Self::Tee(error.clone()),
            error => Self::Other(error.to_string()),
        }
    }
}

impl From<SharedFailure> for ClientError {
    fn from(failure: SharedFailure) -> Self {
        match failure {
            SharedFailure::Tee(error) => ClientError::Tee(error),
            SharedFailure::Other(message) => ClientError::ProverServer(message),
        }
    }
}

impl<K> Flight<K> {
    fn new() -> Self {
        Self {
            running: tokio::sync::Mutex::new(()),
            last: Mutex::new((0, None)),
        }
    }

    fn round(&self) -> u64 {
        lock(&self.last).0
    }

    /// The failure of a run that finished since `round` under a `K` that `same` accepts.
    fn failed_since(&self, round: u64, same: impl FnOnce(&K) -> bool) -> Option<ClientError> {
        let last = lock(&self.last);
        let (failure, under) = last.1.as_ref().filter(|_| last.0 != round)?;
        same(under).then(|| failure.clone().into())
    }

    fn settle<T>(&self, result: &Result<T, ClientError>, under: K) {
        let mut last = lock(&self.last);
        last.0 += 1;
        last.1 = result
            .as_ref()
            .err()
            .map(|error| (SharedFailure::from(error), under));
    }
}

impl TeeSession {
    #[cfg(any(test, feature = "fixed-tee-policy"))]
    pub fn new(policy: TeePolicy) -> Self {
        Self::with_policy(Policy::Fixed(Arc::new(policy)))
    }

    pub fn signed(source: SignedTeePolicy) -> Self {
        let SignedTeePolicy {
            urls,
            signers,
            wire,
        } = source;
        let files = urls
            .into_iter()
            .filter(|entry| wire.is_none() || entry.wire.is_none() || entry.wire == wire)
            .map(|entry| Downloaded {
                url: entry.url,
                signers: signers.clone(),
                wire,
                current: Mutex::new(None),
                downloading: Flight::new(),
            });
        Self::with_policy(Policy::Signed(files.collect()))
    }

    fn with_policy(policy: Policy) -> Self {
        Self {
            policy,
            anchors: Anchors::PRODUCTION,
            attested: Mutex::new(None),
            attesting: Flight::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn trusting(self, anchors: Anchors) -> Self {
        Self { anchors, ..self }
    }

    /// The policy in force, downloaded again with `fetch` once stale. A
    /// signed policy is then read from its first file that is published. A
    /// file that fails any other way ends the search, so an outage of the
    /// preferred file moves no client to another wire version; a policy that
    /// was already accepted stays in force until it expires.
    pub async fn policy<F: Future<Output = Result<(StatusCode, Vec<u8>), ClientError>>>(
        &self,
        fetch: impl Fn(String) -> F,
    ) -> Result<Arc<TeePolicy>, ClientError> {
        match &self.policy {
            #[cfg(any(test, feature = "fixed-tee-policy"))]
            Policy::Fixed(policy) => Ok(Arc::clone(policy)),
            Policy::Signed(files) => Self::signed_policy(files, fetch).await,
        }
    }

    #[cfg(test)]
    pub fn fresh_policy(&self) -> Option<Arc<TeePolicy>> {
        match &self.policy {
            Policy::Fixed(policy) => Some(Arc::clone(policy)),
            Policy::Signed(files) => files.iter().find_map(Downloaded::fresh),
        }
    }

    /// The policy of the first of `files` that is published; see [`Self::policy`].
    async fn signed_policy<F: Future<Output = Result<(StatusCode, Vec<u8>), ClientError>>>(
        files: &[Downloaded],
        fetch: impl Fn(String) -> F,
    ) -> Result<Arc<TeePolicy>, ClientError> {
        if let Some(policy) = files.iter().find_map(Downloaded::fresh) {
            return Ok(policy);
        }
        let mut found = Err(TeeError::SignedPolicy(NOT_PUBLISHED).into());
        for file in files {
            found = file.policy(&fetch).await;
            if found.is_ok() {
                // One file is in force: the policy of another answers no
                // later failure of this one.
                files
                    .iter()
                    .filter(|other| !std::ptr::eq(*other, file))
                    .for_each(Downloaded::forget);
            }
            if !matches!(
                found,
                Err(ClientError::Tee(TeeError::SignedPolicy(NOT_PUBLISHED)))
            ) {
                break;
            }
        }
        found.or_else(|error| {
            let now = now_secs()?;
            files.iter().find_map(|file| file.kept(now)).ok_or(error)
        })
    }

    /// Runs `attest` while no other attestation of this session runs.
    pub async fn attest_exclusive<F: Future<Output = AttestResult>>(
        &self,
        policy: &Arc<TeePolicy>,
        attest: impl FnOnce() -> F,
    ) -> AttestResult {
        let _running = self.attesting.running.lock().await;
        let result = attest().await;
        self.attesting.settle(&result, Arc::clone(policy));
        result
    }

    /// The cached prover, else the outcome of the attestation this call waited on, else `attest`.
    pub async fn attested_or_attest<F: Future<Output = AttestResult>>(
        &self,
        policy: &Arc<TeePolicy>,
        attest: impl FnOnce() -> F,
    ) -> AttestResult {
        if let Some(prover) = self.attested(policy) {
            return Ok(prover);
        }
        let round = self.attesting.round();
        let _running = self.attesting.running.lock().await;
        if let Some(prover) = self.attested(policy) {
            return Ok(prover);
        }
        if let Some(error) = self
            .attesting
            .failed_since(round, |under| Arc::ptr_eq(under, policy))
        {
            return Err(error);
        }
        let result = attest().await;
        self.attesting.settle(&result, Arc::clone(policy));
        result
    }

    /// The prover of the last attestation `policy` accepted, still inside its max age.
    pub fn attested(&self, policy: &Arc<TeePolicy>) -> Option<AttestedProver> {
        let attested = lock(&self.attested);
        attested
            .as_ref()
            .filter(|(_, at, accepted)| {
                Arc::ptr_eq(accepted, policy) && at.elapsed() < policy.max_age()
            })
            .map(|(prover, _, _)| prover.clone())
    }

    pub fn nonce() -> Result<[u8; NONCE_SIZE], ClientError> {
        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| {
            ClientError::Prover("no OS randomness for the attestation nonce".into())
        })?;
        Ok(nonce)
    }

    pub fn check_attestation_len(len: usize) -> Result<(), ClientError> {
        if len > MAX_ATTESTATION_BYTES {
            return Err(TeeError::MalformedAttestation(format!(
                "attestation exceeds {MAX_ATTESTATION_BYTES} bytes"
            ))
            .into());
        }
        Ok(())
    }

    /// Verifies the attestation answer for `nonce` against `policy` and caches the prover.
    pub fn accept(
        &self,
        policy: &Arc<TeePolicy>,
        nonce: &[u8; NONCE_SIZE],
        status: StatusCode,
        body: &[u8],
    ) -> AttestResult {
        if !status.is_success() {
            return Err(ClientError::ProverServer(format!(
                "attestation failed with status {status}: {}",
                String::from_utf8_lossy(body)
            )));
        }
        let prover = policy.verify(body, nonce, now_secs()?, &self.anchors)?;
        *lock(&self.attested) = Some((prover.clone(), Instant::now(), Arc::clone(policy)));
        Ok(prover)
    }

    /// The prover holds another key than the call was encrypted to, and read nothing.
    pub fn lost_key(status: StatusCode, body: &[u8]) -> bool {
        #[derive(serde::Deserialize)]
        struct Failure {
            code: String,
        }
        status == StatusCode::BAD_REQUEST
            && serde_json::from_slice::<Failure>(body)
                .is_ok_and(|failure| failure.code == DECRYPTION_FAILED)
    }

    /// Uncaches `lost` unless another attestation already replaced it, and reads
    /// a signed policy again before the next attestation: a prover that lost the
    /// key has likely changed release, which the policy may already approve.
    pub fn forget(&self, lost: &AttestedProver) {
        let mut attested = lock(&self.attested);
        if attested
            .as_ref()
            .is_some_and(|(prover, _, _)| prover.hpke_public_key() == lost.hpke_public_key())
        {
            *attested = None;
        }
        match &self.policy {
            #[cfg(any(test, feature = "fixed-tee-policy"))]
            Policy::Fixed(_) => {}
            Policy::Signed(files) => files.iter().for_each(Downloaded::stale),
        }
    }

    /// Refuses an unencrypted success and passes an unencrypted failure through
    /// unauthenticated, so retries and shedding still work.
    pub fn decrypt(
        encrypted: &EncryptedRequest,
        status: StatusCode,
        is_encrypted: bool,
        body: &[u8],
    ) -> Result<(StatusCode, String), ClientError> {
        if !is_encrypted {
            if status.is_success() {
                return Err(TeeError::UnencryptedResponse {
                    status: status.as_u16(),
                }
                .into());
            }
            return Ok((status, String::from_utf8_lossy(body).into_owned()));
        }
        let (inner, body) = encrypted.decrypt(body)?;
        let inner = StatusCode::from_u16(inner)
            .map_err(|_| TeeError::Encryption("bad encrypted status"))?;
        let text = String::from_utf8(body)
            .map_err(|_| TeeError::Encryption("encrypted body is not UTF-8"))?;
        Ok((inner, text))
    }
}

impl Downloaded {
    /// A failed download keeps the accepted policy until it expires.
    async fn policy<F: Future<Output = Result<(StatusCode, Vec<u8>), ClientError>>>(
        &self,
        fetch: impl FnOnce(String) -> F,
    ) -> Result<Arc<TeePolicy>, ClientError> {
        if let Some(policy) = self.fresh() {
            return Ok(policy);
        }
        let round = self.downloading.round();
        let _running = self.downloading.running.lock().await;
        if let Some(policy) = self.fresh() {
            return Ok(policy);
        }
        if let Some(error) = self.downloading.failed_since(round, |()| true) {
            return Err(error);
        }
        let downloaded = fetch(self.url.clone()).await;
        let now = now_secs()?;
        let downloaded = downloaded.and_then(|answer| self.verified(answer, now));
        let result = match downloaded {
            Ok(next) => {
                let policy = Arc::clone(&next.policy);
                *lock(&self.current) = Some(next);
                Ok(policy)
            }
            Err(error) => self.kept(now).ok_or(error),
        };
        self.downloading.settle(&result, ());
        result
    }

    /// The accepted policy while it has not expired at `now`, checked as of now.
    fn kept(&self, now: u64) -> Option<Arc<TeePolicy>> {
        let mut current = lock(&self.current);
        let kept = current.as_mut().filter(|kept| now < kept.expires_at)?;
        kept.checked = Instant::now();
        Some(Arc::clone(&kept.policy))
    }

    fn fresh(&self) -> Option<Arc<TeePolicy>> {
        lock(&self.current)
            .as_ref()
            .filter(|current| {
                current.checked.elapsed() < current.policy.max_age()
                    && now_secs().is_ok_and(|now| now < current.expires_at)
            })
            .map(|current| Arc::clone(&current.policy))
    }

    fn forget(&self) {
        *lock(&self.current) = None;
    }

    /// Ages the policy in force past its freshness, so the next call downloads again.
    fn stale(&self) {
        if let Some(current) = lock(&self.current).as_mut() {
            let max_age = current.policy.max_age();
            current.checked = Instant::now()
                .checked_sub(max_age)
                .unwrap_or_else(Instant::now);
        }
    }

    /// Refuses an older release version, another release payload under the same
    /// version, or an older freshness part for the same release.
    fn verified(
        &self,
        (status, body): (StatusCode, Vec<u8>),
        now: u64,
    ) -> Result<Current, ClientError> {
        // A CDN in front of a private bucket answers 403 for a file that does
        // not exist.
        if matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) {
            return Err(TeeError::SignedPolicy(NOT_PUBLISHED).into());
        }
        if !status.is_success() {
            return Err(TeeError::SignedPolicy("unavailable").into());
        }
        let verified = SignedPolicyFile::verify(&body, &self.signers, now)?;
        if self
            .wire
            .is_some_and(|wire| wire.as_str() != verified.release.policy.version())
        {
            return Err(TeeError::SignedPolicy(NOT_PUBLISHED).into());
        }
        let expires_at = verified.expires_at();
        let VerifiedPolicy {
            release,
            release_payload: payload,
            freshness,
        } = verified;
        let current = lock(&self.current);
        let previous = current.as_ref();
        let same = previous.filter(|previous| previous.payload == payload);
        if previous.is_some_and(|previous| {
            release.version < previous.version
                || (release.version == previous.version && payload != previous.payload)
        }) || same.is_some_and(|previous| freshness.issued_at < previous.issued_at)
        {
            return Err(TeeError::SignedPolicy("rollback").into());
        }
        let policy = same.map_or_else(
            || Arc::new(release.policy),
            |previous| Arc::clone(&previous.policy),
        );
        Ok(Current {
            policy,
            version: release.version,
            payload,
            issued_at: freshness.issued_at,
            expires_at,
            checked: Instant::now(),
        })
    }
}

fn now_secs() -> Result<u64, ClientError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ClientError::Prover("system clock is before 1970".into()))?
        .as_secs())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        thread,
        time::Duration,
    };

    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};

    use super::*;
    use crate::prover::tee::{v2, FreshnessSigners, NitroFixture, ReleasePayload};

    /// The prover an attestation of the key `[byte; _]` gives.
    fn prover(byte: u8) -> AttestedProver {
        AttestedProver::V2(Box::new(v2::AttestedProver {
            hpke_public_key: [byte; v2::HPKE_PUBLIC_KEY_LEN],
            image_id: vec![0; 48],
        }))
    }

    fn fixture_policy() -> TeePolicy {
        NitroFixture::default().policy().clone().into()
    }

    fn session() -> (TeeSession, Arc<TeePolicy>) {
        let session = TeeSession::new(fixture_policy());
        let policy = session.fresh_policy().unwrap();
        (session, policy)
    }

    /// Stands in for `accept`, caching the prover the way a verified attestation does.
    fn attest(
        session: &TeeSession,
        policy: &Arc<TeePolicy>,
        attestations: &AtomicUsize,
    ) -> AttestResult {
        attestations.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(50));
        let prover = prover(7);
        *session.attested.lock().unwrap() =
            Some((prover.clone(), Instant::now(), Arc::clone(policy)));
        Ok(prover)
    }

    #[tokio::test]
    async fn concurrent_calls_share_one_attestation() {
        let (session, policy) = session();
        let attestations = AtomicUsize::new(0);
        let call = || {
            session.attested_or_attest(&policy, || async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                attest(&session, &policy, &attestations)
            })
        };
        let keys = futures::future::join_all((0..4).map(|_| call())).await;
        assert_eq!(attestations.load(Ordering::SeqCst), 1);
        assert!(keys.into_iter().all(|key| key.unwrap() == prover(7)));
    }

    #[test]
    fn a_lost_key_is_forgotten_only_while_still_cached() {
        let (session, policy) = session();
        attest(&session, &policy, &AtomicUsize::new(0)).unwrap();
        session.forget(&prover(8));
        assert_eq!(session.attested(&policy), Some(prover(7)));
        session.forget(&prover(7));
        assert_eq!(session.attested(&policy), None);
    }

    #[tokio::test]
    async fn calls_waiting_on_a_failed_attestation_share_its_failure() {
        let (session, policy) = session();
        let attestations = AtomicUsize::new(0);
        let call = || {
            session.attested_or_attest(&policy, || async {
                attestations.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                Err(TeeError::ReportDataMismatch.into())
            })
        };
        let results = futures::future::join_all((0..4).map(|_| call())).await;
        assert_eq!(attestations.load(Ordering::SeqCst), 1);
        assert!(results
            .iter()
            .all(|result| matches!(result, Err(ClientError::Tee(TeeError::ReportDataMismatch)))));
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Any two of the keys of seeds 1, 2 and 3.
    fn signers() -> PolicySigners {
        let keys = [1, 2, 3]
            .map(|seed| key(seed).verifying_key().to_bytes())
            .to_vec();
        PolicySigners::new("fixture", keys, 2).unwrap()
    }

    /// Released by [`signers`], kept fresh by the key of seed 5.
    fn signed() -> TeeSession {
        TeeSession::signed(SignedTeePolicy::new(V1_URL, signers()).unwrap())
    }

    fn file(version: u64, max_age_secs: u64) -> Vec<u8> {
        signed_file(version, max_age_secs, &[1, 2])
    }

    fn signed_file(version: u64, max_age_secs: u64, seeds: &[u8]) -> Vec<u8> {
        fresh_file(version, max_age_secs, seeds, 1_000)
    }

    fn fresh_file(version: u64, max_age_secs: u64, seeds: &[u8], issued_at: u64) -> Vec<u8> {
        policy_file(fixture_policy(), version, max_age_secs, seeds, issued_at)
    }

    /// `policy` as `version`, released by the keys of `seeds` and kept fresh
    /// from `issued_at` by the key of seed 5, which the release names.
    fn policy_file(
        policy: TeePolicy,
        version: u64,
        max_age_secs: u64,
        seeds: &[u8],
        issued_at: u64,
    ) -> Vec<u8> {
        let mut policy: Value = serde_json::to_value(policy).unwrap();
        policy["max_age_secs"] = max_age_secs.into();
        let release: ReleasePayload = serde_json::from_value(json!({
            "network": "fixture",
            "version": version,
            "expires_at": 4_000_000_000u64,
            "freshness": FreshnessSigners::of(&[key(5)], 3_000_000_000),
            "policy": policy,
        }))
        .unwrap();
        let release_keys: Vec<_> = seeds.iter().map(|&seed| key(seed)).collect();
        let file = SignedPolicyFile::sign(
            &release,
            &release_keys,
            (issued_at, 3_000_000_000 + issued_at),
            &[key(5)],
        )
        .unwrap();
        serde_json::to_vec(&file).unwrap()
    }

    fn files_of(session: &TeeSession) -> &[Downloaded] {
        match &session.policy {
            Policy::Signed(files) => files,
            Policy::Fixed(_) => &[],
        }
    }

    fn file_of(session: &TeeSession) -> &Downloaded {
        &files_of(session)[0]
    }

    /// Downloads again whatever policy is in force.
    async fn download(
        session: &TeeSession,
        status: u16,
        body: Vec<u8>,
    ) -> Result<Arc<TeePolicy>, ClientError> {
        files_of(session).iter().for_each(Downloaded::stale);
        session
            .policy(|_url| {
                let body = body.clone();
                async move { Ok((StatusCode::from_u16(status).unwrap(), body)) }
            })
            .await
    }

    #[tokio::test]
    async fn a_signed_policy_is_downloaded_again_only_once_stale() {
        let session = signed();
        let first = download(&session, 200, file(2, 600)).await.unwrap();
        let downloads = AtomicUsize::new(0);
        let again = session
            .policy(|_url| async {
                downloads.fetch_add(1, Ordering::SeqCst);
                Ok((StatusCode::OK, file(3, 600)))
            })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(downloads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_attestation_stands_only_under_the_policy_that_accepted_it() {
        let session = signed();
        let v2 = download(&session, 200, file(2, 600)).await.unwrap();
        attest(&session, &v2, &AtomicUsize::new(0)).unwrap();
        let same = download(&session, 200, file(2, 600)).await.unwrap();
        assert!(Arc::ptr_eq(&v2, &same));
        assert_eq!(session.attested(&same), Some(prover(7)));
        let v3 = download(&session, 200, file(3, 600)).await.unwrap();
        assert_eq!(session.attested(&v3), None);
    }

    #[tokio::test]
    async fn a_lost_key_reads_the_signed_policy_again() {
        let session = signed();
        let v2 = download(&session, 200, file(2, 600)).await.unwrap();
        assert!(session.fresh_policy().is_some());
        session.forget(&prover(9));
        assert!(session.fresh_policy().is_none());
        let v3 = session
            .policy(|_url| async { Ok((StatusCode::OK, file(3, 600))) })
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&v2, &v3));
    }

    #[tokio::test]
    async fn a_refused_download_keeps_the_policy_in_force() {
        let session = signed();
        let v3 = download(&session, 200, file(3, 600)).await.unwrap();
        for (status, body) in [
            (503, Vec::new()),
            (200, b"{}".to_vec()),
            (200, file(2, 600)),
            (200, file(3, 601)),
        ] {
            let kept = download(&session, status, body).await.unwrap();
            assert!(Arc::ptr_eq(&v3, &kept));
        }
        let signed = file_of(&session);
        for older in [file(2, 600), file(3, 601)] {
            assert!(matches!(
                signed.verified((StatusCode::OK, older), 0),
                Err(ClientError::Tee(TeeError::SignedPolicy("rollback")))
            ));
        }
    }

    #[tokio::test]
    async fn a_newer_freshness_keeps_the_policy_and_its_attestation() {
        let session = signed();
        let v2 = download(&session, 200, fresh_file(2, 600, &[1, 2], 1_000))
            .await
            .unwrap();
        attest(&session, &v2, &AtomicUsize::new(0)).unwrap();
        let renewed = download(&session, 200, fresh_file(2, 600, &[1, 3], 2_000))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&v2, &renewed));
        assert_eq!(session.attested(&renewed), Some(prover(7)));
        let signed = file_of(&session);
        let current = lock(&signed.current);
        let current = current.as_ref().unwrap();
        assert_eq!(
            (current.issued_at, current.expires_at),
            (2_000, 3_000_002_000)
        );
    }

    #[tokio::test]
    async fn an_older_freshness_of_the_same_release_is_a_rollback() {
        let session = signed();
        let v2 = download(&session, 200, fresh_file(2, 600, &[1, 2], 2_000))
            .await
            .unwrap();
        let older = fresh_file(2, 600, &[1, 2], 1_000);
        let kept = download(&session, 200, older.clone()).await.unwrap();
        assert!(Arc::ptr_eq(&v2, &kept));
        let signed = file_of(&session);
        assert!(matches!(
            signed.verified((StatusCode::OK, older), 0),
            Err(ClientError::Tee(TeeError::SignedPolicy("rollback")))
        ));
        let v3 = download(&session, 200, fresh_file(3, 600, &[1, 2], 1_500))
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&v2, &v3));
    }

    #[tokio::test]
    async fn calls_waiting_on_a_failed_download_share_its_failure() {
        let session = signed();
        let downloads = AtomicUsize::new(0);
        let call = || {
            session.policy(|_url| async {
                downloads.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok((StatusCode::SERVICE_UNAVAILABLE, Vec::new()))
            })
        };
        let results = futures::future::join_all((0..4).map(|_| call())).await;
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        assert!(results.iter().all(|result| matches!(
            result,
            Err(ClientError::Tee(TeeError::SignedPolicy("unavailable")))
        )));
    }

    const V2_URL: &str = "https://policy.example/v2/p.json";
    const V1_URL: &str = "https://policy.example/p.json";

    /// As [`signed`], reading the `v2` file and, where that is not published,
    /// the `v1` file.
    fn signed_per_version() -> TeeSession {
        let source = SignedTeePolicy::new(V2_URL, signers()).unwrap();
        TeeSession::signed(source.with_fallback(V1_URL).unwrap())
    }

    fn v1_file(version: u64) -> Vec<u8> {
        let policy = NitroFixture::default().v1_policy().into();
        policy_file(policy, version, 600, &[1, 2], 1_000)
    }

    /// Downloads again with the `v2` file answering `v2` and the `v1` file
    /// served, and tells which files were asked.
    async fn download_per_version(
        session: &TeeSession,
        v2: (u16, Vec<u8>),
    ) -> (Result<Arc<TeePolicy>, ClientError>, Vec<String>) {
        files_of(session).iter().for_each(Downloaded::stale);
        let asked = Mutex::new(Vec::new());
        let policy = session
            .policy(|url| {
                let (status, body) = if url == V2_URL {
                    v2.clone()
                } else {
                    (200, v1_file(5))
                };
                lock(&asked).push(url);
                async move { Ok((StatusCode::from_u16(status).unwrap(), body)) }
            })
            .await;
        (policy, asked.into_inner().unwrap())
    }

    #[tokio::test]
    async fn a_file_that_is_not_published_gives_way_to_the_next() {
        for missing in [403, 404] {
            let session = signed_per_version();
            let (policy, asked) = download_per_version(&session, (missing, Vec::new())).await;
            assert_eq!(policy.unwrap().version(), "v1");
            assert_eq!(asked, [V2_URL, V1_URL]);
        }
    }

    #[tokio::test]
    async fn a_policy_of_one_wire_version_takes_the_file_of_no_other() {
        let only = |wire| {
            let source = SignedTeePolicy::new(V2_URL, signers()).unwrap();
            TeeSession::signed(source.with_fallback(V1_URL).unwrap().only(wire))
        };
        let published = || (200, file(2, 600));
        let missing = || (404, Vec::new());

        let (policy, asked) = download_per_version(&only(WireVersion::V2), published()).await;
        assert_eq!(policy.unwrap().version(), "v2");
        assert_eq!(asked, [V2_URL]);

        let (policy, asked) = download_per_version(&only(WireVersion::V1), published()).await;
        assert_eq!(policy.unwrap().version(), "v1");
        assert_eq!(asked, [V2_URL, V1_URL]);

        let (policy, asked) = download_per_version(&only(WireVersion::V2), missing()).await;
        assert!(matches!(
            policy,
            Err(ClientError::Tee(TeeError::SignedPolicy(NOT_PUBLISHED)))
        ));
        assert_eq!(asked, [V2_URL, V1_URL]);
    }

    #[tokio::test]
    async fn a_pinned_wire_version_skips_unrelated_urls_even_during_outage() {
        use super::super::PolicyUrl;

        let pinned = |wire| {
            let source = SignedTeePolicy {
                urls: vec![
                    PolicyUrl {
                        url: V2_URL.into(),
                        wire: Some(WireVersion::V2),
                    },
                    PolicyUrl {
                        url: V1_URL.into(),
                        wire: Some(WireVersion::V1),
                    },
                ],
                signers: signers(),
                wire: None,
            };
            TeeSession::signed(source.only(wire))
        };

        // A V2 outage (HTTP 503) must not affect a V1-pinned client.
        let (policy, asked) =
            download_per_version(&pinned(WireVersion::V1), (503, Vec::new())).await;
        assert_eq!(policy.unwrap().version(), "v1");
        assert_eq!(asked, [V1_URL]);

        // A V2-pinned client skips the V1 URL even when V2 is not published.
        let (policy, asked) =
            download_per_version(&pinned(WireVersion::V2), (404, Vec::new())).await;
        assert!(matches!(
            policy,
            Err(ClientError::Tee(TeeError::SignedPolicy(NOT_PUBLISHED)))
        ));
        assert_eq!(asked, [V2_URL]);
    }

    #[tokio::test]
    async fn a_pinned_network_policy_fetches_only_its_wire_versions_url() {
        use super::super::TeeNetwork;

        for network in TeeNetwork::ALL {
            let name = network.as_str();
            for (wire, expected_suffix) in [
                (WireVersion::V1, format!("/tee-policy/{name}.json")),
                (WireVersion::V2, format!("/tee-policy/v2/{name}.json")),
            ] {
                let session = TeeSession::signed(SignedTeePolicy::for_network(network).only(wire));
                let asked = Mutex::new(Vec::new());
                let result = session
                    .policy(|url| {
                        lock(&asked).push(url);
                        async { Ok((StatusCode::NOT_FOUND, Vec::new())) }
                    })
                    .await;
                assert!(matches!(
                    result,
                    Err(ClientError::Tee(TeeError::SignedPolicy(NOT_PUBLISHED)))
                ));
                let asked = asked.into_inner().unwrap();
                assert_eq!(asked.len(), 1, "{network:?} {wire:?} asked {asked:?}");
                assert!(
                    asked[0].ends_with(&expected_suffix),
                    "{network:?} {wire:?} asked {}",
                    asked[0]
                );
            }
        }
    }

    #[tokio::test]
    async fn a_file_that_fails_gives_way_to_no_other() {
        for (answer, refusal) in [
            ((503, Vec::new()), "unavailable"),
            ((200, signed_file(2, 600, &[1])), "signature"),
        ] {
            let session = signed_per_version();
            let (policy, asked) = download_per_version(&session, answer).await;
            assert!(matches!(
                policy,
                Err(ClientError::Tee(TeeError::SignedPolicy(refused))) if refused == refusal
            ));
            assert_eq!(asked, [V2_URL]);
        }
    }

    #[tokio::test]
    async fn the_preferred_file_takes_over_once_published() {
        let session = signed_per_version();
        let (v1, _) = download_per_version(&session, (404, Vec::new())).await;
        let v1 = v1.unwrap();
        attest(&session, &v1, &AtomicUsize::new(0)).unwrap();

        // An outage of the preferred file keeps the policy in force.
        let (kept, asked) = download_per_version(&session, (503, Vec::new())).await;
        assert!(Arc::ptr_eq(&v1, &kept.unwrap()));
        assert_eq!(asked, [V2_URL]);

        // Each file has its own release versions: 2 here is no rollback from 5.
        let (v2, asked) = download_per_version(&session, (200, file(2, 600))).await;
        let v2 = v2.unwrap();
        assert_eq!(v2.version(), "v2");
        assert_eq!(asked, [V2_URL]);
        assert_eq!(session.attested(&v2), None);

        // Once accepted it stays in force until it expires, published or not.
        let (kept, asked) = download_per_version(&session, (404, Vec::new())).await;
        assert!(Arc::ptr_eq(&v2, &kept.unwrap()));
        assert_eq!(asked, [V2_URL]);

        // Expired, a failed download ends the call: the earlier `v1` policy,
        // which has not expired, does not come back.
        lock(&files_of(&session)[0].current)
            .as_mut()
            .unwrap()
            .expires_at = 0;
        let (failed, asked) = download_per_version(&session, (503, Vec::new())).await;
        assert!(matches!(
            failed,
            Err(ClientError::Tee(TeeError::SignedPolicy("unavailable")))
        ));
        assert_eq!(asked, [V2_URL]);
        assert_eq!(session.fresh_policy(), None);
    }

    #[test]
    fn an_attestation_failure_reaches_only_calls_under_its_policy() {
        let (session, policy) = session();
        let other = Arc::new(fixture_policy());
        let flight = &session.attesting;
        let round = flight.round();
        flight.settle::<()>(
            &Err(TeeError::ReportDataMismatch.into()),
            Arc::clone(&policy),
        );
        assert!(flight
            .failed_since(round, |under| Arc::ptr_eq(under, &other))
            .is_none());
        assert!(matches!(
            flight.failed_since(round, |under| Arc::ptr_eq(under, &policy)),
            Some(ClientError::Tee(TeeError::ReportDataMismatch))
        ));
    }

    #[tokio::test]
    async fn without_a_policy_in_force_a_refused_download_fails() {
        let session = signed();
        let one_signer = signed_file(2, 600, &[1]);
        for (status, body, check) in [
            (503, Vec::new(), "unavailable"),
            (200, one_signer, "signature"),
        ] {
            assert!(matches!(
                download(&session, status, body).await,
                Err(ClientError::Tee(TeeError::SignedPolicy(refused))) if refused == check
            ));
        }
    }
}

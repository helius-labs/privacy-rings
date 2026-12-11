//! The proving keys the server serves: the entries of the embedded
//! `zopro-keys.lock`, downloaded, checked against their pins and loaded one at
//! a time in the background.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{watch, Notify},
    time::Instant,
};
use zopro_spr::Prover;

use crate::{capped::read_capped, egress::Egress, Error};

/// The zopro keys the server serves.
const ZOPRO_KEYS_LOCK: &str = include_str!("../../../server/prover/provingkeys/zopro-keys.lock");
/// Every gnark key a client may name; a key here and not in `ZOPRO_KEYS_LOCK`
/// is known but not served.
const GNARK_KEYS_LOCK: &str = include_str!("../../../server/prover/provingkeys/proving-keys.lock");

/// Delay before a key that failed to download or load is tried again.
pub(crate) const KEY_RETRY: Duration = Duration::from_secs(30);
/// Longest a proof request waits for its key to load before it answers
/// `proving_key_loading`; the key stays first in the loading order.
const KEY_WAIT: Duration = Duration::from_secs(10);
/// Limits of a key download: a stalled or trickling connection fails the
/// key, which is tried again after `KEY_RETRY`, instead of holding up every
/// later key.
const KEY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const KEY_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// The HTTP client the keys of `lock` download with.
pub fn key_client(egress: &Egress, lock: &KeyLock) -> Result<reqwest::Client, String> {
    egress
        .client(&lock.base_url)?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(KEY_CONNECT_TIMEOUT)
        .read_timeout(KEY_READ_TIMEOUT)
        .build()
        .map_err(|e| format!("key download client: {e}"))
}

/// One served key, by its name without `.key`.
#[derive(Clone, Debug)]
pub struct KeyEntry {
    name: String,
    file: String,
    size: u64,
    sha256: [u8; 32],
    /// Hex sha256 of the gnark key the zopro key was built from.
    key_sha256: String,
    gnark_size: u64,
}

/// The served keys in lockfile order, the base URL they download from, and
/// the names of every known key.
#[derive(Clone, Debug)]
pub struct KeyLock {
    base_url: String,
    entries: Vec<KeyEntry>,
    known: HashSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZoproLockFile {
    base_url: String,
    keys: BTreeMap<String, ZoproLockEntry>,
}

#[derive(Deserialize)]
struct ZoproLockEntry {
    file: String,
    size: u64,
    sha256: String,
    key_sha256: String,
}

#[derive(Deserialize)]
struct GnarkLockFile {
    keys: BTreeMap<String, GnarkLockEntry>,
}

#[derive(Deserialize)]
struct GnarkLockEntry {
    size: u64,
    sha256: String,
}

impl KeyLock {
    /// The lockfiles built into the binary.
    pub fn embedded() -> Result<Self, String> {
        Self::parse(ZOPRO_KEYS_LOCK, GNARK_KEYS_LOCK)
    }

    pub fn parse(zopro_lock: &str, gnark_lock: &str) -> Result<Self, String> {
        let zopro: ZoproLockFile =
            serde_json::from_str(zopro_lock).map_err(|e| format!("zopro-keys.lock: {e}"))?;
        let gnark: GnarkLockFile =
            serde_json::from_str(gnark_lock).map_err(|e| format!("proving-keys.lock: {e}"))?;
        let entries = zopro
            .keys
            .into_iter()
            .map(|(file_name, entry)| {
                let pinned = gnark
                    .keys
                    .get(&file_name)
                    .ok_or_else(|| format!("{file_name} is not in proving-keys.lock"))?;
                if entry.key_sha256 != pinned.sha256 {
                    return Err(format!(
                        "{file_name}: key_sha256 is not the sha256 of proving-keys.lock"
                    ));
                }
                let mut sha256 = [0u8; 32];
                hex::decode_to_slice(&entry.sha256, &mut sha256)
                    .map_err(|_| format!("{file_name}: sha256 is not 32 bytes of hex"))?;
                Ok(KeyEntry {
                    name: key_name(&file_name).to_owned(),
                    file: entry.file,
                    size: entry.size,
                    sha256,
                    key_sha256: entry.key_sha256,
                    gnark_size: pinned.size,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let known = gnark
            .keys
            .keys()
            .map(|name| key_name(name).to_owned())
            .collect();
        Ok(Self {
            base_url: zopro.base_url,
            entries,
            known,
        })
    }

    /// The download of `entry`, from the base URL.
    pub fn download(&self, entry: &KeyEntry) -> KeyDownload {
        KeyDownload {
            url: self.url(&entry.file),
            entry: entry.clone(),
        }
    }

    /// Downloads from `base_url` instead of the lockfile's.
    #[cfg(feature = "insecure-local")]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Serves only the named keys; the others become known but not served.
    #[cfg(feature = "insecure-local")]
    pub fn only(mut self, names: &[&str]) -> Self {
        self.entries
            .retain(|entry| names.contains(&entry.name.as_str()));
        self
    }

    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }

    /// Where the keys download from.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, file: &str) -> String {
        format!("{}/{file}", self.base_url.trim_end_matches('/'))
    }
}

fn key_name(file_name: &str) -> &str {
    file_name.strip_suffix(".key").unwrap_or(file_name)
}

/// A key to fetch.
pub struct KeyDownload {
    url: String,
    entry: KeyEntry,
}

/// Bytes whose length and sha256 match the lockfile.
pub struct VerifiedKeyBytes {
    entry: KeyEntry,
    bytes: Vec<u8>,
}

/// A key zopro loaded whose gnark key hash matches the lockfile.
pub struct LoadedKey {
    pub(crate) name: String,
    pub key_sha256: String,
    pub vk_delta_g2: [u8; 128],
    /// Proving borrows the key mutably, so proofs of one key run one at a
    /// time; a proof that finds it taken answers `prover_busy`.
    pub(crate) prover: Arc<tokio::sync::Mutex<Prover>>,
}

impl KeyDownload {
    pub async fn fetch(self, http: &reqwest::Client) -> Result<VerifiedKeyBytes, String> {
        let response = http
            .get(&self.url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| format!("download: {e}"))?;
        let size = usize::try_from(self.entry.size).map_err(|_| "the key does not fit memory")?;
        let bytes = read_capped(response, size)
            .await
            .map_err(|e| format!("download: {e}"))?
            .filter(|bytes| bytes.len() == size)
            .ok_or_else(|| format!("the body is not the {size} bytes the lockfile pins"))?;
        let entry = self.entry;
        // Off the async workers: a key is hundreds of megabytes.
        tokio::task::spawn_blocking(move || {
            if <[u8; 32]>::from(Sha256::digest(&bytes)) != entry.sha256 {
                return Err("sha256 differs from the lockfile".into());
            }
            Ok(VerifiedKeyBytes { entry, bytes })
        })
        .await
        .map_err(|e| format!("sha256: {e}"))?
    }
}

impl VerifiedKeyBytes {
    /// Blocking: parses the key and builds its tables.
    pub fn load(self) -> Result<LoadedKey, String> {
        let prover = Prover::load(&self.bytes)?;
        if prover.key_sha256() != self.entry.key_sha256 {
            return Err(format!(
                "gnark key hash {} differs from the lockfile's {}",
                prover.key_sha256(),
                self.entry.key_sha256
            ));
        }
        Ok(LoadedKey {
            name: self.entry.name.clone(),
            key_sha256: self.entry.key_sha256.clone(),
            vk_delta_g2: *prover.vk_delta_g2(),
            prover: Arc::new(tokio::sync::Mutex::new(prover)),
        })
    }
}

#[derive(Clone)]
enum Slot {
    Pending,
    Loaded(Arc<LoadedKey>),
    Failed,
}

/// The served keys and their state. One loader task loads them in lockfile
/// order, a key a request waits on first.
pub struct KeyStore {
    lock: KeyLock,
    slots: HashMap<String, watch::Sender<Slot>>,
    requested: Mutex<VecDeque<String>>,
    wake: Notify,
    timing: KeyTiming,
}

/// How long a failed key waits for its retry, and a request for its key.
#[derive(Clone, Copy, Debug)]
pub struct KeyTiming {
    pub retry: Duration,
    pub wait: Duration,
}

impl Default for KeyTiming {
    fn default() -> Self {
        Self {
            retry: KEY_RETRY,
            wait: KEY_WAIT,
        }
    }
}

impl KeyStore {
    pub fn new(lock: KeyLock, timing: KeyTiming) -> Arc<Self> {
        let slots = lock
            .entries
            .iter()
            .map(|entry| (entry.name.clone(), watch::Sender::new(Slot::Pending)))
            .collect();
        Arc::new(Self {
            lock,
            slots,
            requested: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            timing,
        })
    }

    /// The loaded key `name`, waiting up to `KeyTiming::wait` while it loads.
    pub async fn get(&self, name: &str) -> Result<Arc<LoadedKey>, Error> {
        let slot = self.slots.get(name).ok_or_else(|| {
            if self.lock.known.contains(name) {
                Error::ProvingKeyNotServed(name.to_owned())
            } else {
                Error::UnknownProvingKey(name.to_owned())
            }
        })?;
        let mut receiver = slot.subscribe();
        if !matches!(*receiver.borrow(), Slot::Loaded(_)) {
            if let Ok(mut requested) = self.requested.lock() {
                if !requested.iter().any(|queued| queued == name) {
                    requested.push_back(name.to_owned());
                }
            }
            self.wake.notify_one();
        }
        let unavailable = || Error::ProvingKeyUnavailable(name.to_owned());
        let slot = tokio::time::timeout(
            self.timing.wait,
            receiver.wait_for(|slot| !matches!(slot, Slot::Pending)),
        )
        .await
        .map_err(|_| Error::ProvingKeyLoading(name.to_owned()))?
        .map_err(|_| unavailable())?;
        match &*slot {
            Slot::Loaded(key) => Ok(Arc::clone(key)),
            Slot::Pending | Slot::Failed => Err(unavailable()),
        }
    }

    /// `GET /proving-keys`.
    pub(crate) fn report(&self, attester: &[u8; 64]) -> ProverKeys {
        let keys = self
            .lock
            .entries
            .iter()
            .map(|entry| {
                let gnark_file = format!("{}.key", entry.name);
                ProverKeyStatus {
                    loaded: self.is_loaded(&entry.name),
                    artifacts: [
                        Artifact {
                            format: "gnark",
                            sha256: entry.key_sha256.clone(),
                            size: entry.gnark_size,
                            url: self.lock.url(&gnark_file),
                        },
                        Artifact {
                            format: "zopro",
                            sha256: hex::encode(entry.sha256),
                            size: entry.size,
                            url: self.lock.url(&entry.file),
                        },
                    ],
                    name: gnark_file,
                }
            })
            .collect();
        ProverKeys {
            keys,
            attester: hex::encode(attester),
        }
    }

    /// Loads every key, then waits for failed keys to come due again. Runs
    /// until the server stops.
    pub async fn load_all(self: Arc<Self>, http: reqwest::Client) {
        let mut retry_at: HashMap<String, Instant> = HashMap::new();
        loop {
            let Some(entry) = self.next(&retry_at, Instant::now()) else {
                if self.idle(&retry_at).await {
                    continue;
                }
                return;
            };
            let name = entry.name.clone();
            match self.load(entry, &http).await {
                Ok(key) => {
                    log::info!("loaded proving key {name}");
                    retry_at.remove(&name);
                    self.set(&name, Slot::Loaded(Arc::new(key)));
                }
                Err(reason) => {
                    log::warn!("proving key {name} failed: {reason}");
                    // From the end of the attempt: a download that ran past
                    // the retry delay would otherwise be retried at once.
                    retry_at.insert(name.clone(), Instant::now() + self.timing.retry);
                    self.set(&name, Slot::Failed);
                }
            }
        }
    }

    /// Waits for the earliest retry or a request; false when every key is
    /// loaded. Called only when `next` found no key, so no retry time left
    /// means no key left.
    async fn idle(&self, retry_at: &HashMap<String, Instant>) -> bool {
        let Some(due) = retry_at.values().min().copied() else {
            return false;
        };
        tokio::select! {
            () = tokio::time::sleep_until(due) => {}
            () = self.wake.notified() => {}
        }
        true
    }

    /// The longest-waiting requested key that is not loaded and not waiting
    /// for its retry, else the first such key in lockfile order. A requested
    /// name stays queued until the loader takes it, so a key that failed is
    /// the first one loaded when its retry comes due.
    fn next(&self, retry_at: &HashMap<String, Instant>, now: Instant) -> Option<KeyEntry> {
        let due = |name: &str| retry_at.get(name).is_none_or(|at| *at <= now);
        let requested = self.requested.lock().ok().and_then(|mut requested| {
            // A key may load in lockfile order while a request queues it.
            requested.retain(|name| !self.is_loaded(name));
            let position = requested.iter().position(|name| due(name))?;
            requested.remove(position)
        });
        requested
            .and_then(|name| self.lock.entries.iter().find(|entry| entry.name == name))
            .or_else(|| {
                self.lock
                    .entries
                    .iter()
                    .find(|entry| !self.is_loaded(&entry.name) && due(&entry.name))
            })
            .cloned()
    }

    fn is_loaded(&self, name: &str) -> bool {
        self.slots
            .get(name)
            .is_some_and(|slot| matches!(*slot.borrow(), Slot::Loaded(_)))
    }

    async fn load(&self, entry: KeyEntry, http: &reqwest::Client) -> Result<LoadedKey, String> {
        let verified =
            tokio::time::timeout(KEY_DOWNLOAD_TIMEOUT, self.lock.download(&entry).fetch(http))
                .await
                .map_err(|_| format!("download took over {KEY_DOWNLOAD_TIMEOUT:?}"))??;
        tokio::task::spawn_blocking(move || verified.load())
            .await
            .map_err(|e| format!("load: {e}"))?
    }

    fn set(&self, name: &str, value: Slot) {
        if let Some(slot) = self.slots.get(name) {
            slot.send_replace(value);
        }
    }
}

/// `GET /proving-keys`, as `sdk-libs/client/src/prover/proving_key.rs` reads
/// it, with whether each key is loaded.
#[derive(Serialize)]
pub(crate) struct ProverKeys {
    keys: Vec<ProverKeyStatus>,
    attester: String,
}

#[derive(Serialize)]
struct ProverKeyStatus {
    name: String,
    artifacts: [Artifact; 2],
    loaded: bool,
}

#[derive(Serialize)]
struct Artifact {
    format: &'static str,
    sha256: String,
    size: u64,
    url: String,
}

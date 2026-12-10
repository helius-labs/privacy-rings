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
use tokio::sync::{watch, Notify};
use zopro_spr::Prover;

use crate::Error;

/// The zopro keys the server serves.
const ZOPRO_KEYS_LOCK: &str = include_str!("../../../server/prover/provingkeys/zopro-keys.lock");
/// Every gnark key a client may name; a key here and not in `ZOPRO_KEYS_LOCK`
/// is known but not served.
const GNARK_KEYS_LOCK: &str = include_str!("../../../server/prover/provingkeys/proving-keys.lock");

/// Delay before a key that failed to download or load is tried again.
pub const KEY_RETRY: Duration = Duration::from_secs(30);
/// Limits of a key download: a stalled connection fails the key, which is
/// tried again after `KEY_RETRY`, instead of holding up every later key.
const KEY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The HTTP client keys download with.
pub fn key_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(KEY_CONNECT_TIMEOUT)
        .read_timeout(KEY_READ_TIMEOUT)
        .build()
        .map_err(|e| format!("key download client: {e}"))
}

/// One served key, by its name without `.key`.
#[derive(Clone, Debug)]
pub struct KeyEntry {
    pub name: String,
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
                let gnark_size = gnark
                    .keys
                    .get(&file_name)
                    .ok_or_else(|| format!("{file_name} is not in proving-keys.lock"))?
                    .size;
                let mut sha256 = [0u8; 32];
                hex::decode_to_slice(&entry.sha256, &mut sha256)
                    .map_err(|_| format!("{file_name}: sha256 is not 32 bytes of hex"))?;
                Ok(KeyEntry {
                    name: key_name(&file_name).to_owned(),
                    file: entry.file,
                    size: entry.size,
                    sha256,
                    key_sha256: entry.key_sha256,
                    gnark_size,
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
    pub fn download<'a>(&self, entry: &'a KeyEntry) -> KeyDownload<'a> {
        KeyDownload {
            url: self.url(&entry.file),
            entry,
        }
    }

    /// Downloads from `base_url` instead of the lockfile's.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Serves only the named keys; the others become known but not served.
    pub fn only(mut self, names: &[&str]) -> Self {
        self.entries
            .retain(|entry| names.contains(&entry.name.as_str()));
        self
    }

    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }

    fn url(&self, file: &str) -> String {
        format!("{}/{file}", self.base_url.trim_end_matches('/'))
    }
}

fn key_name(file_name: &str) -> &str {
    file_name.strip_suffix(".key").unwrap_or(file_name)
}

/// A key to fetch.
pub struct KeyDownload<'a> {
    url: String,
    entry: &'a KeyEntry,
}

/// Bytes whose length and sha256 match the lockfile.
pub struct VerifiedKeyBytes<'a> {
    entry: &'a KeyEntry,
    bytes: Vec<u8>,
}

/// A key zopro loaded whose gnark key hash matches the lockfile.
pub struct LoadedKey {
    pub name: String,
    pub key_sha256: String,
    pub vk_delta_g2: [u8; 128],
    /// Proving borrows the key mutably, so proofs of one key run one at a time.
    pub prover: Mutex<Prover>,
}

impl<'a> KeyDownload<'a> {
    pub async fn fetch(self, http: &reqwest::Client) -> Result<VerifiedKeyBytes<'a>, String> {
        let response = http
            .get(&self.url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| format!("download: {e}"))?;
        let bytes = response
            .bytes()
            .await
            .map_err(|e| format!("download: {e}"))?;
        if bytes.len() as u64 != self.entry.size {
            return Err(format!(
                "{} bytes, the lockfile pins {}",
                bytes.len(),
                self.entry.size
            ));
        }
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.entry.sha256 {
            return Err("sha256 differs from the lockfile".into());
        }
        Ok(VerifiedKeyBytes {
            entry: self.entry,
            bytes: bytes.to_vec(),
        })
    }
}

impl VerifiedKeyBytes<'_> {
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
            prover: Mutex::new(prover),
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
}

impl KeyStore {
    pub fn new(lock: KeyLock) -> Arc<Self> {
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
        })
    }

    /// The loaded key `name`, waiting while it loads.
    pub async fn get(&self, name: &str) -> Result<Arc<LoadedKey>, Error> {
        let Some(slot) = self.slots.get(name) else {
            return Err(if self.lock.known.contains(name) {
                Error::ProvingKeyNotServed(name.to_owned())
            } else {
                Error::UnknownProvingKey(name.to_owned())
            });
        };
        let mut receiver = slot.subscribe();
        if matches!(*receiver.borrow(), Slot::Pending) {
            if let Ok(mut requested) = self.requested.lock() {
                if !requested.iter().any(|queued| queued == name) {
                    requested.push_back(name.to_owned());
                }
            }
            self.wake.notify_one();
        }
        let unavailable = || Error::ProvingKeyUnavailable(name.to_owned());
        let slot = receiver
            .wait_for(|slot| !matches!(slot, Slot::Pending))
            .await
            .map_err(|_| unavailable())?;
        match &*slot {
            Slot::Loaded(key) => Ok(Arc::clone(key)),
            Slot::Pending | Slot::Failed => Err(unavailable()),
        }
    }

    /// `GET /proving-keys`.
    pub fn report(&self, attester: &[u8; 64]) -> ProverKeys {
        let keys = self
            .lock
            .entries
            .iter()
            .map(|entry| {
                let gnark_file = format!("{}.key", entry.name);
                ProverKeyStatus {
                    loaded: self
                        .slots
                        .get(&entry.name)
                        .is_some_and(|slot| matches!(*slot.borrow(), Slot::Loaded(_))),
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
        let mut retry_at: HashMap<String, tokio::time::Instant> = HashMap::new();
        loop {
            let now = tokio::time::Instant::now();
            match self.next(&retry_at, now) {
                Some(entry) => {
                    let name = entry.name.clone();
                    match self.load(entry, &http).await {
                        Ok(key) => {
                            log::info!("loaded proving key {name}");
                            retry_at.remove(&name);
                            self.set(&name, Slot::Loaded(Arc::new(key)));
                        }
                        Err(reason) => {
                            log::warn!("proving key {name} failed: {reason}");
                            retry_at.insert(name.clone(), now + KEY_RETRY);
                            self.set(&name, Slot::Failed);
                        }
                    }
                }
                None => match retry_at.values().min().copied() {
                    Some(due) => {
                        tokio::select! {
                            () = tokio::time::sleep_until(due) => {}
                            () = self.wake.notified() => {}
                        }
                    }
                    None if self.unloaded().next().is_none() => return,
                    None => self.wake.notified().await,
                },
            }
        }
    }

    /// The longest-waiting requested key that is pending and not waiting for
    /// its retry, else the first such key in lockfile order. A requested name
    /// stays queued until the loader takes it.
    fn next(
        &self,
        retry_at: &HashMap<String, tokio::time::Instant>,
        now: tokio::time::Instant,
    ) -> Option<KeyEntry> {
        let due = |name: &str| retry_at.get(name).is_none_or(|at| *at <= now);
        let is_pending = |name: &str| {
            self.slots
                .get(name)
                .is_some_and(|slot| matches!(*slot.borrow(), Slot::Pending))
        };
        let requested = self.requested.lock().ok().and_then(|mut requested| {
            requested.retain(|name| is_pending(name));
            let position = requested.iter().position(|name| due(name))?;
            requested.remove(position)
        });
        requested
            .and_then(|name| self.lock.entries.iter().find(|entry| entry.name == name))
            .or_else(|| self.unloaded().find(|entry| due(&entry.name)))
            .cloned()
    }

    fn unloaded(&self) -> impl Iterator<Item = &KeyEntry> {
        self.lock.entries.iter().filter(|entry| {
            self.slots
                .get(&entry.name)
                .is_some_and(|slot| !matches!(*slot.borrow(), Slot::Loaded(_)))
        })
    }

    async fn load(&self, entry: KeyEntry, http: &reqwest::Client) -> Result<LoadedKey, String> {
        let entry = Arc::new(entry);
        let bytes = self.lock.download(&entry).fetch(http).await?.bytes;
        let owned = Arc::clone(&entry);
        tokio::task::spawn_blocking(move || {
            VerifiedKeyBytes {
                entry: &owned,
                bytes,
            }
            .load()
        })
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
#[derive(Debug, Serialize)]
pub struct ProverKeys {
    pub keys: Vec<ProverKeyStatus>,
    pub attester: String,
}

#[derive(Debug, Serialize)]
pub struct ProverKeyStatus {
    pub name: String,
    pub artifacts: [Artifact; 2],
    pub loaded: bool,
}

#[derive(Debug, Serialize)]
pub struct Artifact {
    pub format: &'static str,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

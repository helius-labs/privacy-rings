//! Settings read from the environment at start.

#[cfg(feature = "insecure-local")]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use zeroize::Zeroizing;

use crate::transport::ApiKey;

/// The address the server listens on in `local` mode unless
/// `PROVER_LISTEN_ADDR` names another.
#[cfg(feature = "insecure-local")]
const LISTEN_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3001));

const DEFAULT_PROVING_CONCURRENCY: usize = 2;
/// Above this, `PROVING_CONCURRENCY` is refused: each proof holds a key's
/// tables and its working memory, which an enclave has room for only a few
/// times over.
const MAX_PROVING_CONCURRENCY: usize = 64;

pub struct Config {
    /// Unset, the server accepts every request. An enclave image sets none:
    /// its settings are public, and whatever the host could hand over, the
    /// host knows, so the host's gateway is what admits a request.
    pub api_key: ApiKey,
    pub indexer_url: Option<String>,
    pub proving_concurrency: usize,
    #[cfg(feature = "insecure-local")]
    pub listen_addr: SocketAddr,
    /// Serve only these keys, by name without `.key`.
    #[cfg(feature = "insecure-local")]
    pub served_keys: Option<Vec<String>>,
    /// Download keys from here instead of the lockfile's URL.
    #[cfg(feature = "insecure-local")]
    pub keys_url: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let api_key = std::env::var("PROVER_API_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .map(Zeroizing::new);
        let proving_concurrency = match std::env::var("PROVING_CONCURRENCY") {
            Ok(value) => value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=MAX_PROVING_CONCURRENCY).contains(n))
                .ok_or(format!(
                    "PROVING_CONCURRENCY is not an integer from 1 to {MAX_PROVING_CONCURRENCY}"
                ))?,
            Err(_) => DEFAULT_PROVING_CONCURRENCY,
        };
        #[cfg(feature = "insecure-local")]
        let listen_addr = match std::env::var("PROVER_LISTEN_ADDR") {
            Ok(addr) => addr
                .parse()
                .map_err(|_| "PROVER_LISTEN_ADDR is not a socket address")?,
            Err(_) => LISTEN_ADDR,
        };
        Ok(Self {
            api_key,
            indexer_url: std::env::var("INDEXER_URL")
                .ok()
                .filter(|url| !url.is_empty()),
            proving_concurrency,
            #[cfg(feature = "insecure-local")]
            listen_addr,
            #[cfg(feature = "insecure-local")]
            served_keys: std::env::var("PROVER_KEYS").ok().map(|names| {
                names
                    .split(',')
                    .map(|name| name.trim().to_owned())
                    .collect()
            }),
            #[cfg(feature = "insecure-local")]
            keys_url: std::env::var("ZOLANA_PROVING_KEYS_URL").ok(),
        })
    }
}

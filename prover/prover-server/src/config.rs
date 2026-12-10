//! Settings read from the environment at start.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use zeroize::Zeroizing;

/// The address the server listens on in `aws-nitro` mode, which the vsock
/// proxy in the enclave forwards to.
const LISTEN_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3001));

const DEFAULT_PROVING_CONCURRENCY: usize = 2;

pub struct Config {
    /// `None` only in `local` mode, where every request is then accepted.
    pub api_key: Option<Zeroizing<String>>,
    pub indexer_url: Option<String>,
    pub proving_concurrency: usize,
    pub listen_addr: SocketAddr,
    /// `local` mode: serve only these keys, by name without `.key`.
    pub served_keys: Option<Vec<String>>,
    /// `local` mode: download keys from here instead of the lockfile's URL.
    pub keys_url: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let api_key = std::env::var("PROVER_API_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .map(Zeroizing::new);
        if api_key.is_none() && !cfg!(feature = "insecure-local") {
            return Err("PROVER_API_KEY is not set".into());
        }
        let proving_concurrency = match std::env::var("PROVING_CONCURRENCY") {
            Ok(value) => value
                .parse::<usize>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or("PROVING_CONCURRENCY is not a positive integer")?,
            Err(_) => DEFAULT_PROVING_CONCURRENCY,
        };
        let config = Self {
            api_key,
            indexer_url: std::env::var("INDEXER_URL")
                .ok()
                .filter(|url| !url.is_empty()),
            proving_concurrency,
            listen_addr: LISTEN_ADDR,
            served_keys: None,
            keys_url: None,
        };
        #[cfg(feature = "insecure-local")]
        let config = config.with_local_env()?;
        Ok(config)
    }

    #[cfg(feature = "insecure-local")]
    fn with_local_env(mut self) -> Result<Self, String> {
        if let Ok(addr) = std::env::var("PROVER_LISTEN_ADDR") {
            self.listen_addr = addr
                .parse()
                .map_err(|_| "PROVER_LISTEN_ADDR is not a socket address")?;
        }
        self.served_keys = std::env::var("PROVER_KEYS").ok().map(|names| {
            names
                .split(',')
                .map(|name| name.trim().to_owned())
                .collect()
        });
        self.keys_url = std::env::var("ZOLANA_PROVING_KEYS_URL").ok();
        Ok(self)
    }
}

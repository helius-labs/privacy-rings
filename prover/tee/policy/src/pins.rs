//! The release keys and policy URL the SDK pins per network, read from the Rust
//! client's own `signers.json`. That file lists a network's policy files with
//! the newest wire version first, which is the one this tool releases.

use std::collections::BTreeMap;

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use spr_prover_tee::PolicySigners;

const SIGNERS: &str = include_str!("../../../../sdk-libs/client/src/prover/tee/signers.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pinned {
    urls: Vec<String>,
    public_keys: Vec<String>,
    threshold: usize,
}

fn entry(network: &str) -> Result<Pinned> {
    let mut networks: BTreeMap<String, Pinned> =
        serde_json::from_str(SIGNERS).context("read signers.json")?;
    networks
        .remove(network)
        .with_context(|| format!("the SDK pins no policy for {network}"))
}

impl Pinned {
    fn keys(&self) -> Result<Vec<[u8; 32]>> {
        self.public_keys
            .iter()
            .map(|key| {
                hex::decode(key)?
                    .try_into()
                    .map_err(|_| anyhow!("pinned key {key} is not 32 bytes"))
            })
            .collect()
    }
}

/// The release keys the SDK pins for `network` and how many of them must sign
/// a release.
pub fn release_keys(network: &str) -> Result<(Vec<[u8; 32]>, usize)> {
    let pinned = entry(network)?;
    Ok((pinned.keys()?, pinned.threshold))
}

/// The signers and policy URL the SDK pins for `network`.
pub fn pinned(network: &str) -> Result<(PolicySigners, String)> {
    let pinned = entry(network)?;
    let signers = PolicySigners::new(network, pinned.keys()?, pinned.threshold)?;
    let url = pinned.urls.into_iter().next();
    Ok((
        signers,
        url.with_context(|| format!("the SDK pins no policy URL for {network}"))?,
    ))
}

const SERVED: &str = "tee-policy/";
const RELEASE: &str = "tee-policy-release/";

/// The release part and the served file of the policy at `url`, as bucket
/// keys: `tee-policy-release/<rest>` and `tee-policy/<rest>`. A function
/// defaults to the pair of the URL its own build pins, so a build of one wire
/// version never reads or writes the objects of another by default.
pub fn object_keys(url: &str) -> Result<(String, String)> {
    let rest = url
        .split_once("://")
        .and_then(|(_, after)| after.split_once('/'))
        .and_then(|(_, path)| path.strip_prefix(SERVED))
        .filter(|rest| !rest.is_empty())
        .with_context(|| format!("the pinned policy URL {url} is not under /{SERVED}"))?;
    Ok((format!("{RELEASE}{rest}"), format!("{SERVED}{rest}")))
}

/// Whether the two keys are the release part and the served file of one
/// policy. A function that read one file's release and wrote another's served
/// object would replace the file a different wire version's clients download.
pub fn is_pair(release_key: &str, served_key: &str) -> bool {
    match (
        release_key.strip_prefix(RELEASE),
        served_key.strip_prefix(SERVED),
    ) {
        (Some(release), Some(served)) => release == served && !served.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_pinned_network_reads() {
        for network in ["mainnet", "devnet"] {
            let (_, url) = super::pinned(network).unwrap();
            let (release, served) = super::object_keys(&url).unwrap();
            assert!(url.ends_with(&format!("/{served}")));
            assert!(served.ends_with(&format!("/{network}.json")));
            assert!(super::is_pair(&release, &served));
            assert!(!super::is_pair(&release, "tee-policy/other.json"));
        }
        assert!(super::pinned("nowhere").is_err());
    }

    #[test]
    fn object_keys_follow_the_pinned_path() {
        let keys = |url| super::object_keys(url).unwrap();
        assert_eq!(
            keys("https://cdn.example/tee-policy/devnet.json"),
            (
                "tee-policy-release/devnet.json".to_owned(),
                "tee-policy/devnet.json".to_owned()
            )
        );
        assert_eq!(
            keys("https://cdn.example/tee-policy/v2/devnet.json"),
            (
                "tee-policy-release/v2/devnet.json".to_owned(),
                "tee-policy/v2/devnet.json".to_owned()
            )
        );
        for elsewhere in [
            "https://cdn.example/devnet.json",
            "https://cdn.example/tee-policy/",
            "https://cdn.example/other/tee-policy/devnet.json",
            "tee-policy/devnet.json",
        ] {
            assert!(super::object_keys(elsewhere).is_err(), "{elsewhere}");
        }
    }
}

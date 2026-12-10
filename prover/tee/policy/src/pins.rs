//! The release keys and policy URL the SDK pins per network, read from the Rust
//! client's own `signers.json`.

use std::collections::BTreeMap;

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use spr_prover_tee::PolicySigners;

const SIGNERS: &str = include_str!("../../../../sdk-libs/client/src/prover/tee/signers.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pinned {
    url: String,
    public_keys: Vec<String>,
    threshold: usize,
}

/// The signers and policy URL the SDK pins for `network`.
pub fn pinned(network: &str) -> Result<(PolicySigners, String)> {
    let mut networks: BTreeMap<String, Pinned> =
        serde_json::from_str(SIGNERS).context("read signers.json")?;
    let pinned = networks
        .remove(network)
        .with_context(|| format!("the SDK pins no policy for {network}"))?;
    let keys = pinned
        .public_keys
        .iter()
        .map(|key| {
            hex::decode(key)?
                .try_into()
                .map_err(|_| anyhow!("pinned key {key} is not 32 bytes"))
        })
        .collect::<Result<_>>()?;
    Ok((
        PolicySigners::new(network, keys, pinned.threshold)?,
        pinned.url,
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

#[cfg(test)]
mod tests {
    #[test]
    fn every_pinned_network_reads() {
        for network in ["mainnet", "devnet"] {
            let (_, url) = super::pinned(network).unwrap();
            let (release, served) = super::object_keys(&url).unwrap();
            assert!(url.ends_with(&format!("/{served}")));
            assert!(served.ends_with(&format!("/{network}.json")));
            assert_eq!(
                release.strip_prefix("tee-policy-release/"),
                served.strip_prefix("tee-policy/")
            );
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
            keys("https://cdn.example/tee-policy/wire-v2/devnet.json"),
            (
                "tee-policy-release/wire-v2/devnet.json".to_owned(),
                "tee-policy/wire-v2/devnet.json".to_owned()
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

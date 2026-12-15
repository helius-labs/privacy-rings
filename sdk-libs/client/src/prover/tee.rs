//! Encrypts every prover call to the HPKE key verified TEE evidence binds.
//! The wire contract is `spr-prover-tee`; this module adds the session
//! that attests once and reuses the key across a client's calls.

mod session;

use std::collections::BTreeMap;

pub use spr_prover_tee::{
    v1, v2, Anchors, AttestedProver, EncryptedRequest, FreshnessPayload, FreshnessSigners,
    NitroIdentity, NitroMeasurement, PolicySignature, PolicySigners, ReleasePayload, SignedPart,
    SignedPolicyFile, TeeError, TeePolicy, TeePolicyFile, VerifiedPolicy, ATTESTATION_PATH,
    FRESHNESS_DOMAIN, HEADER_CIPHERTEXT, HEADER_ENC, HEADER_VERSION, MAX_ATTESTATION_BYTES,
    MAX_CLOCK_SKEW_SECS, MAX_SIGNED_POLICY_BYTES, NONCE_SIZE, RELEASE_DOMAIN,
};

pub(crate) use session::TeeSession;
#[cfg(test)]
pub(crate) use spr_prover_tee::NitroFixture;

use super::endpoint::ProverEndpoint;

/// Each network's signers and policy URLs, one file per wire version with the
/// newer version first. The `v1` file stays where released clients read it.
const NETWORKS: &str = include_str!("tee/signers.json");

/// A network whose signed policy the SDK pins in `tee/signers.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeeNetwork {
    Mainnet,
    Devnet,
}

impl TeeNetwork {
    pub const ALL: [Self; 2] = [Self::Mainnet, Self::Devnet];

    /// The name `signers.json` and the signed policy use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Devnet => "devnet",
        }
    }
}

impl std::str::FromStr for TeeNetwork {
    type Err = TeeError;

    /// The network [`Self::as_str`] names.
    fn from_str(name: &str) -> Result<Self, TeeError> {
        Self::ALL
            .into_iter()
            .find(|network| network.as_str() == name)
            .ok_or_else(|| {
                let pinned = Self::ALL.map(Self::as_str).join(" or ");
                TeeError::Policy(format!(
                    "the SDK pins no signed policy for network {name:?}, expected {pinned}"
                ))
            })
    }
}

/// A wire version of the prover server: a `V2` prover signs each proof with
/// its TEE attester key, which the program verifies; a `V1` prover signs none
/// (supported only during the devnet migration grace period).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireVersion {
    V1,
    V2,
}

impl WireVersion {
    /// The `Spr-Tee` value of this version.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => spr_prover_tee::v1::VERSION,
            Self::V2 => spr_prover_tee::v2::VERSION,
        }
    }

    #[cfg(any(test, feature = "fixed-tee-policy"))]
    pub(crate) fn from_policy(policy: &TeePolicy) -> Self {
        match policy {
            TeePolicy::V1(_) => Self::V1,
            TeePolicy::V2(_) => Self::V2,
        }
    }

    pub(crate) fn from_prover(prover: &AttestedProver) -> Self {
        match prover {
            AttestedProver::V1(_) => Self::V1,
            AttestedProver::V2(_) => Self::V2,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PolicyUrl {
    pub(crate) url: String,
    /// Wire version pinned to this URL when known (as in
    /// [`SignedTeePolicy::for_network`]); `None` for caller-supplied URLs.
    pub(crate) wire: Option<WireVersion>,
}

/// A policy published as a [`SignedPolicyFile`]: a release that `signers`
/// sign, kept in force by a freshness part that the freshness keys the release
/// names sign. A client downloads it again once it is `max_age_secs` old, when
/// it also attests again, and never uses it past either expiry.
///
/// A network may publish one file per wire version. The client takes the first
/// of `urls` that is published and speaks the version of the policy it holds,
/// so it moves to a newer version when the network publishes that file.
#[derive(Clone, Debug)]
pub struct SignedTeePolicy {
    pub(crate) urls: Vec<PolicyUrl>,
    pub(crate) signers: PolicySigners,
    pub(crate) wire: Option<WireVersion>,
}

impl SignedTeePolicy {
    /// `url` is HTTPS, or HTTP on a loopback host.
    pub fn new(url: impl Into<String>, signers: PolicySigners) -> Result<Self, TeeError> {
        Self::published_at(
            vec![PolicyUrl {
                url: url.into(),
                wire: None,
            }],
            signers,
        )
    }

    /// Reads the file at `url` while this policy's own URL serves none: the
    /// file of the wire version a network publishes before it moves on.
    pub fn with_fallback(mut self, url: impl Into<String>) -> Result<Self, TeeError> {
        self.urls.push(PolicyUrl {
            url: url.into(),
            wire: None,
        });
        Ok(Self {
            wire: self.wire,
            ..Self::published_at(self.urls, self.signers)?
        })
    }

    /// Takes only a policy written for `wire`: a file of another version
    /// counts as not published, so the client moves to no other version, and
    /// URLs known to serve another version are skipped without fetching.
    #[must_use]
    pub fn only(mut self, wire: WireVersion) -> Self {
        self.wire = Some(wire);
        self
    }

    fn published_at(urls: Vec<PolicyUrl>, signers: PolicySigners) -> Result<Self, TeeError> {
        let https = |entry: &PolicyUrl| {
            url::Url::parse(&entry.url).is_ok_and(|parsed| match parsed.scheme() {
                "https" => true,
                "http" => ProverEndpoint::parse(&entry.url).is_loopback(),
                _ => false,
            })
        };
        if !urls.iter().all(https) {
            return Err(TeeError::Policy("signed policy URL is not HTTPS".into()));
        }
        Ok(Self {
            urls,
            signers,
            wire: None,
        })
    }

    /// The signed policy the SDK pins for `network`.
    pub fn for_network(network: TeeNetwork) -> Self {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Network {
            urls: Vec<String>,
            public_keys: Vec<String>,
            threshold: usize,
        }
        let network = network.as_str();
        let unknown = format!("signers.json pins no policy for {network}");
        let mut networks: BTreeMap<String, Network> =
            serde_json::from_str(NETWORKS).expect(&unknown);
        let found = networks.remove(network).expect(&unknown);
        let versions = [WireVersion::V2, WireVersion::V1];
        assert_eq!(found.urls.len(), versions.len(), "{unknown}");
        let urls = found
            .urls
            .into_iter()
            .zip(versions)
            .map(|(url, wire)| PolicyUrl {
                url,
                wire: Some(wire),
            })
            .collect();
        let keys = found
            .public_keys
            .iter()
            .map(|key| hex::decode(key).ok()?.try_into().ok())
            .collect::<Option<_>>()
            .expect(&unknown);
        PolicySigners::new(network, keys, found.threshold)
            .and_then(|signers| Self::published_at(urls, signers))
            .expect(&unknown)
    }

    #[cfg(test)]
    pub(crate) fn for_versions(
        v2_url: impl Into<String>,
        v1_url: impl Into<String>,
        signers: PolicySigners,
    ) -> Result<Self, TeeError> {
        Self::published_at(
            vec![
                PolicyUrl {
                    url: v2_url.into(),
                    wire: Some(WireVersion::V2),
                },
                PolicyUrl {
                    url: v1_url.into(),
                    wire: Some(WireVersion::V1),
                },
            ],
            signers,
        )
    }
}

#[cfg(test)]
pub(crate) trait FixtureSession {
    /// A session trusting the fixture root in place of the AWS root.
    fn session(&self) -> TeeSession;
}

#[cfg(test)]
impl FixtureSession for NitroFixture {
    fn session(&self) -> TeeSession {
        TeeSession::new(self.policy().clone().into()).trusting(self.anchors())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signers_json_pins_exactly_the_tee_networks() {
        for network in TeeNetwork::ALL {
            assert_eq!(network.as_str().parse::<TeeNetwork>().unwrap(), network);
            let policy = SignedTeePolicy::for_network(network);
            let name = network.as_str();
            let files = [
                (WireVersion::V2, format!("/v2/{name}.json")),
                (WireVersion::V1, format!("/{name}.json")),
            ];
            assert_eq!(policy.urls.len(), files.len());
            for (entry, (wire, file)) in policy.urls.iter().zip(files) {
                assert_eq!(entry.wire, Some(wire));
                assert!(
                    entry.url.ends_with(&format!("/tee-policy{file}")),
                    "{}",
                    entry.url
                );
            }
        }
        let pinned: BTreeMap<String, serde_json::Value> = serde_json::from_str(NETWORKS).unwrap();
        assert_eq!(pinned.len(), TeeNetwork::ALL.len());
        for unpinned in ["", "Mainnet", "localnet"] {
            assert!(matches!(
                unpinned.parse::<TeeNetwork>(),
                Err(TeeError::Policy(_))
            ));
        }
    }
}

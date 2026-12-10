//! The two Photon JSON-RPC calls of indexed resolution, with private types for
//! the fields the server reads.

use std::time::Duration;

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{capped::read_capped, egress::Egress, Error};

pub(super) const GET_MERKLE_PROOFS: &str = "getMerkleProofs";
pub(super) const GET_NON_INCLUSION_PROOFS: &str = "getNonInclusionProofs";

/// Limit for one Photon call.
const PHOTON_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest Photon response the server reads. The widest merge's 52
/// non-inclusion proofs take about 100 KiB.
const MAX_RESPONSE: usize = 2 << 20;

/// Photon's base URL; each call posts to `<url>/<method>`.
pub struct Photon {
    url: String,
    http: reqwest::Client,
}

/// A 32-byte value in base58, as Photon and the indexed request encode
/// hashes, commitments, nullifiers and tree addresses.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(super) struct Hash(pub [u8; 32]);

impl TryFrom<String> for Hash {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        bs58::decode(value)
            .into_vec()
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Self)
            .ok_or("not 32 bytes of base58")
    }
}

#[derive(Deserialize)]
pub(super) struct Proofs<T> {
    pub context: Context,
    pub proofs: Vec<T>,
}

#[derive(Deserialize)]
pub(super) struct Context {
    pub slot: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MerkleContext {
    pub tree_type: u16,
    pub tree: String,
}

/// The root every proof of one tree must share.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Anchor {
    pub root: Hash,
    pub root_seq: u64,
    pub root_index: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StateProof {
    pub leaf: Hash,
    pub merkle_context: MerkleContext,
    pub path: Vec<Hash>,
    pub leaf_index: u64,
    #[serde(flatten)]
    pub anchor: Anchor,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct NullifierProof {
    pub leaf: Hash,
    pub merkle_context: MerkleContext,
    pub path: Vec<Hash>,
    pub low_element: Hash,
    pub low_element_index: u64,
    pub high_element: Hash,
    #[serde(flatten)]
    pub anchor: Anchor,
}

#[derive(Serialize)]
struct Call<'a> {
    jsonrpc: &'static str,
    id: &'static str,
    method: &'static str,
    params: Params<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Params<'a> {
    tree_account: &'a str,
    leaves: Vec<String>,
}

#[derive(Deserialize)]
struct Reply<T> {
    jsonrpc: String,
    id: String,
    result: Option<T>,
    error: Option<RpcError>,
}

/// Photon's message is dropped: only the code reaches the client.
#[derive(Deserialize)]
struct RpcError {
    code: i64,
}

impl Photon {
    /// The client follows no redirect: the configured URL is the indexer,
    /// and a redirect would carry the request, and any API key in the URL,
    /// to another host.
    pub fn new(url: String, egress: &Egress) -> Result<Self, String> {
        let http = egress
            .client(&url)?
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("indexer client: {e}"))?;
        Ok(Self { url, http })
    }

    /// The proofs of `leaves` in `tree`, in the order of `leaves`.
    pub(super) async fn proofs<T: DeserializeOwned>(
        &self,
        method: &'static str,
        tree: &str,
        leaves: &[[u8; 32]],
    ) -> Result<Proofs<T>, Error> {
        let mut url = reqwest::Url::parse(&self.url)
            .map_err(|_| unavailable("the indexer URL does not parse"))?;
        url.path_segments_mut()
            .map_err(|()| unavailable("the indexer URL takes no path"))?
            .pop_if_empty()
            .push(method);
        let call = Call {
            jsonrpc: "2.0",
            id: method,
            method,
            params: Params {
                tree_account: tree,
                leaves: leaves
                    .iter()
                    .map(|leaf| bs58::encode(leaf).into_string())
                    .collect(),
            },
        };
        // Without the URL: it may carry the indexer's API key, and the
        // message reaches the client.
        let failed = |error: reqwest::Error| {
            unavailable(format!("{method} failed, {}", error.without_url()))
        };
        let response = self
            .http
            .post(url)
            .timeout(PHOTON_TIMEOUT)
            .json(&call)
            .send()
            .await
            .map_err(failed)?;
        if !response.status().is_success() {
            return Err(unavailable(format!(
                "{method} answered {}",
                response.status()
            )));
        }
        let body = read_capped(response, MAX_RESPONSE)
            .await
            .map_err(failed)?
            .ok_or_else(|| unavailable(format!("{method} answered too much")))?;
        let reply: Reply<Proofs<T>> = serde_json::from_slice(&body).map_err(|_| {
            Error::IndexerProofInvalid(format!("the {method} response does not parse"))
        })?;
        if reply.jsonrpc != "2.0" || reply.id != method {
            return Err(unavailable(format!("{method} answered another call")));
        }
        if let Some(error) = reply.error {
            return Err(unavailable(format!(
                "{method} answered error {}",
                error.code
            )));
        }
        reply
            .result
            .ok_or_else(|| unavailable(format!("{method} answered no result")))
    }
}

fn unavailable(message: impl Into<String>) -> Error {
    Error::IndexerUnavailable(message.into())
}

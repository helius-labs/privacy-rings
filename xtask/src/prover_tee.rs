//! The prover policy `tee-check` and `loadtest` take.

use std::{fs, path::Path};

use anyhow::{Context, Result};
use spr_client::prover::{
    tee::{SignedTeePolicy, TeeNetwork, TeePolicy},
    ProverClient,
};

/// A network's signed policy, or the fixed pins of a policy file for a prover
/// outside every signed policy.
#[derive(Clone, Debug, PartialEq)]
pub enum ProverTee {
    Network(TeeNetwork),
    Fixed(TeePolicy),
}

impl ProverTee {
    pub fn network(name: &str) -> Result<Self> {
        Ok(Self::Network(name.parse()?))
    }

    /// A bare policy or its `{ "deployment": ... }` pin file.
    pub fn file(path: &Path) -> Result<Self> {
        let json =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        TeePolicy::from_file_json(&json)
            .map(Self::Fixed)
            .with_context(|| format!("policy {}", path.display()))
    }

    pub fn apply(self, prover: ProverClient) -> ProverClient {
        match self {
            Self::Network(network) => prover.with_tee(SignedTeePolicy::for_network(network)),
            Self::Fixed(policy) => prover.with_fixed_tee(policy),
        }
    }
}

//! `local` mode: the secrets come from the environment.

use zeroize::Zeroizing;

use super::{secret_from_hex, Secrets};

impl Secrets {
    /// `PROVER_HPKE_SEED`, else 32 random bytes, and `PROVER_ATTESTER_KEY`.
    pub fn from_env() -> Result<Self, String> {
        let hpke_seed = match std::env::var("PROVER_HPKE_SEED") {
            Ok(value) => secret_from_hex("PROVER_HPKE_SEED", &value)?,
            Err(_) => {
                let mut seed = Zeroizing::new([0u8; 32]);
                getrandom::fill(seed.as_mut()).map_err(|e| format!("no OS randomness: {e}"))?;
                seed
            }
        };
        let attester_key = std::env::var("PROVER_ATTESTER_KEY")
            .map_err(|_| "PROVER_ATTESTER_KEY is not set".to_string())
            .and_then(|value| secret_from_hex("PROVER_ATTESTER_KEY", &value))?;
        Ok(Self {
            hpke_seed,
            attester_key,
        })
    }
}

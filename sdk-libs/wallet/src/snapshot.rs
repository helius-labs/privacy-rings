//! A prepared transaction as a string an application keeps across a restart.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use solana_message::VersionedMessage;
use spr_client::UnsignedMessage;

use crate::{
    cache::CachedOutput,
    error::{invalid, WalletError},
    operation::{Operation, OutputOpening},
    prepared::PreparedTransaction,
    submission::mark_sent,
    wallet::Wallet,
};

/// The snapshot format [`Wallet::restore_prepared_transaction`] reads.
const SNAPSHOT_VERSION: u8 = 3;
/// Longer snapshots are refused before they are parsed.
const MAX_SNAPSHOT_BYTES: usize = 1_000_000;

#[derive(Serialize, Deserialize)]
pub(crate) struct Envelope {
    pub(crate) payload: String,
    tag: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct SavedTransaction {
    version: u8,
    operation: Operation,
    message: Vec<u8>,
    last_valid_block_height: u64,
    spends: Vec<[u8; 32]>,
    openings: Vec<OutputOpening>,
    cached_output: Option<CachedOutput>,
    cache_inputs: Vec<CachedOutput>,
}

impl Wallet {
    /// Versioned, wallet-authenticated snapshot. Contains private amounts and
    /// blindings: store securely with the run and submission signatures.
    pub fn export_prepared_transaction(
        &self,
        pending: &PreparedTransaction,
    ) -> Result<String, WalletError> {
        self.own(pending)?;
        let state = SavedTransaction {
            version: SNAPSHOT_VERSION,
            operation: pending.operation.clone(),
            message: pending.message.serialize(),
            last_valid_block_height: pending.last_valid_block_height,
            spends: pending.spends.clone(),
            openings: pending.openings.clone(),
            cached_output: pending.cached_output.clone(),
            cache_inputs: pending.cache_inputs.clone(),
        };
        let payload = serde_json::to_string(&state)
            .map_err(|_| invalid("cannot serialize prepared transaction"))?;
        let mut mac = self.state_mac();
        mac.update(payload.as_bytes());
        serde_json::to_string(&Envelope {
            payload,
            tag: mac.finalize().into_bytes().to_vec(),
        })
        .map_err(|_| invalid("cannot serialize prepared transaction"))
    }

    /// Restore before allowing new spends. Restored reservations stay until
    /// explicitly released or the transaction outcome is settled; expiry alone
    /// does not establish that an interrupted submission failed.
    pub fn restore_prepared_transaction(
        &self,
        snapshot: String,
    ) -> Result<PreparedTransaction, WalletError> {
        if snapshot.len() > MAX_SNAPSHOT_BYTES {
            return Err(invalid("snapshot too large"));
        }
        let envelope: Envelope =
            serde_json::from_str(&snapshot).map_err(|_| invalid("invalid snapshot"))?;
        let mut mac = self.state_mac();
        mac.update(envelope.payload.as_bytes());
        mac.verify_slice(&envelope.tag)
            .map_err(|_| invalid("snapshot authentication failed"))?;
        let state: SavedTransaction =
            serde_json::from_str(&envelope.payload).map_err(|_| invalid("invalid snapshot"))?;
        if state.version != SNAPSHOT_VERSION {
            return Err(invalid("unsupported snapshot version"));
        }
        let message: VersionedMessage = wincode::deserialize_exact(&state.message)
            .map_err(|_| invalid("invalid saved message"))?;
        let mut pending = self.proved(
            state.operation,
            UnsignedMessage {
                message,
                last_valid_block_height: state.last_valid_block_height,
            },
        );
        // An interrupted submission may have sent it.
        mark_sent(pending.form());
        pending.openings = state.openings;
        pending.cached_output = state.cached_output;
        pending.cache_inputs = state.cache_inputs;
        self.reserve_until(pending, state.spends, u64::MAX)
    }

    fn state_mac(&self) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.keys.nullifier.secret().as_ref())
            .expect("HMAC accepts all key lengths");
        mac.update(b"spr-mobile/prepared/v2/8ae430a1");
        mac.update(&self.origin);
        mac
    }
}

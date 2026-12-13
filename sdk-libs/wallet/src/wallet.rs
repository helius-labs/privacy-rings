//! A private wallet for SOL and SPL tokens whose Solana key never enters
//! this library.
//!
//! The application's signer (a platform keystore, a wallet adapter, a remote
//! custodian) signs two kinds of bytes:
//!
//! 1. once, the Zolana derivation message from [`derivation_message`]. The
//!    signature is the seed of the wallet's nullifier and viewing keys, which
//!    stay in this process for reading notes and building proof requests. An
//!    application that saved them with [`Wallet::export_keys`] opens the
//!    wallet from them instead, without a signature.
//! 2. each [`PreparedTransaction::message_bytes`], the v1 Solana message this
//!    library built, proved and returned unsigned.
//!
//! The wallet keeps no chain state between calls. Balances, spends and history
//! read the wallet's notes from the indexer when they run, so they see a
//! spend by another client, or by the last transaction, as soon as the
//! indexer has it.
//!
//! Every proof comes from the prover at [`WalletConfig::prover_url`], which
//! the Zolana SDK's prover client asks through the application's transport.
//! The shielded pool takes a proof only with that prover's signature over
//! it, so nothing is proved on the device. The client verifies each proof
//! against the pinned verifying key before the wallet builds the message.

use crate::asset::Assets;
use balance::RecentRead;
use prepared::Reservations;
use solana_pubkey::Pubkey;
use spr_client::{
    prover::{ProveRequest, ProvingKeySet},
    ClientError, IndexerPollConfig, Proof, Prover, ProverClient, SolanaRpc, SprClient,
};
use spr_keypair::{NullifierKey, ShieldedAddress, ViewingKey};
use spr_transaction::LocalShieldedKeys;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

mod account;
mod balance;
mod cache;
mod deposit;
mod history;
mod lookup;
mod merge;
mod notes;
mod prepared;
mod spend;
mod submission;
mod types;
mod util;
pub use account::{derivation_message, RegistrationStatus, WalletConfig, WalletKeys};
pub use balance::{SpendLimit, TokenBalance, UnresolvedAssets, WalletOverview};
pub use cache::{CacheTarget, CachedOutput};
pub use notes::SpendableNote;
pub use prepared::PreparedTransaction;
pub use types::{Operation, Output, OutputOpening};

/// A private wallet. It holds its keys, the asset ids of the mints it has
/// named and the notes its prepared spends reserve, and reads everything else
/// from the chain and the indexer when asked.
pub struct Wallet {
    owner: Pubkey,
    address: ShieldedAddress,
    keys: LocalShieldedKeys,
    /// Completes the spent inputs' nullifiers when proving.
    nullifier_key: NullifierKey,
    viewing_key: ViewingKey,
    /// SOL and the mints the wallet knows.
    assets: Mutex<Assets>,
    reservations: Mutex<Reservations>,
    /// [`WalletConfig::max_spend_inputs`].
    max_spend_inputs: usize,
    /// [`WalletConfig::reuse_notes_ms`]; zero reads before every spend.
    reuse_notes: Duration,
    /// The last read, for the spends within `reuse_notes` of it.
    recent: Mutex<Option<RecentRead>>,
    /// Confirmed block timestamps, and the slots the RPC had none for,
    /// shared by activity and lookup.
    block_times: Mutex<HashMap<u64, history::BlockTime>>,
    /// How a send whose response was lost is looked up: [`submission::SEND_LOOKUP`].
    send_lookup: IndexerPollConfig,
    /// Default whole-transaction priority fee in lamports.
    priority_fee: Option<u64>,
    recovery_domain: String,
    /// The SDK's prover client of [`WalletConfig::prover_url`], the client's too.
    prover: Arc<ProverClient>,
    client: SprClient<SolanaRpc>,
}

/// The wallet's prover as the client's own, so both prove through one.
struct SharedProver(Arc<ProverClient>);

impl Prover for SharedProver {
    fn prove(&self, request: &dyn ProveRequest) -> Result<Proof, ClientError> {
        self.0.prove(request)
    }

    fn key_set(&self) -> Option<&ProvingKeySet> {
        self.0.key_set()
    }
}

#[cfg(test)]
mod tests;

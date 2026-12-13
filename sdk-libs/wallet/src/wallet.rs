//! A private wallet for SOL and SPL tokens whose Solana key never enters
//! this library.
//!
//! The application's signer (a platform keystore, a wallet adapter, a remote
//! custodian) signs two kinds of bytes:
//!
//! 1. once, the Zolana derivation message from [`derivation_message`]. The
//!    signature is the seed of the wallet's nullifier and viewing keys, which
//!    stay in this process for reading UTXOs and building proof requests. An
//!    application that saved them with [`Wallet::export_keys`] opens the
//!    wallet from them instead, without a signature.
//! 2. each [`PreparedTransaction::message`], the v1 Solana message this
//!    library built, proved and returned unsigned.
//!
//! The wallet keeps no balance between calls. Balances, spends and history
//! read the wallet's UTXOs from the indexer when they run, so they see a
//! spend by another client, or by the last transaction, as soon as the
//! indexer has it. Only a spend within [`WalletConfig::reuse_utxos_ms`] of a
//! read selects from that read.
//!
//! Every proof comes from the prover at [`WalletConfig::prover_url`], which
//! the Zolana SDK's prover client asks through the application's transport.
//! The shielded pool takes a proof only with that prover's signature over
//! it, so nothing is proved on the device. The client verifies each proof
//! against the pinned verifying key before the wallet builds the message.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

use reservations::Reservations;
use scan::RecentRead;
use solana_pubkey::Pubkey;
use spr_client::{
    prover::{ProveRequest, ProvingKeySet},
    ClientError, IndexerPollConfig, Proof, Prover, ProverClient, SolanaRpc, SprClient,
};
use spr_keypair::{NullifierKey, ShieldedAddress, ViewingKey};
use spr_transaction::LocalShieldedKeys;

use crate::{
    asset::{Asset, Assets},
    error::WalletError,
};

mod account;
mod balance;
mod block_time;
mod cache;
mod deposit;
mod lookup;
mod merge;
mod operation;
mod prepared;
mod reservations;
mod scan;
mod snapshot;
mod spend;
mod submission;
mod utxos;
pub use account::{derivation_message, RegistrationStatus, WalletConfig, WalletKeys};
pub use balance::{SpendLimit, TokenBalance, UnresolvedAssets, WalletOverview};
pub use cache::{CacheTarget, CachedOutput};
pub use operation::{Operation, Output, OutputOpening};
pub use prepared::{PreparedTransaction, TransactionSignature};
pub use utxos::SpendableUtxo;

/// A private wallet. It holds its keys, the asset ids of the mints it has
/// named and the UTXOs its prepared spends reserve, and reads everything else
/// from the chain and the indexer when asked.
///
/// A call that selects UTXOs (a spend, a merge) takes `&mut self`: nothing
/// else may select or reserve between its selection and its reservation.
/// Every other call takes `&self` and may run beside the others.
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
    /// [`WalletConfig::reuse_utxos_ms`]; zero reads before every spend.
    reuse_utxos: Duration,
    /// The last read, for the spends within `reuse_utxos` of it.
    recent: Mutex<Option<RecentRead>>,
    /// Confirmed block timestamps, and the slots the RPC had none for,
    /// shared by activity and lookup.
    block_times: Mutex<HashMap<u64, block_time::BlockTime>>,
    /// How a send whose response was lost is looked up: [`submission::SEND_LOOKUP`].
    send_lookup: IndexerPollConfig,
    /// Default whole-transaction priority fee in lamports.
    priority_fee: Option<u64>,
    /// The RPC and indexer URLs, without their queries, that a prepared
    /// transaction's snapshot is bound to.
    recovery_domain: String,
    /// The SDK's prover client of [`WalletConfig::prover_url`], the client's too.
    prover: Arc<ProverClient>,
    client: SprClient<SolanaRpc>,
}

impl Wallet {
    /// SOL for `None`, otherwise a configured or discovered mint.
    fn asset(&self, mint: Option<String>) -> Result<Asset, WalletError> {
        self.assets().resolve(&self.client, mint.as_deref())
    }

    fn assets(&self) -> MutexGuard<'_, Assets> {
        lock(&self.assets)
    }

    fn recent(&self) -> MutexGuard<'_, Option<RecentRead>> {
        lock(&self.recent)
    }

    fn block_times(&self) -> MutexGuard<'_, HashMap<u64, block_time::BlockTime>> {
        lock(&self.block_times)
    }

    fn reservations(&self) -> MutexGuard<'_, Reservations> {
        lock(&self.reservations)
    }
}

/// Both, `first` on a thread of its own while `second` runs here: the
/// network calls of a spend that need nothing from each other.
fn beside<A: Send, B>(first: impl FnOnce() -> A + Send, second: impl FnOnce() -> B) -> (A, B) {
    thread::scope(|scope| {
        let first = scope.spawn(first);
        let second = second();
        let first = first
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (first, second)
    })
}

/// The guard of `mutex` whether or not a holder panicked: every holder
/// leaves the wallet's state whole.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

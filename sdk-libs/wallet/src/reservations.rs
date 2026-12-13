//! The UTXOs prepared transactions hold until their outcome is known.

use std::{
    collections::{HashMap, HashSet},
    sync::MutexGuard,
};

use spr_client::Rpc;
use spr_transaction::WalletUtxo;

use crate::{
    error::{invalid, WalletError},
    prepared::PreparedTransaction,
    wallet::Wallet,
};

/// UTXOs reserved by prepared spends. The next spend selects other UTXOs
/// until a spend's outcome is known, it is released, or it is past its
/// `last_valid_block_height`, when it can no longer land.
#[derive(Default)]
pub(crate) struct Reservations {
    next_id: u64,
    pub(crate) reserved: HashMap<u64, Reservation>,
}

pub(crate) struct Reservation {
    message: Vec<u8>,
    pub(crate) spends: Vec<[u8; 32]>,
    /// Exclude the cached output's tree copy from later merge rounds.
    cached_output: Option<[u8; 32]>,
    pub(crate) until: u64,
}

impl Reservations {
    /// The id of the next prepared transaction.
    pub(crate) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    /// Whether another prepared transaction holds a UTXO `pending` spends.
    fn held_by_another(&self, pending: &PreparedTransaction) -> bool {
        self.reserved.iter().any(|(id, held)| {
            *id != pending.id
                && held
                    .spends
                    .iter()
                    .any(|spend| pending.spends.contains(spend))
        })
    }

    /// `pending`, holding `held`.
    fn hold(&mut self, mut pending: PreparedTransaction, held: Reservation) -> PreparedTransaction {
        // Restoring the same message is idempotent. Sharing inputs does not
        // make two different transactions the same pending submission.
        if let Some((&id, _)) = self
            .reserved
            .iter()
            .find(|(_, other)| other.message == held.message)
        {
            pending.id = id;
        }
        pending.spends = held.spends.clone();
        self.reserved.insert(pending.id, held);
        pending
    }

    /// Whether any can stop being able to land.
    fn expires(&self) -> bool {
        self.reserved.values().any(|held| held.until != u64::MAX)
    }

    /// Forget those that can no longer land at block `height`; whether any
    /// was.
    fn expire(&mut self, height: u64) -> bool {
        let held = self.reserved.len();
        self.reserved.retain(|_, held| held.until >= height);
        self.reserved.len() != held
    }

    /// The nullifiers prepared spends and merges take as inputs.
    fn inputs(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.reserved
            .values()
            .flat_map(|held| held.spends.iter().copied())
    }

    /// [`Self::inputs`], and the tree copies of cached outputs.
    fn held(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        let cached = self.reserved.values().filter_map(|held| held.cached_output);
        self.inputs().chain(cached)
    }
}

/// The last block height `pending` holds its UTXOs at: its own last valid
/// one, and no end for a cached merge or a spend of cached outputs.
fn expiry(pending: &PreparedTransaction) -> u64 {
    if pending.cached_output.is_some() || !pending.cache_inputs.is_empty() {
        u64::MAX
    } else {
        pending.last_valid_block_height
    }
}

/// The keys UTXOs are reserved by.
pub(crate) fn nullifiers(utxos: &[WalletUtxo]) -> Vec<[u8; 32]> {
    utxos.iter().map(|utxo| utxo.nullifier).collect()
}

impl Wallet {
    /// `pending`, reserving the UTXOs with `spends` as nullifiers until it
    /// can no longer land.
    pub(crate) fn reserve(
        &self,
        pending: PreparedTransaction,
        spends: Vec<[u8; 32]>,
    ) -> Result<PreparedTransaction, WalletError> {
        let until = expiry(&pending);
        self.reserve_until(pending, spends, until)
    }

    pub(crate) fn reserve_until(
        &self,
        pending: PreparedTransaction,
        spends: Vec<[u8; 32]>,
        until: u64,
    ) -> Result<PreparedTransaction, WalletError> {
        let held = self.reservation(&pending, spends, until)?;
        Ok(self.reservations().hold(pending, held))
    }

    /// `refreshed`, reserving the UTXOs of `pending`, which it replaces,
    /// unless another prepared transaction holds one. The check and the
    /// reservation are one step: two refreshes cannot both pass it.
    pub(crate) fn reserve_again(
        &self,
        pending: &PreparedTransaction,
        refreshed: PreparedTransaction,
    ) -> Result<PreparedTransaction, WalletError> {
        let until = expiry(&refreshed);
        let held = self.reservation(&refreshed, pending.spends.clone(), until)?;
        let mut reservations = self.unexpired()?;
        if reservations.held_by_another(pending) {
            return Err(invalid(
                "another prepared transaction holds this one's UTXOs; prepare it again",
            ));
        }
        Ok(reservations.hold(refreshed, held))
    }

    /// What `pending` holds with `spends` as nullifiers, up to `until`.
    fn reservation(
        &self,
        pending: &PreparedTransaction,
        spends: Vec<[u8; 32]>,
        until: u64,
    ) -> Result<Reservation, WalletError> {
        let cached_output = pending
            .cached_output
            .as_ref()
            .map(|output| Ok::<_, WalletError>(output.utxo(&self.owner, &self.keys)?.nullifier))
            .transpose()?;
        for output in &pending.cache_inputs {
            output.utxo(&self.owner, &self.keys)?;
        }
        Ok(Reservation {
            message: pending.message(),
            spends,
            cached_output,
            until,
        })
    }

    /// Release the UTXOs `pending` reserves, so the next spend can select
    /// them: for a prepared spend that will not be sent, such as one the user
    /// declined. [`Self::submit`] and [`Self::confirm`] do this once the
    /// outcome is known.
    pub fn release(&self, pending: &PreparedTransaction) {
        self.reservations().reserved.remove(&pending.id);
    }

    /// The nullifiers of the UTXOs prepared spends and merges reserve, the
    /// tree copies of their cached outputs included.
    pub(crate) fn reserved(&self) -> Result<HashSet<[u8; 32]>, WalletError> {
        Ok(self.unexpired()?.held().collect())
    }

    /// The nullifiers prepared spends and merges take as inputs.
    pub(crate) fn reserved_inputs(&self) -> Result<HashSet<[u8; 32]>, WalletError> {
        Ok(self.unexpired()?.inputs().collect())
    }

    /// The reservations, without those past their last valid block height:
    /// those transactions can no longer land. A read from before one expired
    /// is forgotten: it may hold what that transaction spent, if it landed.
    fn unexpired(&self) -> Result<MutexGuard<'_, Reservations>, WalletError> {
        let reservations = self.reservations();
        if !reservations.expires() {
            return Ok(reservations);
        }
        // Not held across the read.
        drop(reservations);
        let height = self.client.get_block_height()?;
        let mut reservations = self.reservations();
        if reservations.expire(height) {
            self.recent().forget();
        }
        Ok(reservations)
    }
}

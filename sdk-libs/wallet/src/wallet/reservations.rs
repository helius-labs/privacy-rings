//! The UTXOs prepared transactions hold until their outcome is known.

use std::{
    collections::{HashMap, HashSet},
    sync::MutexGuard,
};

use spr_client::Rpc;
use spr_transaction::WalletUtxo;

use super::{prepared::PreparedTransaction, Wallet};
use crate::error::WalletError;

/// UTXOs reserved by prepared spends. The next spend selects other UTXOs
/// until a spend's outcome is known, it is released, or it is past its
/// `last_valid_block_height`, when it can no longer land.
#[derive(Default)]
pub(super) struct Reservations {
    next_id: u64,
    pub(super) reserved: HashMap<u64, Reservation>,
}

pub(super) struct Reservation {
    message: Vec<u8>,
    pub(super) spends: Vec<[u8; 32]>,
    /// Exclude the cached output's tree copy from later merge rounds.
    cached_output: Option<[u8; 32]>,
    pub(super) until: u64,
}

impl Reservations {
    /// The id of the next prepared transaction.
    pub(super) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }
}

/// The keys UTXOs are reserved by.
pub(super) fn nullifiers(utxos: &[WalletUtxo]) -> Vec<[u8; 32]> {
    utxos.iter().map(|utxo| utxo.nullifier).collect()
}

impl Wallet {
    /// `pending`, reserving the UTXOs with `spends` as nullifiers until it
    /// can no longer land.
    pub(super) fn reserve(
        &self,
        pending: PreparedTransaction,
        spends: Vec<[u8; 32]>,
    ) -> Result<PreparedTransaction, WalletError> {
        let until = if pending.cached_output.is_some() || !pending.cache_inputs.is_empty() {
            u64::MAX
        } else {
            pending.last_valid_block_height
        };
        self.reserve_until(pending, spends, until)
    }

    pub(super) fn reserve_until(
        &self,
        mut pending: PreparedTransaction,
        spends: Vec<[u8; 32]>,
        until: u64,
    ) -> Result<PreparedTransaction, WalletError> {
        let cached_output = pending
            .cached_output
            .as_ref()
            .map(|output| self.cached_utxo(output).map(|utxo| utxo.nullifier))
            .transpose()?;
        for output in &pending.cache_inputs {
            self.cached_utxo(output)?;
        }
        let message = pending.message();
        let mut reservations = self.reservations();
        // Restoring the same message is idempotent. Sharing inputs does not
        // make two different transactions the same pending submission.
        if let Some((&id, _)) = reservations
            .reserved
            .iter()
            .find(|(_, held)| held.message == message)
        {
            pending.id = id;
        }
        reservations.reserved.insert(
            pending.id,
            Reservation {
                message,
                spends: spends.clone(),
                cached_output,
                until,
            },
        );
        pending.spends = spends;
        Ok(pending)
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
    pub(super) fn reserved(&self) -> Result<HashSet<[u8; 32]>, WalletError> {
        Ok(self
            .unexpired()?
            .reserved
            .values()
            .flat_map(|held| held.spends.iter().copied().chain(held.cached_output))
            .collect())
    }

    /// The nullifiers prepared spends and merges take as inputs.
    pub(super) fn reserved_inputs(&self) -> Result<HashSet<[u8; 32]>, WalletError> {
        Ok(self
            .unexpired()?
            .reserved
            .values()
            .flat_map(|held| held.spends.iter().copied())
            .collect())
    }

    /// The reservations, without those past their last valid block height:
    /// those transactions can no longer land.
    fn unexpired(&self) -> Result<MutexGuard<'_, Reservations>, WalletError> {
        let reservations = self.reservations();
        if reservations.reserved.is_empty() {
            return Ok(reservations);
        }
        // Not held across the read.
        drop(reservations);
        let height = self.client.get_block_height()?;
        let mut reservations = self.reservations();
        reservations.reserved.retain(|_, held| held.until >= height);
        Ok(reservations)
    }
}

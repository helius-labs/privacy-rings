//! The UTXOs prepared transactions hold until their outcome is known.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, MutexGuard},
};

use spr_client::Rpc;
use spr_transaction::{SpendableDecryptionResult, WalletUtxo};

use crate::{
    error::{invalid, WalletError},
    prepared::PreparedTransaction,
    submission::Sent,
    wallet::Wallet,
};

/// UTXOs reserved by prepared spends, and held by the ones being prepared.
/// The next spend selects other UTXOs until a spend's outcome is known, it
/// is released, or it is past its `last_valid_block_height`, when it can no
/// longer land.
#[derive(Default)]
pub(crate) struct Reservations {
    /// By [`PreparedTransaction::key`]: a transaction, the ones refreshed
    /// from it and the ones restored from its snapshots hold one.
    pub(crate) reserved: HashMap<[u8; 32], Reservation>,
    /// The nullifiers each transaction being prepared selected.
    selected: HashMap<u64, Vec<[u8; 32]>>,
    selections: u64,
}

pub(crate) struct Reservation {
    /// What is known of sending the transaction with each blockhash it is
    /// held under, the latest last.
    forms: Vec<Sent>,
    pub(crate) spends: Vec<[u8; 32]>,
    /// Exclude the cached output's tree copy from later merge rounds.
    cached_output: Option<[u8; 32]>,
    pub(crate) until: u64,
}

impl Reservations {
    /// Whether another transaction, prepared or being prepared, holds a UTXO
    /// `pending` spends.
    fn held_by_another(&self, pending: &PreparedTransaction) -> bool {
        let own = pending.key();
        let others = self
            .reserved
            .iter()
            .filter(|(key, _)| **key != own)
            .map(|(_, held)| &held.spends);
        others
            .chain(self.selected.values())
            .flatten()
            .any(|spend| pending.spends.contains(spend))
    }

    /// `pending`, holding `held`: for no shorter than it held its UTXOs
    /// before.
    fn hold(
        &mut self,
        mut pending: PreparedTransaction,
        mut held: Reservation,
    ) -> PreparedTransaction {
        let key = pending.key();
        if let Some(mut before) = self.reserved.remove(&key) {
            held.until = held.until.max(before.until);
            let again = |form: &Sent| held.forms.iter().any(|new| Arc::ptr_eq(new, form));
            before.forms.retain(|form| !again(form));
            before.forms.append(&mut held.forms);
            held.forms = before.forms;
        }
        pending.spends = held.spends.clone();
        self.reserved.insert(key, held);
        pending
    }

    /// `pending` holds its UTXOs no more: the chain refused it. They stay
    /// held for one refreshed from it since, which is still to be sent, and
    /// for one that may land with another blockhash.
    pub(crate) fn release_refused(&mut self, pending: &PreparedTransaction) {
        let key = pending.key();
        let Some(held) = self.reserved.get_mut(&key) else {
            return;
        };
        let Some(at) = held.forms.iter().position(|form| is(form, pending)) else {
            return;
        };
        held.forms.remove(at);
        let refreshed_since = at < held.forms.len();
        if !refreshed_since && !held.forms.iter().any(|form| form.may_land()) {
            self.reserved.remove(&key);
        }
    }

    /// Hold `inputs` for a transaction being prepared. Returns the key.
    fn select(&mut self, inputs: &[WalletUtxo]) -> u64 {
        self.selections += 1;
        self.selected.insert(self.selections, nullifiers(inputs));
        self.selections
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

    /// The nullifiers spends and merges take as inputs, prepared or being
    /// prepared.
    fn inputs(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        let reserved = self.reserved.values().map(|held| &held.spends);
        reserved.chain(self.selected.values()).flatten().copied()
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

/// Whether `form` is `pending` with its blockhash.
fn is(form: &Sent, pending: &PreparedTransaction) -> bool {
    Arc::ptr_eq(form, &pending.sent)
}

/// The keys UTXOs are reserved by.
pub(crate) fn nullifiers(utxos: &[WalletUtxo]) -> Vec<[u8; 32]> {
    utxos.iter().map(|utxo| utxo.nullifier).collect()
}

/// The UTXOs a transaction being prepared selected, held until this is
/// dropped: by then the prepared transaction reserves them, or preparing it
/// failed.
pub(crate) struct Hold<'a> {
    wallet: &'a Wallet,
    id: u64,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.wallet.reservations().selected.remove(&self.id);
    }
}

/// UTXOs a transaction being prepared selected, and what holds them.
pub(crate) type Selected<'a> = (Vec<WalletUtxo>, Hold<'a>);

impl Wallet {
    /// The UTXOs `pick` takes of the wallet's, without those reserved. They
    /// are held in the step that picks them: calls that select at the same
    /// time take different UTXOs.
    pub(crate) fn select(
        &self,
        pick: impl Fn(
            &SpendableDecryptionResult,
            &HashSet<[u8; 32]>,
        ) -> Result<Vec<WalletUtxo>, WalletError>,
    ) -> Result<Selected<'_>, WalletError> {
        loop {
            let (utxos, began) = self.recent_utxos()?;
            let mut reservations = self.unexpired()?;
            // A transaction got an outcome during the read, which may hold
            // what it spent: read again.
            if !self.recent().stands(began) {
                continue;
            }
            let reserved = reservations.held().collect();
            let inputs = pick(&utxos, &reserved)?;
            return Ok(self.selected(&mut reservations, inputs));
        }
    }

    /// The cached outputs' `utxos`, held in the step that finds no prepared
    /// transaction spending one.
    pub(crate) fn select_cached(
        &self,
        utxos: Vec<WalletUtxo>,
        amount: u64,
    ) -> Result<Selected<'_>, WalletError> {
        let mut reservations = self.unexpired()?;
        let reserved: HashSet<_> = reservations.inputs().collect();
        if utxos.iter().any(|utxo| reserved.contains(&utxo.nullifier)) {
            return Err(WalletError::UtxosReserved { amount });
        }
        Ok(self.selected(&mut reservations, utxos))
    }

    fn selected(&self, reservations: &mut Reservations, inputs: Vec<WalletUtxo>) -> Selected<'_> {
        let id = reservations.select(&inputs);
        (inputs, Hold { wallet: self, id })
    }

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

    /// `refreshed`, holding the UTXOs of `pending`, which it is with another
    /// blockhash, unless another transaction holds one. The check and the
    /// reservation are one step: two refreshes cannot both pass it.
    pub(crate) fn reserve_again(
        &self,
        pending: &PreparedTransaction,
        refreshed: PreparedTransaction,
    ) -> Result<PreparedTransaction, WalletError> {
        let until = expiry(&refreshed);
        let mut held = self.reservation(&refreshed, pending.spends.clone(), until)?;
        if !is(&held.forms[0], pending) {
            held.forms.insert(0, Arc::clone(&pending.sent));
        }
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
            forms: vec![Arc::clone(&pending.sent)],
            spends,
            cached_output,
            until,
        })
    }

    /// Release the UTXOs `pending` reserves, so the next spend can select
    /// them: for a prepared spend that will not be sent, such as one the user
    /// declined. [`Self::submit`] and [`Self::confirm`] do this once the
    /// outcome is known. A transaction, the ones refreshed from it and the
    /// ones restored from its snapshots hold the same UTXOs: releasing one
    /// releases them for all, sent or not.
    pub fn release(&self, pending: &PreparedTransaction) {
        self.reservations().reserved.remove(&pending.key());
    }

    /// The nullifiers of the UTXOs prepared spends and merges reserve, the
    /// tree copies of their cached outputs included.
    pub(crate) fn reserved(&self) -> Result<HashSet<[u8; 32]>, WalletError> {
        Ok(self.unexpired()?.held().collect())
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

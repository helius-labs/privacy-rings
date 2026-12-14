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
    /// What is known of sending the transaction with each blockhash it was
    /// held under, in the order they were first held.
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

    /// Whether `pending` holds its UTXOs, with its blockhash.
    fn holds(&self, pending: &PreparedTransaction) -> bool {
        let held = self.reserved.get(&pending.key());
        held.is_some_and(|held| held.forms.iter().any(|form| is(form, pending)))
    }

    /// The transaction with `key` holds `held`: with the blockhashes it held
    /// its UTXOs under before, and for no shorter.
    fn hold(&mut self, key: [u8; 32], mut held: Reservation) {
        if let Some(before) = self.reserved.remove(&key) {
            held.until = held.until.max(before.until);
            for form in std::mem::replace(&mut held.forms, before.forms) {
                if !held.forms.iter().any(|known| Arc::ptr_eq(known, &form)) {
                    held.forms.push(form);
                }
            }
        }
        self.reserved.insert(key, held);
    }

    /// `pending` holds its UTXOs no more: the chain refused it. They stay
    /// held for one held since that is still to be sent, and for one that
    /// may land with another blockhash.
    pub(crate) fn release_refused(&mut self, pending: &PreparedTransaction) {
        let key = pending.key();
        let Some(held) = self.reserved.get(&key) else {
            return;
        };
        let Some(at) = held.forms.iter().position(|form| is(form, pending)) else {
            return;
        };
        let to_send = held.forms[at + 1..].iter().any(|form| !form.is_refused());
        if !to_send && !held.forms.iter().any(|form| form.may_land()) {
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

fn held_by_another() -> WalletError {
    invalid("another prepared transaction holds this one's UTXOs; prepare it again")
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
        mut pending: PreparedTransaction,
        spends: Vec<[u8; 32]>,
        until: u64,
    ) -> Result<PreparedTransaction, WalletError> {
        pending.spends = spends;
        let held = self.reservation(&pending, until)?;
        self.reservations().hold(pending.key(), held);
        Ok(pending)
    }

    /// `refreshed`, holding the UTXOs of `pending`, which it is with another
    /// blockhash, unless another transaction holds one. The check and the
    /// reservation are one step: two refreshes cannot both pass it.
    pub(crate) fn reserve_again(
        &self,
        pending: &PreparedTransaction,
        mut refreshed: PreparedTransaction,
    ) -> Result<PreparedTransaction, WalletError> {
        refreshed.spends = pending.spends.clone();
        let mut held = self.reservation(&refreshed, expiry(&refreshed))?;
        if !is(&held.forms[0], pending) {
            held.forms.insert(0, Arc::clone(&pending.sent));
        }
        let mut reservations = self.unexpired()?;
        if reservations.held_by_another(pending) {
            return Err(held_by_another());
        }
        reservations.hold(refreshed.key(), held);
        Ok(refreshed)
    }

    /// `pending` holds its UTXOs again if they were released since: it is
    /// sent, or was. One that never went out fails when another transaction
    /// holds one by now.
    pub(crate) fn reserve_sent(&self, pending: &PreparedTransaction) -> Result<(), WalletError> {
        if pending.spends.is_empty() || self.reservations().holds(pending) {
            return Ok(());
        }
        let held = self.reservation(pending, expiry(pending))?;
        // One that may have gone out may land whatever else holds them.
        let sent = pending.sent.is_sent();
        let mut reservations = if sent {
            self.reservations()
        } else {
            self.unexpired()?
        };
        if !sent && reservations.held_by_another(pending) {
            return Err(held_by_another());
        }
        reservations.hold(pending.key(), held);
        Ok(())
    }

    /// What `pending` holds, up to `until`.
    fn reservation(
        &self,
        pending: &PreparedTransaction,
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
            spends: pending.spends.clone(),
            cached_output,
            until,
        })
    }

    /// Release the UTXOs `pending` reserves, so the next spend can select
    /// them: for a prepared spend that will not be sent, such as one the user
    /// declined. [`Self::submit`] and [`Self::confirm`] do this once the
    /// outcome is known. A transaction, the ones refreshed from it and the
    /// ones restored from its snapshots hold the same UTXOs: releasing one
    /// releases them for all, sent or not. A later [`Self::submit`] or
    /// [`Self::confirm`] of one holds them again.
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

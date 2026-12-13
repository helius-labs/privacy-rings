//! Spends of a sponsor's cached merge outputs.

use spr_transaction::WalletUtxo;

use super::CachedOutput;
use crate::{
    asset::{mint_name, Asset},
    error::{invalid, WalletError},
    operation::Payment,
    prepared::PreparedTransaction,
    spend::within_cap,
    wallet::Wallet,
};

impl Wallet {
    /// Spend only these cache outputs. Deliberately does not silently add tree
    /// inputs: the input set stays the one the app approved for this run.
    pub fn prepare_cached_spend(
        &mut self,
        payments: Vec<Payment>,
        cached_inputs: Vec<CachedOutput>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        if cached_inputs.is_empty() {
            return Err(invalid("cached inputs are empty"));
        }
        let fee = self.settings.fee(priority_fee_lamports).unwrap_or(0);
        if cached_inputs
            .iter()
            .any(|input| fee > input.target.max_priority_fee_lamports)
        {
            return Err(invalid("priority fee exceeds cached run limit"));
        }
        self.prepare_spend_of(
            cached_inputs,
            payments,
            mint,
            fee_payer,
            priority_fee_lamports,
        )
    }

    pub(crate) fn select_cached_utxos(
        &self,
        cached: &[CachedOutput],
        asset: Asset,
        amount: u64,
        outputs: usize,
    ) -> Result<Vec<WalletUtxo>, WalletError> {
        let mut utxos = self.cached_utxos(cached)?;
        utxos.sort_by_key(|(slot, _)| *slot);
        if cached
            .iter()
            .any(|output| output.mint != mint_name(&asset.mint))
        {
            return Err(invalid("cached input mint mismatch"));
        }
        let reserved = self.reserved_inputs()?;
        let mut total = 0u64;
        for (_, utxo) in &utxos {
            if reserved.contains(&utxo.nullifier) {
                return Err(WalletError::UtxosReserved { amount });
            }
            total = total
                .checked_add(utxo.utxo.amount)
                .ok_or_else(|| invalid("cached balance overflow"))?;
        }
        let utxos = utxos.into_iter().map(|(_, utxo)| utxo).collect();
        if total < amount {
            return Err(WalletError::InsufficientPrivateBalance {
                requested: amount,
                available: total,
            });
        }
        within_cap(utxos, amount, self.settings.input_cap(outputs))
    }
}

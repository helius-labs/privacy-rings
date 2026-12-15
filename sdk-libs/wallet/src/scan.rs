use std::collections::{BTreeSet, HashSet};

use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_client::{BlockingIndexer, BlockingRpc, IndexerRpcConfig, Rpc, UtxoScan, UtxoScanResult};
use spr_transaction::{
    is_spend_eligible, max_spendable_amount, AssetRegistry, HistoryEntry, WalletUtxo,
};

use crate::{error::WalletError, prepare::spend_input_caps, wallet::Wallet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balance {
    pub mint: Pubkey,
    pub asset_id: u64,
    pub amount: u64,
    pub reserved: u64,
    pub utxo_count: usize,
}

/// Snapshot of a caught-up wallet scan with zero-network projections for
/// balances, history, spendable UTXOs, and single-spend limits.
#[derive(Clone, Debug)]
pub struct ScanResult {
    pub raw: UtxoScanResult,
    reserved: HashSet<[u8; 32]>,
    max_spend_inputs: usize,
}

impl ScanResult {
    pub fn balances(&self) -> Vec<Balance> {
        self.raw
            .spendable
            .balances
            .assets
            .iter()
            .map(|asset| Balance {
                mint: asset.mint,
                asset_id: asset.asset_id,
                amount: asset.amount,
                reserved: asset
                    .utxos
                    .iter()
                    .filter(|utxo| self.reserved.contains(&utxo.nullifier))
                    .map(|utxo| utxo.utxo.amount)
                    .sum(),
                utxo_count: asset.utxos.len(),
            })
            .collect()
    }

    pub fn balance(&self, mint: Pubkey) -> u64 {
        self.raw
            .spendable
            .balances
            .get_balance(mint)
            .map_or(0, |asset| asset.amount)
    }

    /// Maximum amount a single spend of `mint` with `private_outputs` private
    /// recipient outputs can cover from unreserved UTXOs without merging.
    pub fn max_spendable(&self, mint: Pubkey, private_outputs: usize) -> u64 {
        let (_, cap_exact) = spend_input_caps(self.max_spend_inputs, private_outputs);
        max_spendable_amount(self.raw.spendable.utxos(), mint, &self.reserved, cap_exact)
    }

    pub fn activity(&self) -> Vec<HistoryEntry> {
        self.raw.history.entries()
    }

    pub fn outgoing_recipients(&self, signature: Signature) -> Vec<Pubkey> {
        self.raw.history.outgoing_recipients(signature)
    }

    pub fn spendable_utxos(&self) -> Vec<&WalletUtxo> {
        self.raw
            .spendable
            .utxos()
            .filter(|utxo| is_spend_eligible(utxo) && !self.reserved.contains(&utxo.nullifier))
            .collect()
    }

    pub fn unresolved_asset_ids(&self) -> &BTreeSet<u64> {
        &self.raw.history.unknown_asset_ids
    }

    pub fn unresolved_mints(&self) -> &BTreeSet<Pubkey> {
        &self.raw.history.unknown_mints
    }

    pub fn asset_registry(&self) -> &AssetRegistry {
        &self.raw.asset_registry
    }

    pub fn reserved_nullifiers(&self) -> &HashSet<[u8; 32]> {
        &self.reserved
    }
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    /// Scan the indexer caught up to the RPC's confirmed slot.
    pub fn scan(&self) -> Result<ScanResult, WalletError> {
        const MAX_SCAN_RETRIES: usize = 4;
        for _ in 0..MAX_SCAN_RETRIES {
            let (mut reserved, epoch_before) = {
                let state = self.state();
                (state.reserved_nullifiers(), state.settled_epoch)
            };
            let raw = self.scan_raw()?;
            let state = self.state();
            if state.settled_epoch != epoch_before {
                continue;
            }
            reserved.extend(state.reserved_nullifiers());
            return Ok(ScanResult {
                raw,
                reserved,
                max_spend_inputs: self.max_spend_inputs,
            });
        }
        Err(WalletError::Client {
            message: "wallet state changed concurrently during scan; retry".into(),
        })
    }

    pub(crate) fn scan_raw(&self) -> Result<UtxoScanResult, WalletError> {
        let caught_up = self.caught_up()?;
        let registry = self.state().assets.registry.clone();
        let scan = UtxoScan::new(&self.keys, &registry)
            .with_indexer_config(caught_up)
            .with_asset_discovery()
            .fetch(&self.client);
        self.state().assets.learn(&scan);
        Ok(scan?)
    }

    pub(crate) fn caught_up(&self) -> Result<IndexerRpcConfig, WalletError> {
        Ok(IndexerRpcConfig {
            poll: self.client.indexer_config().poll,
            require_slot: Some(self.client.get_slot()?),
        })
    }
}

//! Reads of the wallet's UTXOs and history from the indexer, and the last
//! read a spend may select from.

use std::time::Instant;

use spr_client::{IndexerPollConfig, IndexerRpcConfig, Rpc, UtxoScan, UtxoScanResult};
use spr_transaction::SpendableDecryptionResult;

#[cfg(doc)]
use crate::wallet::WalletConfig;
use crate::{error::WalletError, wallet::Wallet};

/// The UTXOs of the wallet's last read, and when it finished.
pub(crate) struct RecentRead {
    pub(crate) at: Instant,
    spendable: SpendableDecryptionResult,
}

impl Wallet {
    /// The wallet's spendable UTXOs, in SOL and every mint it knows, once
    /// the indexer has caught up with the RPC.
    pub(crate) fn spendable(&self) -> Result<SpendableDecryptionResult, WalletError> {
        Ok(self.scan()?.spendable)
    }

    /// The wallet's UTXOs and history, in SOL and every mint it knows, once
    /// the indexer has caught up with the RPC. Kept for the spends
    /// [`WalletConfig::reuse_utxos_ms`] lets take their UTXOs from it. A
    /// discovering wallet delegates registry lookup and re-decryption to the
    /// SDK, retaining its resolved mappings only after a successful scan.
    pub(crate) fn scan(&self) -> Result<UtxoScanResult, WalletError> {
        let caught_up = self.caught_up()?;
        let scan = {
            let mut assets = self.assets();
            let discover = assets.discovers();
            let registry = assets.registry(&self.client)?;
            let scan = UtxoScan::new(&self.keys.shielded, registry).with_indexer_config(caught_up);
            let scan = if discover {
                scan.with_asset_discovery()
            } else {
                scan
            };
            let scan = scan.fetch(&self.client)?;
            assets.remember_registry(scan.asset_registry.clone());
            scan
        };
        if !self.settings.reuse_utxos.is_zero() {
            *self.recent() = Some(RecentRead {
                at: Instant::now(),
                spendable: scan.spendable.clone(),
            });
        }
        Ok(scan)
    }

    /// The UTXOs a spend selects from: the last read's, within
    /// [`WalletConfig::reuse_utxos_ms`] of it, or a read now.
    pub(crate) fn recent_utxos(&self) -> Result<SpendableDecryptionResult, WalletError> {
        if let Some(read) = self.recent().as_ref() {
            if read.at.elapsed() <= self.settings.reuse_utxos {
                return Ok(read.spendable.clone());
            }
        }
        self.spendable()
    }

    /// The last read no longer stands for the chain: a transaction of this
    /// wallet went out or landed.
    pub(crate) fn forget_utxos(&self) {
        *self.recent() = None;
    }

    /// Indexer reads wait for the RPC's confirmed slot, the commitment Photon
    /// indexes at: a spend that slot holds, from this session or another, is
    /// read rather than selected again. An indexer still behind after
    /// [`INDEXER_CATCH_UP`] fails with [`WalletError::IndexerBehind`].
    fn caught_up(&self) -> Result<IndexerRpcConfig, WalletError> {
        Ok(IndexerRpcConfig {
            poll: INDEXER_CATCH_UP,
            require_slot: Some(self.client.get_slot()?),
        })
    }
}

/// About ten seconds for the indexer to reach the RPC's slot, asked again
/// after a tenth of a second at first: the indexer is a slot or two behind
/// at most times, and a spend waits for that, not for a stall. A stalled
/// indexer fails after the schedule.
pub(crate) const INDEXER_CATCH_UP: IndexerPollConfig = IndexerPollConfig {
    num_retries: 7,
    delay_ms: 100,
    max_delay_ms: 4_000,
};

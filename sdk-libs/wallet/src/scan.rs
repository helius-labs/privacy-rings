//! Reads of the wallet's UTXOs and history from the indexer, and the last
//! read a spend may select from.

use std::time::Instant;

use spr_client::{ClientError, IndexerPollConfig, IndexerRpcConfig, Rpc, UtxoScan, UtxoScanResult};
use spr_transaction::{AssetRegistry, SpendableDecryptionResult, TransactionError};

#[cfg(doc)]
use crate::wallet::WalletConfig;
use crate::{error::WalletError, wallet::Wallet};

/// The wallet's last read, for the spends that may select from it.
#[derive(Default)]
pub(crate) struct RecentRead {
    /// Its UTXOs, and when it finished.
    pub(crate) utxos: Option<(Instant, SpendableDecryptionResult)>,
    /// A read begun before this is not kept.
    pub(crate) forgotten: Option<Instant>,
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
        let began = Instant::now();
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
            let scan = scan.fetch(&self.client);
            // The pool's registrations no longer agree with the kept ones:
            // the next read lists them afresh.
            if matches!(
                scan,
                Err(ClientError::InvalidSplAssetRegistry { .. }
                    | ClientError::Transaction(
                        TransactionError::DuplicateAssetId(_) | TransactionError::DuplicateMint(_)
                    ))
            ) {
                assets.remember_registry(AssetRegistry::default());
            }
            let scan = scan?;
            assets.remember_registry(scan.asset_registry.clone());
            scan
        };
        if !self.settings.reuse_utxos.is_zero() {
            let mut recent = self.recent();
            if recent.forgotten.is_none_or(|forgotten| began > forgotten) {
                recent.utxos = Some((Instant::now(), scan.spendable.clone()));
            }
        }
        Ok(scan)
    }

    /// The UTXOs a spend selects from: the last read's, within
    /// [`WalletConfig::reuse_utxos_ms`] of it, or a read now.
    pub(crate) fn recent_utxos(&self) -> Result<SpendableDecryptionResult, WalletError> {
        if let Some((at, utxos)) = self.recent().utxos.as_ref() {
            if at.elapsed() <= self.settings.reuse_utxos {
                return Ok(utxos.clone());
            }
        }
        self.spendable()
    }

    /// No read begun so far stands for the chain: a transaction of this
    /// wallet has an outcome since.
    pub(crate) fn forget_utxos(&self) {
        *self.recent() = RecentRead {
            utxos: None,
            forgotten: Some(Instant::now()),
        };
    }

    /// Indexer reads wait for the RPC's confirmed slot, the commitment Photon
    /// indexes at: a spend that slot holds, from this session or another, is
    /// read rather than selected again. An indexer still behind after
    /// [`INDEXER_CATCH_UP`] fails with [`WalletError::IndexerBehind`].
    pub(crate) fn caught_up(&self) -> Result<IndexerRpcConfig, WalletError> {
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

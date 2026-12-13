//! Reads of the wallet's UTXOs and history from the indexer, and the last
//! read a spend may select from.

use std::time::{Duration, Instant};

use spr_client::{IndexerPollConfig, IndexerRpcConfig, Rpc, UtxoScan, UtxoScanResult};
use spr_transaction::SpendableDecryptionResult;

#[cfg(doc)]
use crate::wallet::WalletConfig;
use crate::{error::WalletError, wallet::Wallet};

/// The wallet's last read, for the spends that may select from it.
#[derive(Default)]
pub(crate) struct RecentRead {
    /// Its UTXOs, and when it finished.
    pub(crate) utxos: Option<(Instant, SpendableDecryptionResult)>,
    /// How many times a transaction of this wallet got an outcome. A read
    /// begun before the last one may hold what that transaction spent.
    outcomes: u64,
}

/// When a read began, among the outcomes of the wallet's transactions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Began(u64);

impl RecentRead {
    pub(crate) fn begin(&self) -> Began {
        Began(self.outcomes)
    }

    /// Whether no transaction got an outcome since the read began.
    pub(crate) fn stands(&self, began: Began) -> bool {
        began == self.begin()
    }

    /// Keep the `utxos` of a read begun at `began`, if it still stands.
    pub(crate) fn keep(&mut self, began: Began, utxos: &SpendableDecryptionResult) {
        if self.stands(began) {
            self.utxos = Some((Instant::now(), utxos.clone()));
        }
    }

    /// The UTXOs of the last read, if it finished within `age`.
    fn within(&self, age: Duration) -> Option<SpendableDecryptionResult> {
        let (at, utxos) = self.utxos.as_ref()?;
        (at.elapsed() <= age).then(|| utxos.clone())
    }

    /// No read begun so far stands for the chain: a transaction of this
    /// wallet has an outcome since.
    pub(crate) fn forget(&mut self) {
        self.utxos = None;
        self.outcomes += 1;
    }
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
        let began = self.recent().begin();
        let caught_up = self.caught_up()?;
        let registry = self.assets.registry(&self.client)?;
        let scan = UtxoScan::new(&self.keys.shielded, &registry).with_indexer_config(caught_up);
        let scan = if self.assets.discovers() {
            scan.with_asset_discovery()
        } else {
            scan
        };
        let scan = scan.fetch(&self.client);
        self.assets.learn(&scan);
        let scan = scan?;
        if !self.settings.reuse_utxos.is_zero() {
            self.recent().keep(began, &scan.spendable);
        }
        Ok(scan)
    }

    /// The UTXOs a spend selects from, and when their read began: the last
    /// read's, within [`WalletConfig::reuse_utxos_ms`] of it, or a read now.
    pub(crate) fn recent_utxos(&self) -> Result<(SpendableDecryptionResult, Began), WalletError> {
        let (kept, began) = {
            let recent = self.recent();
            (recent.within(self.settings.reuse_utxos), recent.begin())
        };
        Ok((kept.map_or_else(|| self.spendable(), Ok)?, began))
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

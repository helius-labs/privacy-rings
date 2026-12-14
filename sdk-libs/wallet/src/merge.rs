//! Ordinary tree merges through the shared SDK builder.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use solana_message::VersionedMessage;
use spr_client::MergeSubmission;
use spr_interface::instruction::MergeTransactIxData;
use spr_transaction::{
    instructions::merge::{MergeTransaction, MAX_MERGE_INPUTS, MERGE_DEFAULT_INPUT_COUNT},
    select_merge,
};

use crate::{
    asset::mint_name,
    error::{invalid, WalletError},
    operation::Operation,
    prepared::PreparedTransaction,
    reservations::nullifiers,
    wallet::Wallet,
};

impl Wallet {
    /// Build and prove a merge of the smallest UTXOs of `mint` (SOL for
    /// `None`) on one tree into one: at most `max_inputs` of them, 24 when
    /// `None`, 51 at most. UTXOs that prepared spends reserve are left out,
    /// and the merge reserves its own. Fails with
    /// [`WalletError::NothingToMerge`] below two UTXOs, and with
    /// [`WalletError::MergingDisabled`] unless [`Self::prepare_merging`] turned
    /// merging on.
    ///
    /// The merge needs no signature of this account: `fee_payer` pays and
    /// signs alone, this account when `None`. A merge is proved with this
    /// wallet's nullifier secret, which the prover receives. The proof expires
    /// after ten minutes, so a merge cannot be sent later by whoever holds it;
    /// [`Self::refresh`] does not extend it.
    pub fn prepare_merge(
        &self,
        mint: Option<String>,
        max_inputs: Option<u32>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        let payer = self.fee_payer(fee_payer)?;
        let asset = self.asset(mint)?;
        let max_inputs = max_inputs.map_or(MERGE_DEFAULT_INPUT_COUNT, |max| {
            usize::try_from(max).unwrap_or(MAX_MERGE_INPUTS)
        });
        let (inputs, _held) = self.select(|utxos, reserved| {
            Ok(select_merge(
                utxos.utxos(),
                asset.mint,
                max_inputs,
                reserved,
            )?)
        })?;
        self.check_merging()?;
        let spends = nullifiers(&inputs);
        let tree_id = inputs[0].tree_id();
        let merge = MergeTransaction::new(inputs)?
            .with_output_tree_id(tree_id)
            .with_expiry(merge_expiry())
            .encrypt(&self.keys.shielded)?;
        let amount = merge.output_utxo.amount;
        let submission =
            MergeSubmission::new(&merge, self.owner, &self.keys.address, &self.keys.nullifier);
        let mut unsigned = submission.finish_unsigned_sync(&self.client, payer)?;
        unsigned.message = self
            .settings
            .with_priority_fee(unsigned.message, priority_fee_lamports)?;
        let pending = self.proved(
            Operation::Merge {
                mint: mint_name(&asset.mint),
                amount,
            },
            unsigned,
        );
        self.reserve(pending, spends)
    }
}

impl PreparedTransaction {
    /// Fails a merge whose proof has expired, and a cached one whose run
    /// has.
    pub(crate) fn check_unexpired(&self) -> Result<(), WalletError> {
        if let Some(output) = &self.cached_output {
            output.target.validate()?;
        }
        let (Operation::Merge { .. }, VersionedMessage::V1(message)) =
            (&self.operation, &self.message)
        else {
            return Ok(());
        };
        // The merge is the last instruction, after its cache's creation.
        let merge = message
            .instructions
            .last()
            .and_then(|ix| ix.data.get(1..))
            .and_then(|data| MergeTransactIxData::deserialize(data).ok())
            .ok_or_else(|| invalid("invalid merge message"))?;
        if merge.expiry_unix_ts <= unix_now() {
            return Err(invalid("merge proof expired; prepare again"));
        }
        Ok(())
    }
}

/// How long a merge proof can be sent. Anyone who holds it can send it, and
/// the program refuses it after this.
const MERGE_LIFETIME: Duration = Duration::from_mins(10);

/// The unix time a merge prepared now expires at.
pub(crate) fn merge_expiry() -> u64 {
    unix_now().saturating_add(MERGE_LIFETIME.as_secs())
}

/// Unix time now, in seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

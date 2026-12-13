//! Merges whose output goes to a sponsor's cache.

use std::collections::{HashMap, HashSet};

use spr_client::{
    compile_message,
    prover::{verify_merge_statement, MergeCacheTarget},
    ClientError, ComputeBudgetConfig, MergeProofResult, MergeProver, Proof, ProofCompressed,
    ProverExt, WitnessReader,
};
use spr_interface::pda;
use spr_program::instruction::{CacheWriteAccounts, MergeTransact};
use spr_transaction::{
    instructions::merge::{MergeProofInputs, MergeTransaction, MERGE_DEFAULT_INPUT_COUNT},
    select_merge, WalletUtxo,
};
use spr_user_registry_interface::user_record_pda;

use super::{CacheTarget, CachedOutput};
#[cfg(doc)]
use crate::utxos::SpendableUtxo;
use crate::{
    asset::{mint_name, parse_pubkey},
    error::{invalid, WalletError},
    merge::merge_expiry,
    operation::Operation,
    prepared::PreparedTransaction,
    reservations::nullifiers,
    wallet::Wallet,
};

/// Which UTXOs a cached merge takes, all on the cache target's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque))]
pub enum MergeInputs {
    /// The smallest UTXOs of `mint` (SOL for `None`): at most `max` of them,
    /// 24 when `None`, 51 at most.
    Smallest {
        mint: Option<String>,
        max: Option<u32>,
    },
    /// Exactly these UTXOs, in this order, each a [`SpendableUtxo::id`]: 2
    /// to 51 of one mint. A missing or reserved one fails; nothing is
    /// selected in its place. Save the ordered ids with the run.
    Exact { ids: Vec<String> },
}

/// [`MergeInputs`] with its bound applied and its ids parsed.
enum Selection {
    Smallest { mint: Option<String>, max: usize },
    Exact(Vec<[u8; 32]>),
}

impl TryFrom<MergeInputs> for Selection {
    type Error = WalletError;

    fn try_from(inputs: MergeInputs) -> Result<Self, WalletError> {
        Ok(match inputs {
            MergeInputs::Smallest { mint, max } => Self::Smallest {
                mint,
                max: max
                    .map_or(MERGE_DEFAULT_INPUT_COUNT, |max| {
                        usize::try_from(max).unwrap_or(usize::MAX)
                    })
                    .min(MAX_CACHED_MERGE_INPUTS),
            },
            MergeInputs::Exact { ids } => Self::Exact(merge_input_ids(&ids)?),
        })
    }
}

impl Wallet {
    /// Build and prove a merge of `inputs` into `target`'s cache slot: an
    /// unsigned `CreateCache`, idempotent and in every round, and
    /// `MergeTransact`. The sponsor pays and signs alone.
    pub fn prepare_cached_merge(
        &mut self,
        target: CacheTarget,
        inputs: MergeInputs,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        target.validate()?;
        let selection = Selection::try_from(inputs)?;
        let fee = self.priority_fee(priority_fee_lamports).unwrap_or(0);
        if fee > target.max_priority_fee_lamports {
            return Err(invalid("priority fee exceeds sponsored run limit"));
        }
        let payer = parse_pubkey(&target.sponsor)?;
        self.check_merging()?;
        let inputs = self.cached_merge_inputs(&target, selection)?;
        let spends = nullifiers(&inputs);
        let merge = MergeTransaction::new(inputs)?
            .with_output_tree_id(target.tree_id)
            .with_expiry(merge_expiry().min(target.expires_at.unsigned_abs()))
            .encrypt(&self.keys.shielded)?;
        let asset = merge.output_utxo.asset;
        let (amount, blinding) = (merge.output_utxo.amount, merge.output_utxo.blinding);
        let (result, proof) = self.prove_cached_merge(merge, &target)?;
        let cached = CachedOutput {
            target: target.clone(),
            owner: self.owner.to_string(),
            mint: mint_name(&asset.asset),
            asset_id: asset.asset_id,
            amount,
            blinding,
            commitment: result.output_hash,
        };
        let merge = MergeTransact {
            input_tree: pda::tree(target.tree_id),
            output_tree: pda::tree(target.tree_id),
            payer,
            user_record: user_record_pda(&self.owner).0,
            data: result.instruction_data(ProofCompressed::try_from(proof)?.to_merge_proof()?),
            cache: Some(CacheWriteAccounts {
                cache: target.address()?,
                writer: payer,
            }),
        }
        .instruction();
        let instructions = [target.create()?.instruction(), merge];
        let budget = ComputeBudgetConfig::new(target.compute_unit_limit).with_priority_fee(fee);
        if !spr_client::transaction_size(&payer, &instructions, budget)?.fits() {
            return Err(invalid(
                "cached merge exceeds transaction limits; use fewer inputs",
            ));
        }
        let message = compile_message(&payer, &instructions, Default::default(), budget)?;
        let mut pending = self.pending(
            Operation::Merge {
                mint: cached.mint.clone(),
                amount,
            },
            message,
        )?;
        pending.cached_output = Some(cached);
        target.validate()?; // Proving may have outlived the run.
        self.reserve(pending, spends)
    }

    /// The UTXOs on `target`'s tree that `selection` names.
    fn cached_merge_inputs(
        &self,
        target: &CacheTarget,
        selection: Selection,
    ) -> Result<Vec<WalletUtxo>, WalletError> {
        let reserved = self.reserved()?;
        let spendable = self.recent_utxos()?;
        match selection {
            Selection::Exact(ids) => {
                select_merge_inputs(spendable.utxos(), &ids, target.tree_id, &reserved)
            }
            Selection::Smallest { mint, max } => Ok(select_merge(
                spendable
                    .utxos()
                    .filter(|utxo| utxo.tree_id() == target.tree_id),
                self.asset(mint)?.mint,
                max,
                &reserved,
            )?),
        }
    }

    /// Prove `merge` into `target`'s cache slot and verify the proof. Every
    /// witness must be of the target's tree.
    fn prove_cached_merge(
        &self,
        merge: MergeProofInputs,
        target: &CacheTarget,
    ) -> Result<(MergeProofResult, Proof), WalletError> {
        let witnesses = self.client.indexer().input_witnesses(
            &merge.input_utxo_hashes()?,
            &merge.dummy_nullifiers(),
            None,
        )?;
        let input_tree = pda::tree(target.tree_id);
        let spends = witnesses.spend_proofs.iter().flat_map(|proof| {
            [
                proof.state.merkle_context.tree,
                proof.nullifier.merkle_context.tree,
            ]
        });
        let dummies = witnesses
            .dummy_nullifier_proofs
            .iter()
            .map(|proof| proof.merkle_context.tree);
        if let Some(proof_tree) = spends.chain(dummies).find(|tree| *tree != input_tree) {
            return Err(ClientError::MergeInputTreeMismatch {
                proof_tree: proof_tree.to_bytes(),
                input_tree: input_tree.to_bytes(),
            }
            .into());
        }
        let result = MergeProver {
            transaction: merge,
            nullifier_key: self.keys.nullifier.clone(),
            proofs: witnesses.spend_proofs,
            dummy_nullifier_proofs: witnesses.dummy_nullifier_proofs,
            cache: Some(MergeCacheTarget {
                address: target.address()?,
                slot: target.slot,
            }),
        }
        .build()?;
        let proof = self.prover.prove_merge(&result.inputs)?;
        verify_merge_statement(&proof, result.public_input_hash, result.inputs.inputs.len())?;
        Ok((result, proof))
    }
}

/// The most real inputs of a `CreateCache` and `MergeTransact` in a
/// 4096-byte v1 message. The compiled transaction is also checked before it
/// is returned.
const MAX_CACHED_MERGE_INPUTS: usize = 51;

/// Parse ordered UTXO IDs: 2 to [`MAX_CACHED_MERGE_INPUTS`] distinct
/// lowercase hex commitments.
pub(crate) fn merge_input_ids(ids: &[String]) -> Result<Vec<[u8; 32]>, WalletError> {
    if !(2..=MAX_CACHED_MERGE_INPUTS).contains(&ids.len()) {
        return Err(invalid("a cached merge takes 2 to 51 input ids"));
    }
    let mut seen = HashSet::new();
    ids.iter()
        .map(|id| {
            let mut hash = [0; 32];
            if id.bytes().any(|byte| byte.is_ascii_uppercase())
                || hex::decode_to_slice(id, &mut hash).is_err()
            {
                return Err(invalid(
                    "UTXO ID must be a 32-byte lowercase hex commitment",
                ));
            }
            if !seen.insert(hash) {
                return Err(invalid("duplicate merge input ID"));
            }
            Ok(hash)
        })
        .collect()
}

/// The UTXOs `ids` name, in that order. A missing, reserved, off-tree or
/// non-plain UTXO fails; nothing is substituted. Mixed mints fail when the
/// merge is built.
pub(crate) fn select_merge_inputs<'a>(
    utxos: impl Iterator<Item = &'a WalletUtxo>,
    ids: &[[u8; 32]],
    tree_id: u16,
    reserved: &HashSet<[u8; 32]>,
) -> Result<Vec<WalletUtxo>, WalletError> {
    let by_hash: HashMap<_, _> = utxos.map(|utxo| (utxo.utxo_hash, utxo)).collect();
    ids.iter()
        .map(|id| {
            let utxo = by_hash
                .get(id)
                .ok_or_else(|| invalid("merge input is no longer available"))?;
            if reserved.contains(&utxo.nullifier) {
                return Err(WalletError::UtxosReserved {
                    amount: utxo.utxo.amount,
                });
            }
            if utxo.tree_id() != tree_id {
                return Err(invalid("merge input is not on the cache target tree"));
            }
            if utxo.utxo.amount == 0 || !utxo.is_plain() {
                return Err(invalid("merge input must be a nonzero plain UTXO"));
            }
            Ok((*utxo).clone())
        })
        .collect()
}

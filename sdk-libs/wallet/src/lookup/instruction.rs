//! The shielded-pool instruction an indexed event came from.

use solana_pubkey::Pubkey;
use spr_client::rpc::solana_rpc::ConfirmedInstructionGroups;
use spr_interface::{
    instruction::{fetch_tag, settlement_accounts, tag, TransactIxData},
    PROGRAM_ID_PUBKEY,
};
use spr_transaction::ShieldedTransaction;

/// A transact instruction, with the accounts it was invoked with and its
/// input owners among them.
pub(crate) struct TransactContext {
    pub data: TransactIxData,
    pub accounts: Vec<Pubkey>,
    pub owners: Vec<Pubkey>,
}

/// Bind the indexer's event to a real SPP invocation, including ciphertexts,
/// commitments and resolved owner tags. A matching byte sequence elsewhere in
/// the transaction is not an instruction or evidence for a settlement.
pub(crate) fn transact_context(
    tx: &ShieldedTransaction,
    groups: &ConfirmedInstructionGroups,
) -> Option<TransactContext> {
    for instruction in groups
        .groups
        .iter()
        .flat_map(|group| std::iter::once(&group.outer).chain(&group.inner))
    {
        if instruction.program_id != PROGRAM_ID_PUBKEY
            || instruction.data.first() != Some(&tag::TRANSACT)
        {
            continue;
        }
        let data = TransactIxData::deserialize(instruction.data.get(1..)?).ok()?;
        if !describes(tx, &data, &instruction.accounts) {
            continue;
        }
        let settlements = settlement_accounts(
            &data.interface_transfers,
            data.circuit,
            &instruction.accounts,
        )?;
        let start = 4 + data.tree_contexts.len() + data.inputs.len();
        let cache_accounts = data.circuit.cache_access().map_or(0, |access| {
            usize::from(access.read_bitmap != 0) + 2 * usize::from(access.writes_cache())
        });
        let end = instruction
            .accounts
            .len()
            .checked_sub(cache_accounts + settlements.len())?;
        let owners = instruction.accounts.get(start..end)?.to_vec();
        return Some(TransactContext {
            data,
            accounts: instruction.accounts.clone(),
            owners,
        });
    }
    None
}

/// Whether the indexer's event is of `data` invoked with `accounts`: the
/// same nullifiers, viewing key and salt, and the same commitment,
/// ciphertext and owner tag in every output.
fn describes(tx: &ShieldedTransaction, data: &TransactIxData, accounts: &[Pubkey]) -> bool {
    let account = |index: u8| accounts.get(usize::from(index)).map(Pubkey::to_bytes);
    data.inputs
        .iter()
        .map(|input| &input.nullifier_hash)
        .eq(&tx.nullifiers)
        && data.outputs.len() == tx.output_slots.len()
        && Some(data.tx_viewing_pk) == tx.tx_viewing_pk.map(|key| *key.as_bytes())
        && Some(data.salt) == tx.salt
        && data
            .outputs
            .iter()
            .zip(&tx.output_slots)
            .all(|(output, slot)| {
                output.utxo_hash == slot.output_context.hash
                    && output.data.as_deref() == Some(slot.payload.as_slice())
                    && fetch_tag(&output.owner_tag, account).ok() == Some(slot.view_tag)
            })
}

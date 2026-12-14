//! The shielded-pool instruction an indexed event came from.

use solana_pubkey::Pubkey;
use spr_client::rpc::solana_rpc::ConfirmedInstructionGroups;
use spr_event_parser::{event_kind_from_indexed, indexed_events_from_instruction_groups};
use spr_interface::{
    event::{EventKind, GeneralEvent},
    instruction::{fetch_tag, settlement_accounts, tag, TransactIxData},
    pda, PROGRAM_ID_PUBKEY,
};
use spr_transaction::ShieldedTransaction;

/// Whether the indexer's `transactions` are the events the shielded pool
/// emitted in the confirmed transaction, each once and none left out. Every
/// event is rebuilt from the instruction that emitted it, as an indexer
/// rebuilds it, and one that cannot be is no match.
pub(crate) fn emitted(
    transactions: &[ShieldedTransaction],
    groups: &ConfirmedInstructionGroups,
) -> bool {
    let mut indexed: Vec<_> = transactions.iter().collect();
    for event in indexed_events_from_instruction_groups(PROGRAM_ID_PUBKEY, &groups.groups) {
        let deposit = match event_kind_from_indexed(&event) {
            Some(EventKind::Deposit) => true,
            Some(EventKind::Transact | EventKind::Merge | EventKind::PublicWithdraw) => false,
            // Not an event of a transaction's own inputs and outputs.
            Some(EventKind::NullifierTreeUpdate) | None => continue,
        };
        let Some(found) = event.decoded.ok().and_then(|event| {
            indexed
                .iter()
                .position(|tx| tx.proofless == deposit && is(tx, &event))
        }) else {
            return false;
        };
        indexed.swap_remove(found);
    }
    indexed.is_empty()
}

/// Whether the indexer's `tx` is `event`: the same nullifiers, viewing key
/// and salt, and the same commitment, tree, leaf, data and owner tag in
/// every output.
fn is(tx: &ShieldedTransaction, event: &GeneralEvent) -> bool {
    event
        .inputs
        .iter()
        .map(|input| &input.nullifier)
        .eq(&tx.nullifiers)
        && event.tx_viewing_pk == tx.tx_viewing_pk.map_or([0; 33], |key| *key.as_bytes())
        && event.salt == tx.salt.unwrap_or_default()
        && event.outputs.len() == tx.output_slots.len()
        && event
            .outputs
            .iter()
            .zip(&tx.output_slots)
            .zip(event.first_output_leaf_index..)
            .all(|((output, slot), leaf_index)| {
                let context = &slot.output_context;
                output.utxo_hash == context.hash
                    && event.output_tree == pda::tree(context.tree_id).to_bytes()
                    && leaf_index == context.leaf_index
                    && output.data == slot.payload
                    && output.view_tag == slot.view_tag
            })
}

/// A transact instruction, with the accounts it was invoked with and its
/// input owners among them.
pub(crate) struct TransactContext {
    pub data: TransactIxData,
    pub accounts: Vec<Pubkey>,
    pub owners: Vec<Pubkey>,
    /// Whether the transaction's signers signed it: the message names it,
    /// and no program invoked it.
    pub signed: bool,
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
            signed: instruction.stack_height == 1,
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

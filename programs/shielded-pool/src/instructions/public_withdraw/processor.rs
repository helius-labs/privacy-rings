use light_program_profiler::profile;
use pinocchio::{AccountView, ProgramResult};
use spr_interface::{
    error::ShieldedPoolError,
    event::{EventKind, GeneralEvent, Input, InputTreeSequence, SplTransfer},
    instruction::PublicWithdrawIxDataRef,
    state::discriminator::TREE_ACCOUNT_DISCRIMINATOR,
};
use spr_tree::TreeAccount;

use super::{
    account::PublicWithdrawAccounts,
    verify::{hash_utxo, verify_nullifier_non_inclusion, verify_utxo_inclusion},
};
use crate::instructions::{
    event::emit_event,
    nullifier_pda::{create_nullifier_pdas, InputTreeResult},
    shared::{caused_by, tree_error},
};

/// Withdraws one default-ring UTXO to a public account without a proof
/// (`public_withdraw`, tag 24).
///
/// Steps:
/// 1. Parse the instruction data.
/// 2. Validate the accounts: `payer` and `owner` sign.
/// 3. Load the tree. Reject a paused tree.
/// 4. Hash the UTXO and derive its nullifier.
/// 5. Verify the UTXO hash is in the UTXO tree.
/// 6. Verify the nullifier is not in the nullifier tree.
/// 7. Queue the nullifier and create its PDA. Reject a nullifier that is still
///    queued.
/// 8. Transfer `amount` to the recipient.
/// 9. Emit the event.
#[inline(never)]
#[profile]
pub fn process_public_withdraw(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // 1. Parse the instruction data. Trailing bytes are rejected.
    let ix = PublicWithdrawIxDataRef::from_bytes(data)
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    let inputs = ix.inputs;

    // 2. Validate the accounts: `payer` and `owner` sign, and the settlement
    // accounts match `asset`.
    let parsed = PublicWithdrawAccounts::validate_and_parse(accounts, ix.asset)?;
    let tree_address = parsed.tree.address().to_bytes();

    // 3. Load the tree. A paused tree is rejected.
    let mut tree =
        TreeAccount::from_account_view_mut(parsed.tree, &crate::ID, TREE_ACCOUNT_DISCRIMINATOR)
            .map_err(tree_error)?;

    // 4. Hash the UTXO and derive its nullifier. The owner, tree id and asset
    // come from the accounts, not from the instruction data.
    let (utxo_hash, nullifier) = hash_utxo(
        parsed.owner.address().as_array(),
        &tree.tree_id_array(),
        &parsed.asset_field,
        &inputs.utxo,
    )?;

    // 5. Verify the UTXO hash is in the UTXO tree. The caller names a root
    // index; the root itself is read from the tree's history.
    let utxo_root = tree
        .get_utxo_tree_root(inputs.utxo_inclusion.root_index)
        .map_err(tree_error)?;
    verify_utxo_inclusion(&utxo_hash, &inputs.utxo_inclusion, &utxo_root)?;

    // 6. Verify the nullifier is not in the nullifier tree.
    let nullifier_root = tree
        .get_nullifier_tree_root(inputs.nullifier_non_inclusion.root_index)
        .map_err(tree_error)?;
    verify_nullifier_non_inclusion(&nullifier, &inputs.nullifier_non_inclusion, &nullifier_root)?;

    // 7. Queue the nullifier, credit `fee_per_tree` and count the new PDA.
    let queue_seq = tree
        .nullifier_tree()
        .insert_nullifier_into_queue(&nullifier)
        .map_err(caused_by(ShieldedPoolError::NullifierTreeUpdateFailed))?;
    let tree_fee = tree.credit_tree_fee().map_err(tree_error)?;
    tree.record_nullifier_pdas_created(1);
    let input_tree_result = InputTreeResult {
        input_tree: InputTreeSequence {
            tree: tree_address,
            first_input_queue_seq: queue_seq,
        },
        tree_fee,
        fee_balance: tree.fee_balance(),
        tree_id: tree.tree_id(),
    };
    // End the tree-data borrow: the CPIs below include the tree account.
    drop(tree);
    // Create the nullifier PDA: `payer` pays the fee and the tree funds the
    // rent. A nullifier that is still queued already has its PDA, so this
    // rejects a spend the nullifier tree does not show yet.
    create_nullifier_pdas(
        parsed.payer,
        parsed.tree,
        core::iter::once((parsed.nullifier_pda, &nullifier)),
        &input_tree_result,
    )?;

    // 8. Transfer `amount` from the SOL or SPL interface to the recipient.
    parsed.settlement.settle(inputs.utxo.amount)?;

    // 9. Emit the event. The nullifier is derived here and is not in the
    // instruction data, so the event carries the whole indexer view, as
    // `deposit` does.
    let event = GeneralEvent {
        inputs: vec![Input {
            tree: tree_address,
            input_queue_seq: queue_seq,
            nullifier,
        }],
        outputs: Vec::new(),
        messages: Vec::new(),
        tx_viewing_pk: [0u8; 33],
        salt: [0u8; 16],
        first_output_leaf_index: 0,
        // There are no outputs. The indexer requires every event to name a
        // known tree here, so this is the tree of the spent UTXO.
        output_tree: tree_address,
        spl_transfers: vec![SplTransfer {
            is_deposit: false,
            amount: inputs.utxo.amount,
            asset: parsed.settlement.spl_asset()?,
        }],
    };
    emit_event(EventKind::PublicWithdraw, &event)
}

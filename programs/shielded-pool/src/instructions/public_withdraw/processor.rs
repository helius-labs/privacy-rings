use light_program_profiler::profile;
use pinocchio::{AccountView, ProgramResult};
use spr_interface::{
    error::ShieldedPoolError,
    event::{EventKind, GeneralEvent, Input, InputTreeSequence, SplTransfer},
    instruction::{PublicWithdrawIxDataRef, TreeContext},
    state::discriminator::TREE_ACCOUNT_DISCRIMINATOR,
    tree_slot::resolve_tree_slot,
};
use spr_tree::TreeAccount;

use super::{account::PublicWithdrawAccounts, verify::PublicWithdrawCheck};
use crate::instructions::{
    event::emit_event,
    nullifier_pda::{create_nullifier_pdas, InputTreeResult},
    shared::{caused_by, tree_error},
};

/// Proofless public withdrawal of one default-ring UTXO (`public_withdraw`, tag 24).
#[inline(never)]
#[profile]
pub fn process_public_withdraw(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let ix = PublicWithdrawIxDataRef::from_bytes(data)
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    let inputs = ix.inputs;

    let parsed = PublicWithdrawAccounts::validate_and_parse(accounts, ix.asset)?;
    let tree_address = parsed.tree.address().to_bytes();

    let (nullifier, input_tree_result) = {
        let mut tree =
            TreeAccount::from_account_view_mut(parsed.tree, &crate::ID, TREE_ACCOUNT_DISCRIMINATOR)
                .map_err(tree_error)?;

        let slot = resolve_tree_slot(
            &tree,
            &TreeContext {
                utxo_tree_root_index: inputs.utxo_tree_root_index,
                nullifier_tree_root_index: inputs.nullifier_tree_root_index,
            },
        )
        .map_err(tree_error)?;
        let tree_id = tree.tree_id();

        let nullifier = PublicWithdrawCheck {
            owner: parsed.owner.address().as_array(),
            tree_id: &slot.id,
            asset_field: &parsed.asset_field,
            amount: inputs.amount,
            data_hash: inputs.data_hash,
            blinding: inputs.blinding,
            nullifier_secret: inputs.nullifier_secret,
            utxo_leaf_index: inputs.utxo_leaf_index,
            utxo_path: inputs.utxo_path,
            utxo_root: &slot.utxo_root,
            nullifier_low_value: inputs.nullifier_low_value,
            nullifier_next_value: inputs.nullifier_next_value,
            nullifier_low_path_index: inputs.nullifier_low_path_index,
            nullifier_low_path: inputs.nullifier_low_path,
            nullifier_root: &slot.nullifier_root,
        }
        .verify()?;

        let queue_seq = tree
            .nullifier_tree()
            .insert_nullifier_into_queue(&nullifier)
            .map_err(caused_by(ShieldedPoolError::NullifierTreeUpdateFailed))?;
        let tree_fee = tree.credit_tree_fee().map_err(tree_error)?;
        tree.record_nullifier_pdas_created(1);

        (
            nullifier,
            InputTreeResult {
                input_tree: InputTreeSequence {
                    tree: tree_address,
                    first_input_queue_seq: queue_seq,
                },
                tree_fee,
                fee_balance: tree.fee_balance(),
                tree_id,
            },
        )
    };

    create_nullifier_pdas(
        parsed.payer,
        parsed.tree,
        core::iter::once((parsed.nullifier_pda, &nullifier)),
        &input_tree_result,
    )?;

    parsed.settlement.settle(inputs.amount)?;

    // The nullifier is derived here and is not in the instruction data, so the
    // event carries the whole indexer view, as `deposit` does.
    let event = GeneralEvent {
        inputs: vec![Input {
            tree: tree_address,
            input_queue_seq: input_tree_result.input_tree.first_input_queue_seq,
            nullifier,
        }],
        outputs: Vec::new(),
        messages: Vec::new(),
        tx_viewing_pk: [0u8; 33],
        salt: [0u8; 16],
        first_output_leaf_index: 0,
        output_tree: tree_address,
        spl_transfers: vec![SplTransfer {
            is_deposit: false,
            amount: inputs.amount,
            asset: parsed.settlement.spl_asset()?,
        }],
    };
    emit_event(EventKind::PublicWithdraw, &event)
}

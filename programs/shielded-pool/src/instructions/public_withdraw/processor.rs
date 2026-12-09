use light_program_profiler::profile;
use pinocchio::{error::ProgramError, AccountView, ProgramResult};
use spr_hasher::{primitives::solana_owner_identity, Hasher, Poseidon};
use spr_interface::{
    error::ShieldedPoolError,
    event::{EventKind, InputTreeSequence, PublicWithdrawEvent},
    instruction::{
        PublicWithdrawIxDataRef, TreeContext, PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN,
        PUBLIC_WITHDRAW_UTXO_PATH_LEN,
    },
    state::discriminator::TREE_ACCOUNT_DISCRIMINATOR,
    tree_slot::resolve_tree_slot,
};
use spr_tree::{verify_inclusion_proof, verify_non_inclusion_proof, TreeAccount, TreeError};

use super::account::PublicWithdrawAccounts;
use crate::instructions::{
    event::emit_event,
    hash::{field_from_u64, UTXO_DOMAIN_FIELD},
    nullifier_pda::{create_nullifier_pda_payer_funded, InputTreeResult},
    shared::{caused_by, check_field_element, tree_error},
};

/// Revealed inputs checked natively by `public_withdraw`.
pub struct PublicWithdrawCheck<'a> {
    pub owner: &'a [u8; 32],
    pub tree_id: &'a [u8; 32],
    pub asset_field: &'a [u8; 32],
    pub amount: u64,
    pub data_hash: &'a [u8; 32],
    pub blinding: &'a [u8; 32],
    pub nullifier_secret: &'a [u8; 32],
    pub utxo_leaf_index: u32,
    pub utxo_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN],
    pub utxo_root: &'a [u8; 32],
    pub nullifier_low_value: &'a [u8; 32],
    pub nullifier_next_value: &'a [u8; 32],
    pub nullifier_low_path_index: u64,
    pub nullifier_low_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN],
    pub nullifier_root: &'a [u8; 32],
}

/// Pure native verification core for `public_withdraw`: validates canonical
/// fields, derives `(utxo_hash, nullifier)` under the default ring and
/// spendable UTXO domain, and checks both state inclusion and nullifier
/// non-inclusion. Shared by [`process_public_withdraw`] and the differential
/// test suite so any drift is caught directly.
pub fn verify_public_withdraw_native(
    check: &PublicWithdrawCheck<'_>,
) -> Result<[u8; 32], ProgramError> {
    if check.amount == 0 {
        return Err(ShieldedPoolError::ZeroWithdrawAmount.into());
    }
    let field_err = ShieldedPoolError::NonCanonicalWithdrawField;
    check_field_element(
        check.data_hash,
        "public_withdraw data_hash",
        None,
        field_err,
    )?;
    check_field_element(check.blinding, "public_withdraw blinding", None, field_err)?;
    check_field_element(
        check.nullifier_secret,
        "public_withdraw nullifier_secret",
        None,
        field_err,
    )?;

    let nullifier_pk = Poseidon::hashv(&[check.nullifier_secret.as_slice()])
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    let owner_id = solana_owner_identity(check.owner)
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    let owner_hash = Poseidon::hashv(&[owner_id.as_slice(), nullifier_pk.as_slice()])
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    let owner_utxo_hash = Poseidon::hashv(&[owner_hash.as_slice(), check.blinding.as_slice()])
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;
    // Default ring only: Poseidon(0, 0) == zero_bytes[1].
    let default_ring_hash = Poseidon::zero_bytes()[1];
    let amount_field = field_from_u64(check.amount);

    let utxo_hash = Poseidon::hashv(&[
        UTXO_DOMAIN_FIELD.as_slice(),
        check.tree_id.as_slice(),
        check.asset_field.as_slice(),
        amount_field.as_slice(),
        check.data_hash.as_slice(),
        default_ring_hash.as_slice(),
        owner_utxo_hash.as_slice(),
    ])
    .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;

    let nullifier = Poseidon::hashv(&[
        utxo_hash.as_slice(),
        check.blinding.as_slice(),
        check.nullifier_secret.as_slice(),
    ])
    .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;

    let included = verify_inclusion_proof(
        &utxo_hash,
        u64::from(check.utxo_leaf_index),
        check.utxo_path,
        check.utxo_root,
    )
    .map_err(map_inclusion_err)?;
    if !included {
        return Err(ShieldedPoolError::UtxoInclusionVerificationFailed.into());
    }

    let not_included = verify_non_inclusion_proof(
        &nullifier,
        check.nullifier_low_value,
        check.nullifier_next_value,
        check.nullifier_low_path_index,
        check.nullifier_low_path,
        check.nullifier_root,
    )
    .map_err(map_non_inclusion_err)?;
    if !not_included {
        return Err(ShieldedPoolError::NullifierNonInclusionVerificationFailed.into());
    }

    Ok(nullifier)
}

/// Proofless public withdrawal of one default-ring UTXO (`public_withdraw`, tag 24).
#[inline(never)]
#[profile]
pub fn process_public_withdraw(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let ix = PublicWithdrawIxDataRef::from_bytes(data)
        .map_err(caused_by(ShieldedPoolError::InvalidInstructionData))?;

    if ix.amount == 0 {
        return Err(ShieldedPoolError::ZeroWithdrawAmount.into());
    }
    let field_err = ShieldedPoolError::NonCanonicalWithdrawField;
    check_field_element(ix.data_hash, "public_withdraw data_hash", None, field_err)?;
    check_field_element(ix.blinding, "public_withdraw blinding", None, field_err)?;
    check_field_element(
        ix.nullifier_secret,
        "public_withdraw nullifier_secret",
        None,
        field_err,
    )?;

    let parsed = PublicWithdrawAccounts::validate_and_parse(accounts, ix.asset)?;
    let tree_address = parsed.tree.address().to_bytes();

    let (nullifier, input_tree_result) = {
        let mut tree =
            TreeAccount::from_account_view_mut(parsed.tree, &crate::ID, TREE_ACCOUNT_DISCRIMINATOR)
                .map_err(tree_error)?;

        let slot = resolve_tree_slot(
            &tree,
            &TreeContext {
                utxo_tree_root_index: ix.utxo_tree_root_index,
                nullifier_tree_root_index: ix.nullifier_tree_root_index,
            },
        )
        .map_err(tree_error)?;
        let tree_id = tree.tree_id();

        let nullifier = verify_public_withdraw_native(&PublicWithdrawCheck {
            owner: parsed.owner.address().as_array(),
            tree_id: &slot.id,
            asset_field: &parsed.asset_field,
            amount: ix.amount,
            data_hash: ix.data_hash,
            blinding: ix.blinding,
            nullifier_secret: ix.nullifier_secret,
            utxo_leaf_index: ix.utxo_leaf_index,
            utxo_path: ix.utxo_path,
            utxo_root: &slot.utxo_root,
            nullifier_low_value: ix.nullifier_low_value,
            nullifier_next_value: ix.nullifier_next_value,
            nullifier_low_path_index: ix.nullifier_low_path_index,
            nullifier_low_path: ix.nullifier_low_path,
            nullifier_root: &slot.nullifier_root,
        })?;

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

    create_nullifier_pda_payer_funded(
        parsed.payer,
        parsed.tree,
        parsed.nullifier_pda,
        &nullifier,
        &input_tree_result,
    )?;

    parsed.settlement.settle(ix.amount)?;

    let event = PublicWithdrawEvent {
        tree: tree_address,
        input_queue_seq: input_tree_result.input_tree.first_input_queue_seq,
        nullifier,
    };
    emit_event(EventKind::PublicWithdraw, &event)
}

#[inline(always)]
fn map_inclusion_err(err: TreeError) -> ProgramError {
    match err {
        TreeError::NonCanonicalFieldElement => ShieldedPoolError::NonCanonicalWithdrawField.into(),
        _ => ShieldedPoolError::UtxoInclusionVerificationFailed.into(),
    }
}

#[inline(always)]
fn map_non_inclusion_err(err: TreeError) -> ProgramError {
    match err {
        TreeError::NonCanonicalFieldElement => ShieldedPoolError::NonCanonicalWithdrawField.into(),
        _ => ShieldedPoolError::NullifierNonInclusionVerificationFailed.into(),
    }
}

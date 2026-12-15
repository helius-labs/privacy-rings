use pinocchio::{error::ProgramError, AccountView};
use spr_account_checks::AccountIterator;
use spr_hasher::primitives::hash_bytes;
use spr_interface::{error::ShieldedPoolError, instruction::PublicWithdrawAsset, SOL_ASSET_FIELD};

use crate::instructions::{
    settlement::{parse_sol_withdrawal, parse_spl_withdrawal, Settlement},
    transact::account::validate_program_prefix,
};

/// Accounts for `public_withdraw` (tag 24):
/// - `0`: `payer` (writable, signer) — pays `fee_per_tree`
/// - `1`: `owner` (readonly, signer) — UTXO owner (transaction signer or `invoke_signed` PDA)
/// - `2`: `tree` (writable) — pool tree PDA
/// - `3`: `nullifier_pda` (writable) — canonical `["nullifier", tree, nullifier]` PDA
/// - `4`: `shielded_pool_program` (readonly) — self-CPI target for `emit_event`
/// - `5`: `system_program` (readonly) — canonical System program
/// - Settlement accounts:
///   - `Sol`: `6`: `sol_interface` (writable), `7`: `recipient` (writable)
///   - `Spl`: `6`: `cpi_authority` (readonly), `7`: `mint` (readonly),
///     `8`: `spl_interface` (writable), `9`: `recipient_token_account` (writable),
///     `10`: `token_program` (readonly)
pub(crate) struct PublicWithdrawAccounts<'a> {
    pub payer: &'a mut AccountView,
    pub owner: &'a AccountView,
    pub tree: &'a mut AccountView,
    pub nullifier_pda: &'a mut AccountView,
    pub asset_field: [u8; 32],
    pub settlement: Settlement<'a>,
}

impl<'a> PublicWithdrawAccounts<'a> {
    #[inline(never)]
    pub(crate) fn validate_and_parse(
        accounts: &'a mut [AccountView],
        asset: PublicWithdrawAsset,
    ) -> Result<Self, ProgramError> {
        let mut iter = AccountIterator::new(accounts);
        let payer = iter.next_signer_mut("payer")?;
        let owner = iter.next_signer("owner")?;
        let tree = iter.next_mut("tree")?;
        let nullifier_pda = iter.next_mut("nullifier_pda")?;
        validate_program_prefix(&mut iter)?;

        let settlement = match asset {
            PublicWithdrawAsset::Sol => parse_sol_withdrawal(&mut iter)?,
            PublicWithdrawAsset::Spl { spl_interface_bump } => {
                parse_spl_withdrawal(&mut iter, spl_interface_bump)?
            }
        };
        let asset_field = match settlement.spl_asset()? {
            Some(mint) => hash_bytes(&mint)?,
            None => SOL_ASSET_FIELD,
        };

        if !iter.iterator_is_empty() {
            return Err(ShieldedPoolError::InvalidSettlementAccounts.into());
        }

        Ok(Self {
            payer,
            owner,
            tree,
            nullifier_pda,
            asset_field,
            settlement,
        })
    }
}

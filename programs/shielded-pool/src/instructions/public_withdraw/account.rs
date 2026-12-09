use pinocchio::{address::address_eq, error::ProgramError, AccountView};
use spr_account_checks::AccountIterator;
use spr_hasher::primitives::hash_bytes;
use spr_interface::{error::ShieldedPoolError, instruction::PublicWithdrawAsset, SOL_ASSET_FIELD};

use crate::instructions::settlement::{
    validate_sol_settlement, validate_spl_withdrawal_settlement, Settlement, SettlementAccountsSol,
    SplWithdrawalAccounts,
};

/// Accounts for `public_withdraw` (tag 24):
/// - `0`: `payer` (writable, signer) — pays `fee_per_tree` and nullifier PDA rent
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
        let shielded_pool_program = iter.next_account("shielded_pool_program")?;
        let system_program = iter.next_account("system_program")?;

        if !address_eq(shielded_pool_program.address(), &crate::ID) {
            return Err(ProgramError::IncorrectProgramId);
        }
        if !pinocchio_system::check_id(system_program.address()) {
            return Err(ShieldedPoolError::InvalidSystemProgram.into());
        }

        let (asset_field, settlement) = match asset {
            PublicWithdrawAsset::Sol => {
                let sol_interface = iter.next_mut("sol_interface")?;
                let recipient = iter.next_mut("recipient")?;
                // Paying the interface itself would spend the UTXO and leave its
                // value in the pool with no UTXO to claim it.
                if address_eq(recipient.address(), sol_interface.address()) {
                    return Err(ShieldedPoolError::InvalidSettlementAccounts.into());
                }
                let sol_interface_bump = validate_sol_settlement(sol_interface, recipient)?;
                (
                    SOL_ASSET_FIELD,
                    Settlement::SolWithdrawal(SettlementAccountsSol {
                        sol_interface_account: sol_interface,
                        sol_interface_bump,
                        recipient_account: recipient,
                    }),
                )
            }
            PublicWithdrawAsset::Spl { spl_interface_bump } => {
                let cpi_authority = iter.next_account("cpi_authority")?;
                let mint = iter.next_account("mint")?;
                let spl_interface = iter.next_mut("spl_interface")?;
                let recipient_token_account = iter.next_mut("recipient_token_account")?;
                let token_program = iter.next_account("token_program")?;
                // Same as the SOL rail: the interface must not be its own recipient.
                if address_eq(recipient_token_account.address(), spl_interface.address()) {
                    return Err(ShieldedPoolError::InvalidSettlementAccounts.into());
                }
                let mint_state = validate_spl_withdrawal_settlement(
                    cpi_authority,
                    mint,
                    spl_interface,
                    recipient_token_account,
                    token_program,
                    spl_interface_bump,
                )?;
                (
                    hash_bytes(&mint_state.mint)?,
                    Settlement::SplWithdrawal(SplWithdrawalAccounts {
                        cpi_authority_account: cpi_authority,
                        mint_account: mint,
                        decimals: mint_state.decimals,
                        spl_interface_account: spl_interface,
                        user_token_account: recipient_token_account,
                        token_program_account: token_program,
                    }),
                )
            }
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

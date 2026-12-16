mod account;
mod sol;
mod spl;
pub(crate) mod validate;

pub use account::{Settlement, SettlementAccountsSol, SplDepositAccounts, SplWithdrawalAccounts};
pub(crate) use sol::settle_sol;
pub(crate) use spl::{settle_spl_deposit, settle_spl_withdrawal};
pub(crate) use validate::{
    validate_sol_settlement, validate_spl_deposit_settlement, validate_spl_withdrawal_settlement,
    ValidatedSplSettlement,
};

use pinocchio::{error::ProgramError, AccountView, ProgramResult};
use spr_account_checks::AccountIterator;

/// Read and validate one SOL withdrawal group: `sol_interface`, `recipient`.
pub(crate) fn parse_sol_withdrawal<'a>(
    iter: &mut AccountIterator<'a>,
) -> Result<Settlement<'a>, ProgramError> {
    let sol_interface = iter.next_account("sol_interface")?;
    let recipient = iter.next_account("recipient")?;
    let sol_interface_bump = validate_sol_settlement(sol_interface, recipient)?;
    Ok(Settlement::SolWithdrawal(SettlementAccountsSol {
        sol_interface_account: sol_interface,
        sol_interface_bump,
        recipient_account: recipient,
    }))
}

/// Read and validate one SPL withdrawal group: `cpi_authority`, `mint`,
/// `spl_interface`, `user_token_account`, `token_program`.
pub(crate) fn parse_spl_withdrawal<'a>(
    iter: &mut AccountIterator<'a>,
    spl_interface_bump: u8,
) -> Result<Settlement<'a>, ProgramError> {
    let cpi_authority = iter.next_non_mut("cpi_authority")?;
    let mint_account = iter.next_account("mint")?;
    let spl_interface_account = iter.next_account("spl_interface")?;
    let user_token_account = iter.next_account("user_token_account")?;
    let token_program = iter.next_account("token_program")?;
    let mint_state = validate_spl_withdrawal_settlement(
        cpi_authority,
        mint_account,
        spl_interface_account,
        user_token_account,
        token_program,
        spl_interface_bump,
    )?;
    Ok(Settlement::SplWithdrawal(SplWithdrawalAccounts {
        cpi_authority_account: cpi_authority,
        mint_account,
        decimals: mint_state.decimals,
        spl_interface_account,
        user_token_account,
        token_program_account: token_program,
    }))
}

impl<'a> Settlement<'a> {
    pub(crate) fn committed_accounts(&self) -> [&'a AccountView; 2] {
        match self {
            Self::SolDeposit(accounts) | Self::SolWithdrawal(accounts) => {
                [accounts.sol_interface_account, accounts.recipient_account]
            }
            Self::SplDeposit(accounts) => [accounts.mint_account, accounts.user_token_account],
            Self::SplWithdrawal(accounts) => [accounts.mint_account, accounts.user_token_account],
        }
    }

    pub(crate) fn settle(&self, amount: u64) -> ProgramResult {
        match self {
            Self::SolDeposit(accounts) => settle_sol(accounts, amount, true),
            Self::SolWithdrawal(accounts) => settle_sol(accounts, amount, false),
            Self::SplDeposit(accounts) => settle_spl_deposit(accounts, amount),
            Self::SplWithdrawal(accounts) => settle_spl_withdrawal(accounts, amount),
        }
    }

    pub(crate) fn is_deposit(&self) -> bool {
        matches!(self, Self::SolDeposit(_) | Self::SplDeposit(_))
    }

    pub(crate) fn spl_asset(&self) -> Result<Option<[u8; 32]>, ProgramError> {
        match self {
            Self::SolDeposit(_) | Self::SolWithdrawal(_) => Ok(None),
            Self::SplDeposit(accounts) => Ok(Some(accounts.mint_account.address().to_bytes())),
            Self::SplWithdrawal(accounts) => Ok(Some(accounts.mint_account.address().to_bytes())),
        }
    }
}

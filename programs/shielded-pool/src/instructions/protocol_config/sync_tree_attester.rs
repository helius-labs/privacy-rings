use pinocchio::{AccountView, ProgramResult};
use spr_account_checks::AccountIterator;
use spr_interface::{error::ShieldedPoolError, state::discriminator::TREE_ACCOUNT_DISCRIMINATOR};
use spr_tree::TreeAccount;

use crate::instructions::protocol_config::loader::load_protocol_config;

/// Copies the protocol config's attester into a tree. Permissionless: the
/// value comes from the config, which only the protocol authority writes, so
/// anyone may bring a tree up to date after a rotation. Works on a paused tree.
pub fn process_sync_tree_attester(accounts: &mut [AccountView]) -> ProgramResult {
    let mut iter = AccountIterator::new(accounts);
    let protocol_config = iter.next_account("protocol_config")?;
    let tree = iter.next_mut("tree")?;

    let attester = load_protocol_config(protocol_config)?.attester;
    let mut tree_account = TreeAccount::from_account_view_mut_allow_paused(
        tree,
        &crate::ID,
        TREE_ACCOUNT_DISCRIMINATOR,
    )
    .map_err(ShieldedPoolError::from)?;
    tree_account.set_attester(attester);
    Ok(())
}

//! Forward the signed verification recipe with the deployment slot from this transaction.
#![allow(unexpected_cfgs)]
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::invoke,
    program_error::ProgramError,
    pubkey,
    pubkey::Pubkey,
    sysvar::Sysvar,
};

entrypoint!(publish);

const SPP: Pubkey = pubkey!("ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW");
const DATA: Pubkey = pubkey!("CMV9fRyA66cwi1ce4bynyXR9zDU7f99gXZWCUNesp8xr");
const VAULT: Pubkey = pubkey!("CuZ42BsoBcLaNTUboJpGhekGmrYMZ7sRhwVki4frz1FB");
const VERIFY: Pubkey = pubkey!("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");
const INIT: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
const UPDATE: [u8; 8] = [219, 200, 88, 176, 158, 63, 253, 127];

fn publish(_: &Pubkey, accounts: &[AccountInfo], recipe: &[u8]) -> ProgramResult {
    let [metadata, vault, program, system, data, verifier] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if *vault.key != VAULT
        || !vault.is_signer
        || *program.key != SPP
        || *data.key != DATA
        || *verifier.key != VERIFY
        || *system.key != Pubkey::default()
        || *metadata.key != pubkey!("CKVnWP7A7f1vwxvkkXiV5wbsFLpcajBwb1mCCdZbZYM9")
    {
        return Err(ProgramError::InvalidArgument);
    }
    if !recipe.starts_with(&INIT) && !recipe.starts_with(&UPDATE) {
        return Err(ProgramError::InvalidInstructionData);
    }
    // UpgradeableLoaderState::ProgramData starts with a u32 tag and a u64 slot.
    let slot = Clock::get()?.slot.to_le_bytes();
    if data.try_borrow_data()?.get(4..12) != Some(&slot[..]) {
        return Err(ProgramError::InvalidAccountData);
    }
    invoke(
        &Instruction {
            program_id: VERIFY,
            accounts: vec![
                AccountMeta::new(*metadata.key, false),
                AccountMeta::new(VAULT, true),
                AccountMeta::new_readonly(SPP, false),
                AccountMeta::new_readonly(*system.key, false),
            ],
            data: [recipe, &slot].concat(),
        },
        accounts,
    )
}

//! Forward the signed verification recipe with the deployment slot from this transaction.
use pinocchio::{
    cpi::invoke,
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};
use solana_address::Address;

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::entrypoint!(crate::publish);
}

const SPP: Address = Address::from_str_const("ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW");
const DATA: Address = Address::from_str_const("CMV9fRyA66cwi1ce4bynyXR9zDU7f99gXZWCUNesp8xr");
const VAULT: Address = Address::from_str_const("CuZ42BsoBcLaNTUboJpGhekGmrYMZ7sRhwVki4frz1FB");
const VERIFY: Address = Address::from_str_const("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");
const INIT: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
const UPDATE: [u8; 8] = [219, 200, 88, 176, 158, 63, 253, 127];

pub fn publish(_: &Address, accounts: &mut [AccountView], recipe: &[u8]) -> ProgramResult {
    let [metadata, vault, program, system, data, verifier] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if *vault.address() != VAULT
        || !vault.is_signer()
        || *program.address() != SPP
        || *data.address() != DATA
        || *verifier.address() != VERIFY
        || *system.address() != Address::default()
        || *metadata.address()
            != Address::from_str_const("CKVnWP7A7f1vwxvkkXiV5wbsFLpcajBwb1mCCdZbZYM9")
    {
        return Err(ProgramError::InvalidArgument);
    }
    if !recipe.starts_with(&INIT) && !recipe.starts_with(&UPDATE) {
        return Err(ProgramError::InvalidInstructionData);
    }
    // UpgradeableLoaderState::ProgramData starts with a u32 tag and a u64 slot.
    let slot = Clock::get()?.slot.to_le_bytes();
    if data.try_borrow()?.get(4..12) != Some(&slot[..]) {
        return Err(ProgramError::InvalidAccountData);
    }
    let accounts = [
        InstructionAccount::writable(metadata.address()),
        InstructionAccount::writable_signer(&VAULT),
        InstructionAccount::readonly(&SPP),
        InstructionAccount::readonly(system.address()),
    ];
    let instruction = InstructionView {
        program_id: &VERIFY,
        accounts: &accounts,
        data: &[recipe, &slot].concat(),
    };
    invoke(&instruction, &[&*metadata, &*vault, &*program, &*system])
}

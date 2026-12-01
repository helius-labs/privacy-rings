use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use spr_user_registry_interface::{
    instruction::{RegisterData, RegisterV2Data},
    DerivationVersion, MergeEncryptionScheme, UserRecord,
};

use super::common::{check_record_pda, check_system_program, create_record_account, write_record};
use crate::error::{fail, UserRegistryError};

/// Creates a per-owner discriminator-1 record (`OffchainV0`) with merging disabled.
pub fn process_register(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: RegisterData,
) -> ProgramResult {
    register_with(
        program_id,
        accounts,
        data.nullifier_pubkey,
        data.viewing_pubkey,
        DerivationVersion::OffchainV0,
        UserRecord::SIZE,
    )
}

/// Creates a per-owner discriminator-2 record with an explicit `derivation_version`.
pub fn process_register_v2(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: RegisterV2Data,
) -> ProgramResult {
    register_with(
        program_id,
        accounts,
        data.nullifier_pubkey,
        data.viewing_pubkey,
        data.derivation_version,
        UserRecord::SIZE_V2,
    )
}

fn register_with(
    program_id: &Address,
    accounts: &mut [AccountView],
    nullifier_pubkey: [u8; 32],
    viewing_pubkey: [u8; 33],
    derivation_version: DerivationVersion,
    space: usize,
) -> ProgramResult {
    if accounts.len() < 4 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (head, tail) = accounts.split_at_mut(1);
    let record = &mut head[0];
    let owner = &tail[0];
    let payer = &tail[1];
    let system_program = &tail[2];

    if !owner.is_signer() || !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !record.is_writable() {
        return Err(fail(UserRegistryError::InvalidRecordAccount));
    }
    check_system_program(system_program)?;

    let owner_address = *owner.address();
    let bump = check_record_pda(record, &owner_address, program_id)?;

    if record.owned_by(program_id) || !record.is_data_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    create_record_account(record, payer, &owner_address, bump, space, program_id)?;

    let state = UserRecord {
        owner: (*owner_address.as_array()).into(),
        bump,
        nullifier_pubkey,
        viewing_pubkey,
        merge_encryption: MergeEncryptionScheme::Disabled,
        derivation_version,
    };
    write_record(record, &state)
}

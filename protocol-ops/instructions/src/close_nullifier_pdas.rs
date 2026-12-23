use alloc::{vec, vec::Vec};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spr_interface::{instruction::tag, pda, PROGRAM_ID_PUBKEY};

/// Heap size in bytes requested for v1 `close_nullifier_pdas` transactions
/// executed through Squads `execute_sync`. Squads exceeds the default 32 KiB
/// heap above 54 PDAs; 64 KiB fits a full 57-PDA batch cleanly.
pub const CLOSE_NULLIFIER_PDAS_HEAP_SIZE: u32 = 64 * 1024;

pub struct CloseNullifierPdas {
    pub authority: Pubkey,
    pub tree: Pubkey,
    pub reimbursement_recipient: Pubkey,
    pub nullifiers: Vec<[u8; 32]>,
}

impl CloseNullifierPdas {
    pub fn instruction(&self) -> Instruction {
        let mut accounts = vec![
            AccountMeta::new_readonly(self.authority, true),
            AccountMeta::new_readonly(pda::protocol_config(), false),
            AccountMeta::new(self.tree, false),
            AccountMeta::new(self.reimbursement_recipient, false),
        ];
        accounts.extend(
            self.nullifiers.iter().map(|nullifier| {
                AccountMeta::new(pda::nullifier_pda(&self.tree, nullifier).0, false)
            }),
        );

        Instruction {
            program_id: PROGRAM_ID_PUBKEY,
            accounts,
            data: vec![tag::CLOSE_NULLIFIER_PDAS],
        }
    }
}

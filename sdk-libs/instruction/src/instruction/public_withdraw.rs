use alloc::vec;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spr_interface::{
    instruction::{tag, PublicWithdrawAsset, PublicWithdrawInputs, PublicWithdrawIxData},
    pda, PROGRAM_ID_PUBKEY, SHIELDED_POOL_CPI_AUTHORITY_PUBKEY, SOL_INTERFACE_PUBKEY,
};

/// SPL withdrawal settlement accounts for [`PublicWithdraw`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicWithdrawSplAccounts {
    pub mint: Pubkey,
    pub recipient_token_account: Pubkey,
    pub token_program: Pubkey,
}

/// Settlement target for [`PublicWithdraw`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicWithdrawSettlement {
    Sol { recipient: Pubkey },
    Spl(PublicWithdrawSplAccounts),
}

/// Builder for the proofless `public_withdraw` instruction (tag 24).
///
/// # Privacy & security warning
///
/// Calling `public_withdraw` permanently publishes on-chain:
/// - the withdrawn UTXO's amount and asset;
/// - the owner's wallet-wide `nullifier_secret` (`nullifier_pk` does not rotate,
///   so this discloses the secret for every past and future UTXO of this owner,
///   including policy-ring UTXOs).
///
/// Consequences of publishing `nullifier_secret`:
/// - It is the only owner-side gate on `merge_transact` (anyone with a UTXO's
///   preimage — including public deposit outputs and now-decryptable merge
///   outputs — can force-merge it, invalidating in-flight spends) and
///   `ring_authority_transact` (a ring with `ring_authority_transact` enabled
///   that holds the preimages can take that owner's ring UTXOs under its policy).
/// - Every sender who ever paid this owner and every viewing/auditor key holder
///   who knows a UTXO's blinding can compute its nullifier and track when it is
///   spent. All merge outputs of this owner also become decryptable and
///   traceable.
/// - Retire this owner key / wallet after using `public_withdraw`.
/// - Direct spending of default-ring UTXOs via `transact` still requires the
///   owner's signature (Ed25519 or PDA `invoke_signed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicWithdraw {
    pub payer: Pubkey,
    pub owner: Pubkey,
    pub tree: Pubkey,
    pub nullifier: [u8; 32],
    /// Selects the asset and the settlement accounts; the builder derives the
    /// canonical `spl_interface_bump` from it.
    pub settlement: PublicWithdrawSettlement,
    pub inputs: PublicWithdrawInputs,
}

impl PublicWithdraw {
    pub fn instruction(&self) -> Instruction {
        let (nullifier_pda, _) = pda::nullifier_pda(&self.tree, &self.nullifier);

        let mut accounts = vec![
            AccountMeta::new(self.payer, true),
            AccountMeta::new_readonly(self.owner, true),
            AccountMeta::new(self.tree, false),
            AccountMeta::new(nullifier_pda, false),
            AccountMeta::new_readonly(PROGRAM_ID_PUBKEY, false),
            AccountMeta::new_readonly(Pubkey::default(), false),
        ];
        let asset = match self.settlement {
            PublicWithdrawSettlement::Sol { recipient } => {
                accounts.extend([
                    AccountMeta::new(SOL_INTERFACE_PUBKEY, false),
                    AccountMeta::new(recipient, false),
                ]);
                PublicWithdrawAsset::Sol
            }
            PublicWithdrawSettlement::Spl(spl) => {
                let (spl_interface, spl_interface_bump) = pda::spl_interface_with_bump(&spl.mint);
                accounts.extend([
                    AccountMeta::new_readonly(SHIELDED_POOL_CPI_AUTHORITY_PUBKEY, false),
                    AccountMeta::new_readonly(spl.mint, false),
                    AccountMeta::new(spl_interface, false),
                    AccountMeta::new(spl.recipient_token_account, false),
                    AccountMeta::new_readonly(spl.token_program, false),
                ]);
                PublicWithdrawAsset::Spl { spl_interface_bump }
            }
        };

        let mut data = vec![tag::PUBLIC_WITHDRAW];
        data.extend_from_slice(
            &PublicWithdrawIxData {
                asset,
                inputs: self.inputs.clone(),
            }
            .serialize()
            .expect("fixed-size instruction data always serializes"),
        );

        Instruction {
            program_id: PROGRAM_ID_PUBKEY,
            accounts,
            data,
        }
    }
}

use alloc::vec::Vec;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spr_interface::{
    instruction::{tag, PublicWithdrawAsset, PublicWithdrawIxData},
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
    pub settlement: PublicWithdrawSettlement,
    pub data: PublicWithdrawIxData,
}

impl PublicWithdraw {
    /// Builds the `public_withdraw` instruction with canonical PDA derivation.
    ///
    /// Note: updates `self.data.asset` to match `self.settlement` (computing
    /// the canonical `spl_interface_bump` for SPL withdrawals).
    pub fn instruction(&self) -> Instruction {
        let (nullifier_pda, _) = pda::nullifier_pda(&self.tree, &self.nullifier);

        let mut data_payload = self.data.clone();
        let mut accounts = Vec::with_capacity(11);
        accounts.push(AccountMeta::new(self.payer, true));
        accounts.push(AccountMeta::new_readonly(self.owner, true));
        accounts.push(AccountMeta::new(self.tree, false));
        accounts.push(AccountMeta::new(nullifier_pda, false));
        accounts.push(AccountMeta::new_readonly(PROGRAM_ID_PUBKEY, false));
        accounts.push(AccountMeta::new_readonly(Pubkey::default(), false));

        match self.settlement {
            PublicWithdrawSettlement::Sol { recipient } => {
                data_payload.asset = PublicWithdrawAsset::Sol;
                accounts.push(AccountMeta::new(SOL_INTERFACE_PUBKEY, false));
                accounts.push(AccountMeta::new(recipient, false));
            }
            PublicWithdrawSettlement::Spl(spl) => {
                let (spl_interface, spl_interface_bump) = pda::spl_interface_with_bump(&spl.mint);
                data_payload.asset = PublicWithdrawAsset::Spl { spl_interface_bump };
                accounts.push(AccountMeta::new_readonly(
                    SHIELDED_POOL_CPI_AUTHORITY_PUBKEY,
                    false,
                ));
                accounts.push(AccountMeta::new_readonly(spl.mint, false));
                accounts.push(AccountMeta::new(spl_interface, false));
                accounts.push(AccountMeta::new(spl.recipient_token_account, false));
                accounts.push(AccountMeta::new_readonly(spl.token_program, false));
            }
        }

        let serialized = data_payload
            .serialize()
            .expect("PublicWithdrawIxData serialization is infallible");
        let mut data = Vec::with_capacity(1 + serialized.len());
        data.push(tag::PUBLIC_WITHDRAW);
        data.extend_from_slice(&serialized);

        Instruction {
            program_id: PROGRAM_ID_PUBKEY,
            accounts,
            data,
        }
    }
}

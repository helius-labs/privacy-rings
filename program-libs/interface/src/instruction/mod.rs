#[cfg(feature = "borsh")]
use alloc::vec::Vec;
pub mod instruction_data;
#[cfg(feature = "borsh")]
use borsh::BorshSerialize;
pub use instruction_data::{
    deposit_blinding, fetch_tag, settlement_accounts, validate_input_tree_contexts,
    validate_interface_transfers, CacheAccess, CacheWrite, CircuitId, CreateCacheData,
    CreateProtocolConfigData, CreateRingConfigData, DepositAssetKind, DepositEntry,
    DepositEntryRef, DepositIxData, DepositIxDataRef, EncryptedRingDepositData,
    EncryptedRingDepositDataRef, ExternalDataPreimage, InputUtxo, InterfaceTransfer,
    MergeExternalDataHash, MergeRingIxData, MergeRingIxDataRef, MergeTransactIxData,
    MergeTransactIxDataRef, MessageData, OutputDataRef, OutputUtxo, OwnerTag, PauseTreeData,
    PublicWithdrawAsset, PublicWithdrawInputs, PublicWithdrawInputsRef, PublicWithdrawIxData,
    PublicWithdrawIxDataRef, ResolvedOutput, RingDepositEntry, RingDepositEntryRef,
    RingDepositIxData, RingDepositIxDataRef, SetRingActivationData, TransactIxData,
    TransactIxDataRef, TransactOutput, TransactOutputRef, TransactProof, TreeContext,
    UpdateProtocolConfigData, UpdateRingConfigData, DEPOSIT_BLINDING_DOMAIN, MAX_DEPOSIT_ASSETS,
    PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN, PUBLIC_WITHDRAW_SPL_MINT_ACCOUNT_INDEX,
    PUBLIC_WITHDRAW_UTXO_PATH_LEN,
};
#[cfg(feature = "tree")]
pub use instruction_data::{
    BatchUpdateNullifierTreeData, CreateTreeData, NullifierTreeProof, SetTreeFeesData,
};
pub use spr_event::{tag, tag::InstructionTag};

#[cfg(feature = "borsh")]
pub fn encode_instruction<T: BorshSerialize>(tag: u8, payload: &T) -> Vec<u8> {
    let mut data = vec![tag];
    payload
        .serialize(&mut data)
        .expect("shielded-pool instruction serialization is infallible");
    data
}

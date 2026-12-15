use alloc::vec::Vec;
use wincode::{SchemaRead, SchemaWrite};

use super::DepositAssetKind;
use crate::state::{NULLIFIER_TREE_HEIGHT, STATE_HEIGHT};

/// Asset settled by [`PublicWithdrawIxData`], the same tagged enum a deposit
/// uses: `Sol` takes `(sol_interface, recipient)`, `Spl` takes
/// `(cpi_authority, mint, spl_interface, recipient_token_account,
/// token_program)`, the order of a `transact` SPL withdrawal.
pub type PublicWithdrawAsset = DepositAssetKind;

/// The UTXO being spent, revealed by its owner.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PublicWithdrawUtxo {
    pub amount: u64,
    pub data_hash: [u8; 32],
    pub blinding: [u8; 32],
    pub nullifier_secret: [u8; 32],
}

/// Shows the UTXO hash is in the UTXO tree.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct UtxoInclusionProof {
    pub leaf_index: u32,
    pub root_index: u16,
    pub path: [[u8; 32]; STATE_HEIGHT],
}

/// Shows the nullifier is not in the nullifier tree.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct NullifierNonInclusionProof {
    pub low_value: [u8; 32],
    pub next_value: [u8; 32],
    pub low_leaf_index: u64,
    pub root_index: u16,
    pub low_path: [[u8; 32]; NULLIFIER_TREE_HEIGHT as usize],
}

/// What the owner reveals to spend one default-ring UTXO without a proof.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PublicWithdrawInputs {
    pub utxo: PublicWithdrawUtxo,
    pub utxo_inclusion: UtxoInclusionProof,
    pub nullifier_non_inclusion: NullifierNonInclusionProof,
}

/// Proofless public withdrawal of one default-ring UTXO (`public_withdraw`, tag 24).
///
/// SPP checks every single-input circuit rule natively, without a Groth16
/// proof, prover, cosigner, or forester. `asset` declares the settlement
/// account layout; `inputs` is what the UTXO is checked against.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PublicWithdrawIxData {
    pub asset: PublicWithdrawAsset,
    pub inputs: PublicWithdrawInputs,
}

impl PublicWithdrawIxData {
    pub fn serialize(&self) -> Result<Vec<u8>, wincode::Error> {
        Ok(wincode::serialize(self)?)
    }
}

/// Borrowed view of [`PublicWithdrawUtxo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct PublicWithdrawUtxoRef<'a> {
    pub amount: u64,
    pub data_hash: &'a [u8; 32],
    pub blinding: &'a [u8; 32],
    pub nullifier_secret: &'a [u8; 32],
}

/// Borrowed view of [`UtxoInclusionProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct UtxoInclusionProofRef<'a> {
    pub leaf_index: u32,
    pub root_index: u16,
    pub path: &'a [[u8; 32]; STATE_HEIGHT],
}

/// Borrowed view of [`NullifierNonInclusionProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct NullifierNonInclusionProofRef<'a> {
    pub low_value: &'a [u8; 32],
    pub next_value: &'a [u8; 32],
    pub low_leaf_index: u64,
    pub root_index: u16,
    pub low_path: &'a [[u8; 32]; NULLIFIER_TREE_HEIGHT as usize],
}

/// Borrowed view of [`PublicWithdrawInputs`]: the 32-level UTXO path and
/// 40-level nullifier path alias the instruction buffer, so neither is copied
/// onto the SBF stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct PublicWithdrawInputsRef<'a> {
    pub utxo: PublicWithdrawUtxoRef<'a>,
    pub utxo_inclusion: UtxoInclusionProofRef<'a>,
    pub nullifier_non_inclusion: NullifierNonInclusionProofRef<'a>,
}

/// Borrowed on-chain view of [`PublicWithdrawIxData`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct PublicWithdrawIxDataRef<'a> {
    pub asset: PublicWithdrawAsset,
    pub inputs: PublicWithdrawInputsRef<'a>,
}

impl<'a> PublicWithdrawIxDataRef<'a> {
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, wincode::ReadError> {
        wincode::deserialize_exact(data)
    }
}

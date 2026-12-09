use alloc::vec::Vec;
use wincode::{SchemaRead, SchemaWrite};

/// Height of the UTXO sparse Merkle tree (inclusion path length).
pub const PUBLIC_WITHDRAW_UTXO_PATH_LEN: usize = 32;

/// Height of the indexed nullifier Merkle tree (non-inclusion path length).
pub const PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN: usize = 40;

/// Position of the SPL mint in the `public_withdraw` account list:
/// `payer`, `owner`, `tree`, `nullifier_pda`, the program, the System program,
/// `spl_interface`, `recipient_token_account`, `cpi_authority`, then `mint`.
/// Indexers read the withdrawn asset from it.
pub const PUBLIC_WITHDRAW_SPL_MINT_ACCOUNT_INDEX: usize = 9;

/// Asset settled by [`PublicWithdrawIxData`].
///
/// Mirrors [`super::DepositAssetKind`]: `Sol` takes `(sol_interface, recipient)`,
/// `Spl` takes `(spl_interface, recipient_token_account, cpi_authority, mint,
/// token_program)`, so both start with the interface and the recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum PublicWithdrawAsset {
    Sol,
    Spl {
        /// Canonical bump of the initialized per-mint SPL interface PDA.
        spl_interface_bump: u8,
    },
}

/// What the owner reveals to spend one default-ring UTXO without a proof: the
/// UTXO preimage, `nullifier_secret`, the UTXO inclusion path and the nullifier
/// non-inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PublicWithdrawInputs {
    pub amount: u64,
    pub data_hash: [u8; 32],
    pub blinding: [u8; 32],
    pub nullifier_secret: [u8; 32],
    pub utxo_leaf_index: u32,
    pub utxo_tree_root_index: u16,
    pub utxo_path: [[u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN],
    pub nullifier_low_value: [u8; 32],
    pub nullifier_next_value: [u8; 32],
    pub nullifier_low_path_index: u64,
    pub nullifier_tree_root_index: u16,
    pub nullifier_low_path: [[u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN],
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

/// Borrowed view of [`PublicWithdrawInputs`]: the 32-level UTXO path and
/// 40-level nullifier path alias the instruction buffer, so neither is copied
/// onto the SBF stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct PublicWithdrawInputsRef<'a> {
    pub amount: u64,
    pub data_hash: &'a [u8; 32],
    pub blinding: &'a [u8; 32],
    pub nullifier_secret: &'a [u8; 32],
    pub utxo_leaf_index: u32,
    pub utxo_tree_root_index: u16,
    pub utxo_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN],
    pub nullifier_low_value: &'a [u8; 32],
    pub nullifier_next_value: &'a [u8; 32],
    pub nullifier_low_path_index: u64,
    pub nullifier_tree_root_index: u16,
    pub nullifier_low_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN],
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

use alloc::vec::Vec;
use wincode::{SchemaRead, SchemaWrite};

/// Height of the UTXO sparse Merkle tree (inclusion path length).
pub const PUBLIC_WITHDRAW_UTXO_PATH_LEN: usize = 32;

/// Height of the indexed nullifier Merkle tree (non-inclusion path length).
pub const PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN: usize = 40;

/// Serialized length of the fixed payload following [`PublicWithdrawAsset`]:
/// `amount(8) + data_hash(32) + blinding(32) + nullifier_secret(32)
/// + utxo_leaf_index(4) + utxo_tree_root_index(2) + utxo_path(32*32)
/// + nullifier_low_value(32) + nullifier_next_value(32)
/// + nullifier_low_path_index(8) + nullifier_tree_root_index(2)
/// + nullifier_low_path(40*32)`.
pub const PUBLIC_WITHDRAW_BODY_LEN: usize = 8
    + 32
    + 32
    + 32
    + 4
    + 2
    + PUBLIC_WITHDRAW_UTXO_PATH_LEN * 32
    + 32
    + 32
    + 8
    + 2
    + PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN * 32;

/// Asset settled by [`PublicWithdrawIxData`].
///
/// Mirrors [`super::DepositAssetKind`]: `Sol` takes `(sol_interface, recipient)`,
/// `Spl` takes `(cpi_authority, mint, spl_interface, recipient_token_account,
/// token_program)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum PublicWithdrawAsset {
    Sol,
    Spl {
        /// Canonical bump of the initialized per-mint SPL interface PDA.
        spl_interface_bump: u8,
    },
}

/// Proofless public withdrawal of one default-ring UTXO (`public_withdraw`, tag 24).
///
/// The owner reveals the UTXO preimage, `nullifier_secret`, state inclusion
/// path, and nullifier non-inclusion proof; SPP verifies every single-input
/// circuit rule natively without a Groth16 proof, prover, cosigner, or
/// forester.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct PublicWithdrawIxData {
    pub asset: PublicWithdrawAsset,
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

impl PublicWithdrawIxData {
    pub fn serialize(&self) -> Result<Vec<u8>, wincode::Error> {
        Ok(wincode::serialize(self)?)
    }
}

/// Zero-copy borrowed view of [`PublicWithdrawIxData`]: the 32-level UTXO path
/// and 40-level nullifier path alias the instruction buffer directly, keeping
/// stack usage tiny on SBF.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead)]
pub struct PublicWithdrawIxDataRef<'a> {
    pub asset: PublicWithdrawAsset,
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

impl<'a> PublicWithdrawIxDataRef<'a> {
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, wincode::ReadError> {
        wincode::deserialize_exact(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_withdraw_ref_borrows_wire_bytes_and_rejects_trailing_bytes() {
        let ix = PublicWithdrawIxData {
            asset: PublicWithdrawAsset::Spl {
                spl_interface_bump: 253,
            },
            amount: 123_456,
            data_hash: [0x11; 32],
            blinding: [0x22; 32],
            nullifier_secret: [0x33; 32],
            utxo_leaf_index: 7,
            utxo_tree_root_index: 3,
            utxo_path: [[0x44; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN],
            nullifier_low_value: [0x55; 32],
            nullifier_next_value: [0x66; 32],
            nullifier_low_path_index: 9,
            nullifier_tree_root_index: 5,
            nullifier_low_path: [[0x77; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN],
        };
        let bytes = ix.serialize().unwrap();
        assert_eq!(bytes.len(), 2 + PUBLIC_WITHDRAW_BODY_LEN);

        let view = PublicWithdrawIxDataRef::from_bytes(&bytes).unwrap();
        assert_eq!(view.asset, ix.asset);
        assert_eq!(view.amount, ix.amount);
        assert_eq!(view.utxo_path, &ix.utxo_path);
        assert_eq!(view.nullifier_low_path, &ix.nullifier_low_path);

        let mut with_trailing = bytes.clone();
        with_trailing.push(0);
        assert!(PublicWithdrawIxDataRef::from_bytes(&with_trailing).is_err());
        assert!(PublicWithdrawIxDataRef::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn shared_public_withdraw_encoding_vector_matches_rust() {
        use spr_hasher::sha256::Sha256;
        use spr_hasher::Hasher;

        let mut utxo_path = [[0u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN];
        for (i, slot) in utxo_path.iter_mut().enumerate() {
            *slot = [(0x10 + i) as u8; 32];
        }
        let mut nf_path = [[0u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN];
        for (i, slot) in nf_path.iter_mut().enumerate() {
            *slot = [(0x40 + i) as u8; 32];
        }
        let make = |asset| PublicWithdrawIxData {
            asset,
            amount: 0x0102_0304_0506_0708,
            data_hash: [0x01; 32],
            blinding: [0x02; 32],
            nullifier_secret: [0x03; 32],
            utxo_leaf_index: 0x1122_3344,
            utxo_tree_root_index: 0x0506,
            utxo_path,
            nullifier_low_value: [0x04; 32],
            nullifier_next_value: [0x05; 32],
            nullifier_low_path_index: 0x0100_0000_0000_0009,
            nullifier_tree_root_index: 0x0708,
            nullifier_low_path: nf_path,
        };

        let sol_bytes = make(PublicWithdrawAsset::Sol).serialize().unwrap();
        let spl_bytes = make(PublicWithdrawAsset::Spl {
            spl_interface_bump: 253,
        })
        .serialize()
        .unwrap();
        let sol_sha = Sha256::hash(&sol_bytes).unwrap();
        let spl_sha = Sha256::hash(&spl_bytes).unwrap();

        let to_hex = |b: &[u8]| -> alloc::string::String {
            let mut s = alloc::string::String::with_capacity(b.len() * 2);
            for byte in b {
                use core::fmt::Write;
                let _ = write!(&mut s, "{byte:02x}");
            }
            s
        };
        let raw = include_str!("../../../../../test-vectors/public_withdraw_encoding.json");
        let expected_sol = alloc::format!("\"sol_payload_sha256\": \"{}\"", to_hex(&sol_sha));
        let expected_spl = alloc::format!("\"spl_payload_sha256\": \"{}\"", to_hex(&spl_sha));
        assert!(
            raw.contains(&expected_sol),
            "sol_payload_sha256 mismatch: expected {expected_sol}"
        );
        assert!(
            raw.contains(&expected_spl),
            "spl_payload_sha256 mismatch: expected {expected_spl}"
        );
    }
}

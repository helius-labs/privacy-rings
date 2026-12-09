use pinocchio::error::ProgramError;
use spr_hasher::{primitives::solana_owner_identity, Hasher, Poseidon};
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN, PUBLIC_WITHDRAW_UTXO_PATH_LEN},
};
use spr_tree::{verify_inclusion_proof, verify_non_inclusion_proof, TreeError};

use crate::instructions::{
    hash::{field_from_u64, UTXO_DOMAIN_FIELD},
    shared::{caused_by, check_field_element},
};

/// What the owner reveals to spend one UTXO without a proof, and the tree
/// state it is checked against. `owner` is the signer, `asset_field` comes from
/// the validated settlement accounts, and `tree_id` and both roots come from
/// the tree account.
pub struct PublicWithdrawCheck<'a> {
    pub owner: &'a [u8; 32],
    pub tree_id: &'a [u8; 32],
    pub asset_field: &'a [u8; 32],
    pub amount: u64,
    pub data_hash: &'a [u8; 32],
    pub blinding: &'a [u8; 32],
    pub nullifier_secret: &'a [u8; 32],
    pub utxo_leaf_index: u32,
    pub utxo_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_UTXO_PATH_LEN],
    pub utxo_root: &'a [u8; 32],
    pub nullifier_low_value: &'a [u8; 32],
    pub nullifier_next_value: &'a [u8; 32],
    pub nullifier_low_path_index: u64,
    pub nullifier_low_path: &'a [[u8; 32]; PUBLIC_WITHDRAW_NULLIFIER_PATH_LEN],
    pub nullifier_root: &'a [u8; 32],
}

impl PublicWithdrawCheck<'_> {
    /// Enforce what the transfer circuit enforces for one default-ring input
    /// and return its nullifier: the UTXO hash rebuilt from the revealed
    /// preimage is in the UTXO tree, and its nullifier is not in the nullifier
    /// tree. The differential test runs the same cases through the circuit.
    ///
    /// The hash fixes `UTXO_DOMAIN` and the default `ring_hash`, so a dummy,
    /// address-domain or ring UTXO cannot reproduce a leaf.
    pub fn verify(&self) -> Result<[u8; 32], ProgramError> {
        if self.amount == 0 {
            return Err(ShieldedPoolError::ZeroWithdrawAmount.into());
        }
        let non_canonical = ShieldedPoolError::NonCanonicalWithdrawField;
        check_field_element(
            self.data_hash,
            "public_withdraw data_hash",
            None,
            non_canonical,
        )?;
        check_field_element(
            self.blinding,
            "public_withdraw blinding",
            None,
            non_canonical,
        )?;
        check_field_element(
            self.nullifier_secret,
            "public_withdraw nullifier_secret",
            None,
            non_canonical,
        )?;

        let hash_failed = || caused_by(ShieldedPoolError::InvalidInstructionData);
        let nullifier_pk =
            Poseidon::hashv(&[self.nullifier_secret.as_slice()]).map_err(hash_failed())?;
        let owner_identity = solana_owner_identity(self.owner).map_err(hash_failed())?;
        let owner_hash = Poseidon::hashv(&[owner_identity.as_slice(), nullifier_pk.as_slice()])
            .map_err(hash_failed())?;
        let owner_utxo_hash = Poseidon::hashv(&[owner_hash.as_slice(), self.blinding.as_slice()])
            .map_err(hash_failed())?;
        // Poseidon(0, 0), the `ring_hash` under no ring program, is the
        // height-1 zero node.
        let default_ring_hash = Poseidon::zero_bytes()[1];
        let utxo_hash = Poseidon::hashv(&[
            UTXO_DOMAIN_FIELD.as_slice(),
            self.tree_id.as_slice(),
            self.asset_field.as_slice(),
            field_from_u64(self.amount).as_slice(),
            self.data_hash.as_slice(),
            default_ring_hash.as_slice(),
            owner_utxo_hash.as_slice(),
        ])
        .map_err(hash_failed())?;
        let nullifier = Poseidon::hashv(&[
            utxo_hash.as_slice(),
            self.blinding.as_slice(),
            self.nullifier_secret.as_slice(),
        ])
        .map_err(hash_failed())?;

        let inclusion_failed = ShieldedPoolError::UtxoInclusionVerificationFailed;
        if !verify_inclusion_proof(
            &utxo_hash,
            u64::from(self.utxo_leaf_index),
            self.utxo_path,
            self.utxo_root,
        )
        .map_err(proof_error(inclusion_failed))?
        {
            return Err(inclusion_failed.into());
        }

        let non_inclusion_failed = ShieldedPoolError::NullifierNonInclusionVerificationFailed;
        if !verify_non_inclusion_proof(
            &nullifier,
            self.nullifier_low_value,
            self.nullifier_next_value,
            self.nullifier_low_path_index,
            self.nullifier_low_path,
            self.nullifier_root,
        )
        .map_err(proof_error(non_inclusion_failed))?
        {
            return Err(non_inclusion_failed.into());
        }

        Ok(nullifier)
    }
}

/// A non-canonical path or range value keeps its own code; any other failure
/// to evaluate a proof is reported as that proof failing.
fn proof_error(failed: ShieldedPoolError) -> impl Fn(TreeError) -> ProgramError {
    move |error| match error {
        TreeError::NonCanonicalFieldElement => ShieldedPoolError::NonCanonicalWithdrawField.into(),
        _ => failed.into(),
    }
}

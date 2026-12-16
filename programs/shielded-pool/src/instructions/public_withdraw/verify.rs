//! Native checks for `public_withdraw`. Together they enforce what the transfer
//! circuit enforces for one default-ring input; the differential test runs the
//! same cases through the circuit.

use pinocchio::error::ProgramError;
use spr_hasher::{primitives::solana_owner_identity, Hasher, Poseidon};
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{NullifierNonInclusionProofRef, PublicWithdrawUtxoRef, UtxoInclusionProofRef},
};
use spr_tree::{merkle_root_from_path, verify_non_inclusion};

use crate::instructions::{
    hash::{field_from_u64, UTXO_DOMAIN_FIELD},
    shared::{caused_by, check_field_element},
};

/// Hashes the UTXO its owner reveals and derives its nullifier. Returns
/// `(utxo_hash, nullifier)`.
///
/// `owner` is the signer, `tree_id` comes from the tree account and
/// `asset_field` from the validated settlement accounts, so the hash only
/// matches a UTXO of this owner, tree and asset. It fixes `UTXO_DOMAIN` and
/// the default `ring_hash`, so a dummy, address-domain or ring UTXO cannot
/// reproduce a leaf.
///
/// Steps:
/// 1. Reject a zero amount.
/// 2. Reject a `data_hash`, `blinding` or `nullifier_secret` that is not a
///    canonical BN254 scalar.
/// 3. Hash the owner: `nullifier_pk`, `owner_hash`, `owner_utxo_hash`.
/// 4. Hash the UTXO.
/// 5. Derive the nullifier.
pub fn hash_utxo(
    owner: &[u8; 32],
    tree_id: &[u8; 32],
    asset_field: &[u8; 32],
    utxo: &PublicWithdrawUtxoRef<'_>,
) -> Result<([u8; 32], [u8; 32]), ProgramError> {
    // 1. Reject a zero amount.
    if utxo.amount == 0 {
        return Err(ShieldedPoolError::ZeroWithdrawAmount.into());
    }
    // 2. Reject a revealed value that is not a canonical BN254 scalar.
    check_field_element(
        utxo.data_hash,
        "public_withdraw data_hash",
        None,
        ShieldedPoolError::NonCanonicalWithdrawDataHash,
    )?;
    check_field_element(
        utxo.blinding,
        "public_withdraw blinding",
        None,
        ShieldedPoolError::NonCanonicalWithdrawBlinding,
    )?;
    check_field_element(
        utxo.nullifier_secret,
        "public_withdraw nullifier_secret",
        None,
        ShieldedPoolError::NonCanonicalWithdrawNullifierSecret,
    )?;

    // 3. Hash the owner. `nullifier_pk` binds the revealed secret to the
    // UTXO, and `owner` is the signer.
    let hash_failed = || caused_by(ShieldedPoolError::InvalidInstructionData);
    let nullifier_pk =
        Poseidon::hashv(&[utxo.nullifier_secret.as_slice()]).map_err(hash_failed())?;
    let owner_identity = solana_owner_identity(owner).map_err(hash_failed())?;
    let owner_hash = Poseidon::hashv(&[owner_identity.as_slice(), nullifier_pk.as_slice()])
        .map_err(hash_failed())?;
    let owner_utxo_hash = Poseidon::hashv(&[owner_hash.as_slice(), utxo.blinding.as_slice()])
        .map_err(hash_failed())?;

    // 4. Hash the UTXO. Poseidon(0, 0), the `ring_hash` under no ring
    // program, is the height-1 zero node.
    let default_ring_hash = Poseidon::zero_bytes()[1];
    let utxo_hash = Poseidon::hashv(&[
        UTXO_DOMAIN_FIELD.as_slice(),
        tree_id.as_slice(),
        asset_field.as_slice(),
        field_from_u64(utxo.amount).as_slice(),
        utxo.data_hash.as_slice(),
        default_ring_hash.as_slice(),
        owner_utxo_hash.as_slice(),
    ])
    .map_err(hash_failed())?;

    // 5. Derive the nullifier, as the transfer circuit does.
    let nullifier = Poseidon::hashv(&[
        utxo_hash.as_slice(),
        utxo.blinding.as_slice(),
        utxo.nullifier_secret.as_slice(),
    ])
    .map_err(hash_failed())?;

    Ok((utxo_hash, nullifier))
}

/// Checks that `utxo_hash` is the leaf at `proof.leaf_index` of the UTXO tree
/// with root `root`. A non-canonical path element fails the check; see
/// [`spr_tree::merkle`].
pub fn verify_utxo_inclusion(
    utxo_hash: &[u8; 32],
    proof: &UtxoInclusionProofRef<'_>,
    root: &[u8; 32],
) -> Result<(), ProgramError> {
    let failed = ShieldedPoolError::UtxoInclusionVerificationFailed;
    let computed_root = merkle_root_from_path(utxo_hash, u64::from(proof.leaf_index), proof.path)
        .map_err(caused_by(failed))?;
    if computed_root != *root {
        return Err(failed.into());
    }
    Ok(())
}

/// Checks that `nullifier` is not in the nullifier tree with root `root`: it
/// lies strictly between the two values of a low leaf that is in the tree.
pub fn verify_nullifier_non_inclusion(
    nullifier: &[u8; 32],
    proof: &NullifierNonInclusionProofRef<'_>,
    root: &[u8; 32],
) -> Result<(), ProgramError> {
    verify_non_inclusion(
        nullifier,
        proof.low_value,
        proof.next_value,
        proof.low_leaf_index,
        proof.low_path,
        root,
    )
    .map_err(caused_by(
        ShieldedPoolError::NullifierNonInclusionVerificationFailed,
    ))
}

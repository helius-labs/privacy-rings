use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use spr_hasher::{Hasher, Poseidon};
use spr_instruction::instruction::{PublicWithdraw, PublicWithdrawSettlement};
use spr_interface::{
    instruction::{
        NullifierNonInclusionProof, PublicWithdrawInputs, PublicWithdrawUtxo, UtxoInclusionProof,
    },
    pda,
    state::{NULLIFIER_TREE_HEIGHT, STATE_HEIGHT},
    ZERO_NULLIFIER_PUBKEY,
};
use spr_keypair::NullifierKey;
use spr_transaction::{DataRecord, WalletUtxo, SOL_MINT};

use crate::{
    client::{AsyncIndexer, AsyncSprClient, BlockingIndexer, BlockingRpc, SprClient},
    error::ClientError,
    rpc::{AsyncRpc, IndexerRpcConfig},
};

/// Compute-unit budget for a standalone `public_withdraw` transaction.
/// A withdrawal uses about 79k CU for SOL and 80k for SPL.
pub const PUBLIC_WITHDRAW_CU_LIMIT: u32 = 200_000;

/// Typed `nullifier_secret` source for [`PublicWithdrawRequest`], preventing
/// raw left-aligned byte mistakes before any secret leaves the machine.
#[derive(Clone, Copy)]
pub enum PublicWithdrawSecret<'a> {
    /// Standard wallet or shielded-PDA nullifier key (right-aligned 31-byte
    /// secret). Use this variant for any `ShieldedPda` with a derived secret.
    Wallet(&'a NullifierKey),
    /// Zero secret (`[0; 32]`, `nullifier_pk = Poseidon(0)`) for an unshielded
    /// `PdaOwner` UTXO. Shielded PDAs with a derived secret use [`Self::Wallet`].
    PdaZero,
}

impl PublicWithdrawSecret<'_> {
    fn to_field_bytes(self) -> [u8; 32] {
        match self {
            Self::Wallet(key) => {
                let mut out = [0u8; 32];
                out[1..].copy_from_slice(&*key.secret());
                out
            }
            Self::PdaZero => [0u8; 32],
        }
    }
}

/// Inputs to build a proofless `public_withdraw` instruction (tag 24).
///
/// Submitting the instruction publishes the owner's wallet-wide
/// `nullifier_secret` on-chain for good. [`PublicWithdraw`] documents what
/// that costs; retire the key afterwards.
pub struct PublicWithdrawRequest<'a> {
    pub utxo: &'a WalletUtxo,
    pub secret: PublicWithdrawSecret<'a>,
    /// Pays the transaction fee and `fee_per_tree`.
    pub payer: Pubkey,
    /// UTXO owner (must sign the transaction or sign via PDA `invoke_signed`).
    pub owner: Pubkey,
    /// Public SOL or SPL destination accounts.
    pub settlement: PublicWithdrawSettlement,
    pub indexer_config: Option<IndexerRpcConfig>,
}

fn validate_and_derive_secret(
    request: &PublicWithdrawRequest<'_>,
) -> Result<[u8; 32], ClientError> {
    let utxo = request.utxo;
    if utxo.utxo.amount == 0 {
        return Err(ClientError::InvalidPublicWithdraw("amount must be nonzero"));
    }
    if utxo.utxo.ring_program_id.is_some() || utxo.ring_data_hash.is_some() {
        return Err(ClientError::InvalidPublicWithdraw(
            "policy-ring UTXOs are not supported by public_withdraw",
        ));
    }
    if utxo
        .utxo
        .data
        .records
        .iter()
        .any(|r| matches!(r, DataRecord::UtxoData(_)))
        && utxo.data_hash.is_none()
    {
        return Err(ClientError::InvalidPublicWithdraw(
            "UTXO carries UtxoData without a data_hash",
        ));
    }

    // Settlement asset must match the UTXO's own asset before any secret leaves the machine.
    match request.settlement {
        PublicWithdrawSettlement::Sol { .. } => {
            if utxo.utxo.asset.asset != SOL_MINT {
                return Err(ClientError::InvalidPublicWithdraw(
                    "SOL settlement does not match SPL UTXO",
                ));
            }
        }
        PublicWithdrawSettlement::Spl(spl) => {
            if utxo.utxo.asset.asset == SOL_MINT
                || utxo.utxo.asset.asset.to_bytes() != spl.mint.to_bytes()
            {
                return Err(ClientError::InvalidPublicWithdraw(
                    "SPL settlement mint does not match UTXO asset",
                ));
            }
        }
    }

    // Verify `request.owner` matches the UTXO's signing owner (Ed25519 or PDA).
    let utxo_owner_bytes = utxo
        .utxo
        .owner
        .as_ed25519()
        .or_else(|_| utxo.utxo.owner.as_pda())
        .map_err(|_| ClientError::InvalidPublicWithdraw("unsupported UTXO owner key"))?;
    if utxo_owner_bytes != request.owner.to_bytes() {
        return Err(ClientError::InvalidPublicWithdraw(
            "owner signer does not match UTXO owner",
        ));
    }

    // Reuse the wallet's canonical UTXO hash and nullifier derivations.
    let data_hash = utxo.data_hash.unwrap_or([0u8; 32]);
    let nullifier_pk = match request.secret {
        PublicWithdrawSecret::Wallet(key) => key.pubkey()?,
        PublicWithdrawSecret::PdaZero => ZERO_NULLIFIER_PUBKEY,
    };
    let recomputed_utxo_hash =
        utxo.utxo
            .hash(&nullifier_pk, &data_hash, &[0u8; 32], utxo.tree_id)?;
    if recomputed_utxo_hash != utxo.utxo_hash {
        return Err(ClientError::InvalidPublicWithdraw(
            "nullifier secret, blinding or data hash does not reproduce the UTXO hash",
        ));
    }

    let nullifier_secret = request.secret.to_field_bytes();
    let recomputed_nullifier = match request.secret {
        PublicWithdrawSecret::Wallet(key) => utxo.utxo.nullifier(&recomputed_utxo_hash, key)?,
        PublicWithdrawSecret::PdaZero => Poseidon::hashv(&[
            recomputed_utxo_hash.as_slice(),
            utxo.utxo.blinding.as_slice(),
            nullifier_secret.as_slice(),
        ])?,
    };
    if recomputed_nullifier != utxo.nullifier {
        return Err(ClientError::InvalidPublicWithdraw(
            "revealed secret does not reproduce utxo nullifier",
        ));
    }

    Ok(nullifier_secret)
}

impl<R: AsyncRpc, I: AsyncIndexer> AsyncSprClient<R, I> {
    /// Verifies locally that the revealed inputs reproduce the UTXO commitment
    /// and nullifier, fetches the state inclusion and nullifier non-inclusion
    /// proofs from the indexer, and returns a composable `public_withdraw`
    /// instruction (tag 24) without contacting any prover or cosigner. The
    /// caller signs (with `payer` and `owner`) and sends.
    ///
    /// See [`PublicWithdrawRequest`] for what the instruction publishes.
    pub async fn public_withdraw_instruction(
        &self,
        request: PublicWithdrawRequest<'_>,
    ) -> Result<Instruction, ClientError> {
        let nullifier_secret = validate_and_derive_secret(&request)?;
        let utxo = request.utxo;

        let tree = pda::tree(utxo.tree_id);
        let config = request.indexer_config.or(Some(self.indexer_config));
        let (merkle_resp, non_inclusion_resp) = tokio::try_join!(
            self.indexer
                .get_merkle_proofs(tree, vec![utxo.utxo_hash], config),
            self.indexer
                .get_non_inclusion_proofs(tree, vec![utxo.nullifier], config),
        )?;

        let merkle = merkle_resp
            .proofs
            .into_iter()
            .next()
            .ok_or(ClientError::MissingInputMerkleProof { index: 0 })?;
        if merkle.leaf != utxo.utxo_hash {
            return Err(ClientError::StateProofLeafMismatch { index: 0 });
        }
        if merkle.merkle_context.tree != tree {
            return Err(ClientError::StateProofTreeMismatch { index: 0 });
        }
        let utxo_path: [[u8; 32]; STATE_HEIGHT] =
            merkle
                .path
                .try_into()
                .map_err(|path: Vec<[u8; 32]>| ClientError::ProofPathLength {
                    got: path.len(),
                    expected: STATE_HEIGHT,
                })?;
        let utxo_leaf_index = u32::try_from(merkle.leaf_index)
            .map_err(|_| ClientError::InvalidPublicWithdraw("leaf index exceeds u32"))?;

        let non_inclusion = non_inclusion_resp
            .proofs
            .into_iter()
            .next()
            .ok_or(ClientError::MissingInputMerkleProof { index: 0 })?;
        if non_inclusion.leaf != utxo.nullifier {
            return Err(ClientError::NullifierProofLeafMismatch { index: 0 });
        }
        if non_inclusion.merkle_context.tree != tree {
            return Err(ClientError::NullifierProofTreeMismatch { index: 0 });
        }
        let nullifier_low_path: [[u8; 32]; NULLIFIER_TREE_HEIGHT as usize] = non_inclusion
            .path
            .try_into()
            .map_err(|path: Vec<[u8; 32]>| ClientError::ProofPathLength {
                got: path.len(),
                expected: NULLIFIER_TREE_HEIGHT as usize,
            })?;

        let inputs = PublicWithdrawInputs {
            utxo: PublicWithdrawUtxo {
                amount: utxo.utxo.amount,
                data_hash: utxo.data_hash.unwrap_or([0u8; 32]),
                blinding: utxo.utxo.blinding,
                nullifier_secret,
            },
            utxo_inclusion: UtxoInclusionProof {
                leaf_index: utxo_leaf_index,
                root_index: merkle.root_index,
                path: utxo_path,
            },
            nullifier_non_inclusion: NullifierNonInclusionProof {
                low_value: non_inclusion.low_element,
                next_value: non_inclusion.high_element,
                low_leaf_index: non_inclusion.low_element_index,
                root_index: non_inclusion.root_index,
                low_path: nullifier_low_path,
            },
        };

        Ok(PublicWithdraw {
            payer: request.payer,
            owner: request.owner,
            tree,
            nullifier: utxo.nullifier,
            settlement: request.settlement,
            inputs,
        }
        .instruction())
    }
}

impl<R: BlockingRpc, I: BlockingIndexer> SprClient<R, I> {
    /// Blocking counterpart of [`AsyncSprClient::public_withdraw_instruction`].
    ///
    /// See [`PublicWithdrawRequest`] for the privacy and security warning.
    pub fn public_withdraw_instruction(
        &self,
        request: PublicWithdrawRequest<'_>,
    ) -> Result<Instruction, ClientError> {
        self.block_on(self.client.public_withdraw_instruction(request))
    }
}

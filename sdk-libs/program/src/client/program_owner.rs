use std::collections::HashSet;

use solana_address::Address;
use spr_keypair::{
    constants::BLINDING_LEN, hash::owner_hash, NullifierKey, PublicKey, ShieldedAddress,
    ViewingKey, X25519Pubkey,
};
use spr_transaction::{
    decrypt, utxo::Utxo, AssetRegistry, DecryptionResult, LocalShieldedKeys, ShieldedTransaction,
    SppProofOutputUtxo, WalletUtxo,
};

use super::transaction::fail;
use super::{DataUtxo, EncryptionCodec};
use crate::{hasher::DataHasher, ClientError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramOwner {
    pda: Address,
}

impl ProgramOwner {
    pub fn new(pda: Address) -> Self {
        Self { pda }
    }

    pub fn find(seeds: &[&[u8]], program_id: &Address) -> Self {
        Self::new(Address::find_program_address(seeds, program_id).0)
    }

    pub fn pda(&self) -> &Address {
        &self.pda
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_pda(&self.pda)
    }

    pub fn nullifier_key() -> NullifierKey {
        NullifierKey::from_secret([0u8; BLINDING_LEN])
    }

    pub fn nullifier_pubkey() -> Result<[u8; 32], ClientError> {
        Self::nullifier_key().pubkey().map_err(fail)
    }

    pub fn confidential_view_tag(&self) -> [u8; 32] {
        self.pda.to_bytes()
    }

    pub fn owner_hash(&self) -> Result<[u8; 32], ClientError> {
        owner_hash(&self.public_key(), &Self::nullifier_pubkey()?).map_err(fail)
    }

    pub fn address(&self, viewing_pubkey: X25519Pubkey) -> Result<ShieldedAddress, ClientError> {
        Ok(ShieldedAddress::for_pda(
            &self.pda,
            Self::nullifier_pubkey()?,
            viewing_pubkey,
        ))
    }

    pub fn decrypt_data_utxos<T: EncryptionCodec + DataHasher>(
        &self,
        viewing_key: &ViewingKey,
        transactions: &[ShieldedTransaction],
        assets: &AssetRegistry,
    ) -> Result<Vec<DataUtxo<T>>, ClientError> {
        let owner = self.public_key();
        let keys = LocalShieldedKeys::new(
            self.address(viewing_key.pubkey())?,
            vec![viewing_key.clone()],
            Self::nullifier_key(),
        )
        .map_err(fail)?;
        let DecryptionResult {
            utxos,
            spent_nullifiers,
            ..
        } = decrypt(&keys, transactions, assets).map_err(fail)?;
        // A plaintext output names its own owner. SPP requires that owner to
        // sign an output with data, so only a UTXO of this PDA is its state.
        Ok(decode_data_utxos(utxos.into_iter().filter(|utxo| {
            utxo.utxo.owner == owner && !spent_nullifiers.contains(&utxo.nullifier)
        })))
    }

    pub fn input(
        &self,
        output: &SppProofOutputUtxo,
        tree_id: u16,
        leaf_index: u64,
    ) -> Result<WalletUtxo, ClientError> {
        let key = Self::nullifier_key();
        let nullifier_pubkey = Self::nullifier_pubkey()?;
        let utxo = Utxo {
            owner: self.public_key(),
            asset: output.asset,
            amount: output.amount,
            blinding: output.blinding,
            ring_program_id: output.ring_program_id,
            data: output.data.clone(),
        };
        let utxo_hash = utxo
            .hash(
                &nullifier_pubkey,
                &output.data_hash.unwrap_or_default(),
                &output.ring_data_hash.unwrap_or_default(),
                tree_id,
            )
            .map_err(fail)?;
        if utxo_hash != output.hash(tree_id).map_err(fail)? {
            return Err(fail("the output is not owned by the program"));
        }
        Ok(WalletUtxo {
            nullifier: utxo.nullifier(&utxo_hash, &key).map_err(fail)?,
            utxo,
            nullifier_pubkey,
            utxo_hash,
            data_hash: output.data_hash,
            ring_data_hash: output.ring_data_hash,
            tree_id,
            leaf_index,
            latest_tree_id: None,
            slot: 0,
            tx_signature: Default::default(),
            slot_index: 0,
            tx_viewing_key: None,
        })
    }
}

/// Skips a UTXO whose data does not decode as `T` or does not match its UTXO
/// hash: anyone can publish one, so it must not fail the scan.
fn decode_data_utxos<T: EncryptionCodec + DataHasher>(
    utxos: impl IntoIterator<Item = WalletUtxo>,
) -> Vec<DataUtxo<T>> {
    let mut claimed = HashSet::new();
    utxos
        .into_iter()
        .filter_map(|utxo| DataUtxo::<T>::try_from(utxo).ok())
        .filter(|data_utxo| claimed.insert(data_utxo.utxo.utxo_hash))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hasher::{Hasher, HasherError, Poseidon};

    #[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
    struct State {
        value: u64,
    }

    impl EncryptionCodec for State {
        fn serialize_for_encryption(&self) -> std::io::Result<Vec<u8>> {
            borsh::to_vec(self)
        }

        fn deserialize_after_decryption(bytes: &[u8]) -> std::io::Result<Self> {
            <Self as borsh::BorshDeserialize>::try_from_slice(bytes)
        }
    }

    impl DataHasher for State {
        fn hash(&self) -> Result<[u8; 32], HasherError> {
            Poseidon::hashv(&[&spr_hasher::primitives::right_align(
                &self.value.to_be_bytes(),
            )])
        }
    }

    #[test]
    fn outputs_without_state_are_skipped() {
        assert!(decode_data_utxos::<State>([WalletUtxo::dummy(0).unwrap()]).is_empty());
    }
}

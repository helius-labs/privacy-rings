//! A sponsor's cache: the account a merge writes its output to, so the next
//! spend reads it before the tree has it. The same output is also published
//! to the tree.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_client::Rpc;
use spr_interface::{
    instruction::instruction_data::CreateCacheData,
    state::cache::{CacheAccount, CACHE_CAPACITY},
    PROGRAM_ID_PUBKEY,
};
use spr_program::instruction::CreateCache;
use spr_transaction::{Data, Utxo, WalletUtxo};

#[cfg(doc)]
use crate::utxos::SpendableUtxo;
use crate::{
    asset::parse_pubkey,
    error::{invalid, WalletError},
    keys::Keys,
    merge::unix_now,
    prepared::PreparedTransaction,
    spend::MAX_COMPUTE_UNITS,
    wallet::Wallet,
};

pub(crate) mod merge;
mod spend;

/// Terms supplied by the sponsor. This version uses the sponsor as payer and
/// cache writer, so the unsigned merge requires only its signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque))]
pub struct CacheTarget {
    /// The sponsor, base58: it pays for the cache and writes to it.
    pub sponsor: String,
    /// With the sponsor, names the cache account.
    pub nonce: u64,
    /// The tree the cache's outputs go into.
    pub tree_id: u16,
    /// When the cache expires, in Unix seconds.
    pub expires_at: i64,
    /// The cache slot the merge output is written to.
    pub slot: u8,
    /// The most priority fee a merge into the cache, or a spend from it, carries.
    pub max_priority_fee_lamports: u64,
    /// The compute unit limit of the merge.
    pub compute_unit_limit: u32,
}

impl CacheTarget {
    /// The address of the cache account, base58.
    pub fn cache_address(&self) -> Result<String, WalletError> {
        Ok(self.address()?.to_string())
    }
    pub(crate) fn address(&self) -> Result<Pubkey, WalletError> {
        Ok(self.create()?.cache())
    }
    fn create(&self) -> Result<CreateCache, WalletError> {
        let sponsor = parse_pubkey(&self.sponsor)?;
        Ok(CreateCache {
            payer: sponsor,
            data: CreateCacheData {
                write_authority: sponsor,
                nonce: self.nonce,
                tree_id: self.tree_id,
                expires_at: self.expires_at,
            },
        })
    }
    pub(crate) fn validate(&self) -> Result<(), WalletError> {
        self.create()?;
        if usize::from(self.slot) >= CACHE_CAPACITY {
            return Err(invalid("cache slot out of range"));
        }
        if !u64::try_from(self.expires_at).is_ok_and(|at| at > unix_now()) {
            return Err(invalid("cache expired"));
        }
        if self.compute_unit_limit == 0 || self.compute_unit_limit > MAX_COMPUTE_UNITS {
            return Err(invalid("invalid merge compute limit"));
        }
        Ok(())
    }
    /// The cache in `data` of an account `owner` owns: the pool's, and of
    /// this run's sponsor, tree and expiry.
    fn cache(&self, owner: &Pubkey, data: &[u8]) -> Result<CacheAccount, WalletError> {
        if *owner != PROGRAM_ID_PUBKEY || data.len() != CacheAccount::SIZE {
            return Err(invalid("invalid cache account owner or size"));
        }
        let cache = bytemuck::try_pod_read_unaligned::<CacheAccount>(data)
            .map_err(|_| invalid("invalid cache account"))?;
        let sponsor = parse_pubkey(&self.sponsor)?;
        if !cache.has_discriminator()
            || cache.rent_sponsor != sponsor
            || cache.write_authority != sponsor
            || u16::from_le_bytes(cache.tree_id) != self.tree_id
            || cache.expiry_unix_ts() != self.expires_at
        {
            return Err(invalid("cache account does not match run terms"));
        }
        Ok(cache)
    }
    fn same_cache(&self, other: &Self) -> bool {
        self.sponsor == other.sponsor
            && self.nonce == other.nonce
            && self.tree_id == other.tree_id
            && self.expires_at == other.expires_at
    }
}

/// Which UTXOs a cached merge takes, all on the cache target's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque))]
pub enum MergeInputs {
    /// The smallest UTXOs of `mint` (SOL for `None`): at most `max` of them,
    /// 24 when `None`, 51 at most.
    Smallest {
        mint: Option<String>,
        max: Option<u32>,
    },
    /// Exactly these UTXOs, in this order, each a [`SpendableUtxo::id`]: 2
    /// to 51 of one mint. A missing or reserved one fails; nothing is
    /// selected in its place. Save the ordered ids with the run.
    Exact { ids: Vec<String> },
}

/// Wallet-derived predicted merge output. Private fields prevent an app from
/// substituting an amount or blinding. Export its prepared transaction for
/// restart recovery; never log that snapshot.
#[derive(Clone, Serialize, Deserialize)]
pub struct CachedOutput {
    pub(crate) target: CacheTarget,
    pub(crate) owner: String,
    pub(crate) mint: Option<String>,
    pub(crate) asset_id: u64,
    pub(crate) amount: u64,
    pub(crate) blinding: [u8; 32],
    pub(crate) commitment: [u8; 32],
}

impl CachedOutput {
    /// An independent handle for bindings whose calls take ownership of inputs.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync))]
    pub fn copy(&self) -> Self {
        self.clone()
    }

    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn target(&self) -> CacheTarget {
        self.target.clone()
    }
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn amount(&self) -> u64 {
        self.amount
    }
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn commitment(&self) -> Vec<u8> {
        self.commitment.to_vec()
    }
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn mint(&self) -> Option<String> {
        self.mint.clone()
    }
}

impl Wallet {
    /// Check account owner, layout, run metadata and every expected commitment
    /// at RPC confirmed commitment. Does not wait for the indexer or a prover job.
    pub fn verify_cached_outputs(&self, outputs: Vec<CachedOutput>) -> Result<(), WalletError> {
        self.cached_utxos(&outputs).map(drop)
    }

    /// The UTXO of each of `outputs` with its cache slot, once
    /// [`Self::verify_cached_outputs`] holds for them.
    pub(crate) fn cached_utxos(
        &self,
        outputs: &[CachedOutput],
    ) -> Result<Vec<(u8, WalletUtxo)>, WalletError> {
        let first = outputs
            .first()
            .ok_or_else(|| invalid("cached inputs are empty"))?;
        first.target.validate()?;
        let account = self
            .client
            .get_account(first.target.address()?)?
            .ok_or_else(|| invalid("cache is not available yet or has been closed"))?;
        let cache = first.target.cache(&account.owner, &account.data)?;
        let mut slots = HashSet::new();
        outputs
            .iter()
            .map(|output| {
                output.target.validate()?;
                if !first.target.same_cache(&output.target) || !slots.insert(output.target.slot) {
                    return Err(invalid(
                        "cached inputs must use distinct slots of one run cache",
                    ));
                }
                let utxo = output.utxo(&self.owner, &self.keys)?;
                if cache.utxo_hashes[usize::from(output.target.slot)] != output.commitment {
                    return Err(invalid(
                        "cache slot does not hold the expected merge output",
                    ));
                }
                Ok((output.target.slot, utxo))
            })
            .collect()
    }
}

impl CachedOutput {
    /// The UTXO it predicts, once it is `owner`'s and `keys` give it its
    /// commitment.
    pub(crate) fn utxo(&self, owner: &Pubkey, keys: &Keys) -> Result<WalletUtxo, WalletError> {
        if self.owner != owner.to_string() {
            return Err(invalid("cached output belongs to another wallet"));
        }
        let mint = self
            .mint
            .as_deref()
            .map(parse_pubkey)
            .transpose()?
            .unwrap_or(spr_transaction::Mint::SOL.asset);
        let utxo = Utxo {
            owner: keys.address.signing_pubkey,
            asset: spr_transaction::Mint::new(mint, self.asset_id),
            amount: self.amount,
            blinding: self.blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        let nullifier_pubkey = keys.nullifier.pubkey()?;
        let utxo_hash = utxo.hash(&nullifier_pubkey, &[0; 32], &[0; 32], self.target.tree_id)?;
        if utxo_hash != self.commitment {
            return Err(invalid("cached output commitment mismatch"));
        }
        Ok(WalletUtxo {
            nullifier: keys.nullifier.nullifier(&utxo_hash, &utxo.blinding)?,
            utxo,
            nullifier_pubkey,
            utxo_hash,
            tx_viewing_key: None,
            data_hash: None,
            ring_data_hash: None,
            tree_id: self.target.tree_id,
            leaf_index: 0,
            latest_tree_id: None,
            slot: 0,
            tx_signature: Signature::default(),
            slot_index: 0,
        })
    }
}

impl PreparedTransaction {
    /// Fails a cached merge whose run or proof has expired.
    pub(crate) fn check_unexpired(&self) -> Result<(), WalletError> {
        let Some(output) = &self.cached_output else {
            return Ok(());
        };
        output.target.validate()?;
        if let VersionedMessage::V1(message) = &self.message {
            let data = message
                .instructions
                .get(1)
                .and_then(|ix| ix.data.get(1..))
                .ok_or_else(|| invalid("invalid cached merge message"))?;
            let merge = spr_interface::instruction::MergeTransactIxData::deserialize(data)
                .map_err(|_| invalid("invalid cached merge message"))?;
            if merge.expiry_unix_ts <= unix_now() {
                return Err(invalid("merge proof expired; prepare again"));
            }
        }
        Ok(())
    }
}

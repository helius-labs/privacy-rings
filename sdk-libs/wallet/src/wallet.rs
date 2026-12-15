use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex, MutexGuard, PoisonError,
};

use solana_pubkey::Pubkey;
use spr_client::{BlockingIndexer, BlockingRpc, SprClient, SprIndexer};
use spr_keypair::{PublicKey, ShieldedAddress};
use spr_transaction::{instructions::transact::MAX_SPEND_INPUTS, LocalShieldedKeys};

use crate::{
    error::WalletError,
    keys::{derive_keys, export_keys, import_keys, WalletKeys},
    pending::WalletState,
};

static NEXT_WALLET_ID: AtomicU64 = AtomicU64::new(1);

/// Minimal stateful private wallet over a configured [`SprClient`].
///
/// The Solana signing secret never enters this type.
pub struct Wallet<R, I = SprIndexer> {
    pub(crate) id: u64,
    pub(crate) owner: Pubkey,
    pub(crate) keys: LocalShieldedKeys,
    pub(crate) client: SprClient<R, I>,
    pub(crate) max_spend_inputs: usize,
    state: Mutex<WalletState>,
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    /// Open a wallet from pre-built [`LocalShieldedKeys`] and a configured [`SprClient`].
    pub fn new(
        owner: Pubkey,
        keys: LocalShieldedKeys,
        client: SprClient<R, I>,
    ) -> Result<Self, WalletError> {
        if keys.shielded_address().signing_pubkey != PublicKey::from_ed25519(&owner.to_bytes())
            || keys.nullifier_key().pubkey().ok() != Some(keys.shielded_address().nullifier_pubkey)
        {
            return Err(WalletError::InvalidWalletKeys);
        }
        Ok(Self {
            id: NEXT_WALLET_ID.fetch_add(1, Ordering::Relaxed),
            owner,
            keys,
            client,
            max_spend_inputs: MAX_SPEND_INPUTS,
            state: Mutex::default(),
        })
    }

    /// Open a wallet from `owner`'s Ed25519 signature over [`derivation_message`](crate::derivation_message).
    pub fn from_derivation_signature(
        owner: Pubkey,
        derivation_signature: &[u8],
        client: SprClient<R, I>,
    ) -> Result<Self, WalletError> {
        Self::new(owner, derive_keys(&owner, derivation_signature)?, client)
    }

    /// Open a wallet from previously exported [`WalletKeys`].
    pub fn from_keys(
        owner: Pubkey,
        keys: WalletKeys,
        client: SprClient<R, I>,
    ) -> Result<Self, WalletError> {
        Self::new(owner, import_keys(&owner, keys)?, client)
    }

    /// Cap the number of input UTXOs any single spend may select (`1..=40`).
    pub fn with_max_spend_inputs(mut self, max_inputs: usize) -> Result<Self, WalletError> {
        if !(1..=MAX_SPEND_INPUTS).contains(&max_inputs) {
            return Err(WalletError::InvalidMaxSpendInputs {
                max_inputs,
                limit: MAX_SPEND_INPUTS,
            });
        }
        self.max_spend_inputs = max_inputs;
        Ok(self)
    }

    pub fn owner(&self) -> Pubkey {
        self.owner
    }

    pub fn shielded_address(&self) -> ShieldedAddress {
        *self.keys.shielded_address()
    }

    pub fn export_keys(&self) -> WalletKeys {
        export_keys(&self.keys)
    }

    pub fn client(&self) -> &SprClient<R, I> {
        &self.client
    }
}

impl<R, I> Wallet<R, I> {
    pub(crate) fn state(&self) -> MutexGuard<'_, WalletState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

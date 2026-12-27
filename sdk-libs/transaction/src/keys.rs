//! The privacy roles of one shielded wallet, exposed as the operations the
//! protocol needs of them and nothing more.
//!
//! No method returns a long-lived secret, and every method takes a batch, so a
//! remote holder answers a sync or a spend in one round trip per method.
//!
//! `decrypt` returns the transfer cipher's output rather than the ECDH shared
//! point. The view root is HKDF-Extract over the clamped X25519 secret with
//! the salt `TSPP/view_root/x25519/v1`, so no ECDH query reaches it, but a
//! chosen-point oracle over the viewing key would still leak every
//! per-transaction key the wallet has used; keystream results do not compose
//! that way. The cipher is unauthenticated, so a ciphertext addressed to
//! another wallet decrypts to noise rather than failing, and the caller detects
//! that by the commitment.
//!
//! The nullifier secret is consumed, rather than derived from, in exactly one
//! place: proving. That capability lives on the client layer, next to the
//! witness types that need it, and is deliberately absent here.

use spr_keypair::{
    constants::Salt,
    shielded::{ShieldedAddress, ShieldedKeypair},
    v1::{ViewingKey, X25519Pubkey},
    v2::{MlKemPubkey, TxKey, ViewRoot},
    NullifierKey, ViewingPubkey,
};

use crate::{
    asset::AssetRegistry,
    decrypt::{decrypt_spendable, SpendableDecryptionResult},
    error::TransactionError,
    indexer_types::ShieldedTransaction,
    instructions::merge::{
        merge_dummy_nullifier, merge_output_blinding, merge_output_key, merge_private_tx_blinding,
    },
    serialization::key_exchange::KeyExchangeMessage,
};

/// Which cipher opened a slot. A ring deposit publishes one ciphertext and no
/// slot index; every other rail is a per-slot UTXO ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptLabel {
    Utxo,
    RingDeposit,
}

#[derive(Clone, Copy, Debug)]
pub struct DecryptRequest<'a> {
    pub ciphertext: &'a [u8],
    /// Which of the wallet's viewing keys opens this slot. A retired key still
    /// opens what was sent to it before the rotation.
    pub viewing_pubkey: X25519Pubkey,
    pub tx_viewing_pubkey: X25519Pubkey,
    pub salt: Salt,
    /// Zero for a ring deposit.
    pub slot_index: u32,
    pub label: DecryptLabel,
}

/// Every value the protocol derives from the nullifier secret. `Nullifier`
/// spends a UTXO; the merge variants produce a merge's padded-slot nullifiers,
/// its output blinding, its private-transaction blinding, and the per-merge
/// key of its output ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeriveRequest {
    Nullifier {
        utxo_hash: [u8; 32],
        blinding: [u8; 32],
    },
    MergeDummyNullifier {
        first_nullifier: [u8; 32],
        slot_index: u8,
    },
    MergeOutputBlinding {
        first_nullifier: [u8; 32],
    },
    MergePrivateTxBlinding {
        first_nullifier: [u8; 32],
    },
    MergeOutputKey {
        first_nullifier: [u8; 32],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionKeyRequest {
    pub viewing_pubkey: X25519Pubkey,
    pub first_nullifier: [u8; 32],
}

/// The AES key of one owner's slots in one transaction: the holder's pair
/// secret for `owner_tag`, expanded at the transaction's first nullifier. The
/// holder's own tag keys its change and wraps decryption service UTXO keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxKeyRequest {
    pub first_nullifier: [u8; 32],
    pub owner_tag: [u8; 32],
}

/// Hands the holder's pair secret for `recipient_owner_tag` to the holder of
/// `recipient_pubkey`.
#[derive(Clone, Copy, Debug)]
pub struct KeyExchangeRequest<'a> {
    pub recipient_pubkey: &'a MlKemPubkey,
    pub recipient_owner_tag: [u8; 32],
}

pub trait ShieldedKeys {
    fn address(&self) -> Result<ShieldedAddress, TransactionError>;

    /// Every viewing key held, the current one first. A sync opens under each.
    fn viewing_public_keys(&self) -> Vec<X25519Pubkey>;

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError>;

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError>;

    /// Per-transaction viewing keys, one per request.
    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError>;

    /// AES transaction keys, one per request and in request order: the pair
    /// secret for each owner tag, expanded at the first nullifier. Holders
    /// without a view root answer [`TransactionError::NoViewRoot`].
    fn tx_keys(&self, _requests: &[TxKeyRequest]) -> Result<Vec<TxKey>, TransactionError> {
        Err(TransactionError::NoViewRoot)
    }

    /// Key exchange messages, one per request and in request order. Each is
    /// sent by this holder's owner and hands over the pair secret that
    /// [`Self::tx_keys`] expands for the same owner tag. Holders without a
    /// view root answer [`TransactionError::NoViewRoot`].
    fn key_exchanges(
        &self,
        _requests: &[KeyExchangeRequest<'_>],
    ) -> Result<Vec<KeyExchangeMessage>, TransactionError> {
        Err(TransactionError::NoViewRoot)
    }

    fn spendable_utxos(
        &self,
        transactions: &[ShieldedTransaction],
        assets: &AssetRegistry,
    ) -> Result<SpendableDecryptionResult, TransactionError> {
        decrypt_spendable(self, transactions, assets)?.with_transaction_keys(self)
    }
}

/// The X25519 key a transaction viewing key derives from: the address's own,
/// or the current one for an address that publishes an ML-KEM key.
pub(crate) fn transaction_viewing_pubkey<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
) -> Result<X25519Pubkey, TransactionError> {
    match shielded_keys.address()?.viewing_pubkey {
        ViewingPubkey::X25519(pubkey) => Ok(pubkey),
        ViewingPubkey::MlKem(_) => shielded_keys
            .viewing_public_keys()
            .into_iter()
            .next()
            .ok_or(TransactionError::MissingCurrentViewingKey),
    }
}

pub(crate) fn first_input_transaction_key<K: ShieldedKeys + ?Sized>(
    shielded_keys: &K,
    viewing_pubkey: X25519Pubkey,
    first_nullifier: [u8; 32],
    synced: Option<[u8; 32]>,
) -> Result<ViewingKey, TransactionError> {
    if let Some(secret) = synced {
        return Ok(ViewingKey::from_canonical_bytes(&secret)?);
    }
    let keys = shielded_keys.transaction_keys(&[TransactionKeyRequest {
        viewing_pubkey,
        first_nullifier,
    }])?;
    let got = keys.len();
    keys.into_iter()
        .next()
        .ok_or(TransactionError::IncompleteDerivation { got, want: 1 })
}

/// In-process keys: the counterpart of a remote holder, answering the same
/// operations from viewing keys and a nullifier key held here. Carries every
/// viewing key the wallet has had, so outputs sent before a rotation still
/// open.
#[derive(Clone)]
pub struct LocalShieldedKeys {
    address: ShieldedAddress,
    viewing: Vec<ViewingKey>,
    nullifier: NullifierKey,
    view_root: Option<ViewRoot>,
}

impl LocalShieldedKeys {
    /// `viewing` lists the current key first and retired keys after it. An
    /// address that publishes an ML-KEM key is checked against the view root
    /// by [`Self::with_view_root`].
    pub fn new(
        address: ShieldedAddress,
        viewing: Vec<ViewingKey>,
        nullifier: NullifierKey,
    ) -> Result<Self, TransactionError> {
        if let ViewingPubkey::X25519(pubkey) = &address.viewing_pubkey {
            if !viewing.iter().any(|key| &key.pubkey() == pubkey) {
                return Err(TransactionError::AuthorityViewingKeyMismatch);
            }
        }
        Ok(Self {
            address,
            viewing,
            nullifier,
            view_root: None,
        })
    }

    /// Adds the view root that keys AES outputs and key exchanges. It must
    /// yield the ML-KEM key the address publishes, if it publishes one.
    pub fn with_view_root(mut self, view_root: ViewRoot) -> Result<Self, TransactionError> {
        if let ViewingPubkey::MlKem(pubkey) = &self.address.viewing_pubkey {
            if view_root.ml_kem_keypair(pubkey.scheme())?.pubkey() != *pubkey {
                return Err(TransactionError::AuthorityViewingKeyMismatch);
            }
        }
        self.view_root = Some(view_root);
        Ok(self)
    }

    /// Copies the keypair's roles for the identity it publishes; the keypair
    /// stays the caller's.
    pub fn from_keypair(keypair: &ShieldedKeypair) -> Result<Self, TransactionError> {
        // The keypair's own parts agree by construction, so the checks of
        // `new` and `with_view_root` (an ML-KEM key generation) are skipped.
        let nullifier = keypair
            .nullifier_key(keypair.version())
            .unwrap_or_else(|| keypair.v1().nullifier_key());
        Ok(Self {
            address: keypair.shielded_address()?,
            viewing: vec![keypair.v1().viewing_key().clone()],
            nullifier: nullifier.clone(),
            view_root: keypair.v2().map(|v2| v2.view_root().clone()),
        })
    }

    fn view_root(&self) -> Result<&ViewRoot, TransactionError> {
        self.view_root.as_ref().ok_or(TransactionError::NoViewRoot)
    }

    fn viewing_key(&self, pubkey: &X25519Pubkey) -> Result<&ViewingKey, TransactionError> {
        self.viewing
            .iter()
            .find(|key| &key.pubkey() == pubkey)
            .ok_or(TransactionError::UnknownViewingKey)
    }
}

impl ShieldedKeys for LocalShieldedKeys {
    fn address(&self) -> Result<ShieldedAddress, TransactionError> {
        Ok(self.address.clone())
    }

    fn viewing_public_keys(&self) -> Vec<X25519Pubkey> {
        self.viewing.iter().map(|key| key.pubkey()).collect()
    }

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError> {
        requests
            .iter()
            .map(|request| {
                let viewing = self.viewing_key(&request.viewing_pubkey)?;
                let plaintext = match request.label {
                    DecryptLabel::Utxo => viewing.decrypt_utxo(
                        request.ciphertext,
                        &request.tx_viewing_pubkey,
                        request.salt,
                        request.slot_index,
                    ),
                    DecryptLabel::RingDeposit => viewing.decrypt_ring_deposit(
                        request.ciphertext,
                        &request.tx_viewing_pubkey,
                        request.salt,
                    ),
                }?;
                Ok(plaintext)
            })
            .collect()
    }

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
        requests
            .iter()
            .map(|request| match request {
                DeriveRequest::Nullifier {
                    utxo_hash,
                    blinding,
                } => Ok(self.nullifier.nullifier(utxo_hash, blinding)?),
                DeriveRequest::MergeDummyNullifier {
                    first_nullifier,
                    slot_index,
                } => merge_dummy_nullifier(&self.nullifier, first_nullifier, *slot_index),
                DeriveRequest::MergeOutputBlinding { first_nullifier } => {
                    merge_output_blinding(&self.nullifier, first_nullifier)
                }
                DeriveRequest::MergePrivateTxBlinding { first_nullifier } => {
                    merge_private_tx_blinding(&self.nullifier, first_nullifier)
                }
                DeriveRequest::MergeOutputKey { first_nullifier } => {
                    merge_output_key(&self.nullifier, first_nullifier)
                }
            })
            .collect()
    }

    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError> {
        requests
            .iter()
            .map(|request| {
                let viewing = self.viewing_key(&request.viewing_pubkey)?;
                Ok(viewing.get_transaction_viewing_key(&request.first_nullifier)?)
            })
            .collect()
    }

    fn tx_keys(&self, requests: &[TxKeyRequest]) -> Result<Vec<TxKey>, TransactionError> {
        let view_root = self.view_root()?;
        requests
            .iter()
            .map(|request| {
                Ok(view_root
                    .pair_secret(&request.owner_tag)?
                    .tx_key(&request.first_nullifier, &request.owner_tag)?)
            })
            .collect()
    }

    fn key_exchanges(
        &self,
        requests: &[KeyExchangeRequest<'_>],
    ) -> Result<Vec<KeyExchangeMessage>, TransactionError> {
        let view_root = self.view_root()?;
        let sender = self.address.signing_pubkey.confidential_view_tag()?;
        requests
            .iter()
            .map(|request| {
                KeyExchangeMessage::new(
                    request.recipient_pubkey,
                    &view_root.pair_secret(&request.recipient_owner_tag)?,
                    &sender,
                    &request.recipient_owner_tag,
                )
            })
            .collect()
    }
}

/// A software keypair answers the same operations directly, which is what the
/// tests and the local examples use.
impl ShieldedKeys for ShieldedKeypair {
    fn address(&self) -> Result<ShieldedAddress, TransactionError> {
        Ok(self.shielded_address()?)
    }

    fn viewing_public_keys(&self) -> Vec<X25519Pubkey> {
        vec![self.v1().viewing_pubkey()]
    }

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError> {
        LocalShieldedKeys::from_keypair(self)?.decrypt(requests)
    }

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
        LocalShieldedKeys::from_keypair(self)?.derive(requests)
    }

    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError> {
        LocalShieldedKeys::from_keypair(self)?.transaction_keys(requests)
    }

    fn tx_keys(&self, requests: &[TxKeyRequest]) -> Result<Vec<TxKey>, TransactionError> {
        LocalShieldedKeys::from_keypair(self)?.tx_keys(requests)
    }

    fn key_exchanges(
        &self,
        requests: &[KeyExchangeRequest<'_>],
    ) -> Result<Vec<KeyExchangeMessage>, TransactionError> {
        LocalShieldedKeys::from_keypair(self)?.key_exchanges(requests)
    }
}

//! Experimental: shielded identities owned by a program-derived address. A
//! PDA is off the Ed25519 curve and holds no private state. Its roles expand
//! from a holder's viewing secret or an ECDH agreement between holders, bound
//! to the PDA. Spending requires both the owning program's `invoke_signed` and
//! the nullifier secret.

use solana_address::Address;
use zeroize::Zeroizing;

use spr_keypair::{
    hash::owner_hash,
    v1::{derivation::PdaRoleExpansion, ViewingKey, X25519Pubkey},
    CompressedShieldedAddress, KeypairError, NullifierKey, NullifierPubkey, ShieldedAddress,
    SigningPubkey,
};
use spr_transaction::{
    keys::{
        DecryptRequest, DeriveRequest, LocalShieldedKeys, ShieldedKeys, TransactionKeyRequest,
    },
    TransactionError,
};

/// Not a `ShieldedKeypair`: it holds no signing secret, so that state is
/// unrepresentable rather than checked at run time.
#[derive(Clone)]
pub struct ShieldedPda {
    pda: Address,
    nullifier_key: NullifierKey,
    viewing_key: ViewingKey,
}

impl AsRef<NullifierKey> for ShieldedPda {
    fn as_ref(&self) -> &NullifierKey {
        &self.nullifier_key
    }
}

impl ShieldedPda {
    /// Derives both roles from `ECDH(own, counterparty)`, so either
    /// participant reconstructs the identity from its own viewing key and the
    /// counterparty's viewing public key; nothing is transported. A sole
    /// holder passes its own viewing public key as the counterparty.
    pub fn from_key_exchange(
        pda: Address,
        own: &ViewingKey,
        counterparty: &X25519Pubkey,
    ) -> Result<Self, KeypairError> {
        let shared = Zeroizing::new(own.ecdh(counterparty)?);
        let expansion = PdaRoleExpansion::new(&shared, pda.to_bytes());
        Ok(Self {
            pda,
            nullifier_key: expansion.nullifier_key()?,
            viewing_key: expansion.viewing_key()?,
        })
    }

    /// Derives both roles from the holder's canonical viewing secret and PDA.
    /// A separate HKDF salt isolates this root from viewing tags and public
    /// ECDH exchanges, including queries at related fixed points.
    pub fn from_viewing_key(pda: Address, own: &ViewingKey) -> Result<Self, KeypairError> {
        let secret = own.secret_bytes();
        let expansion = PdaRoleExpansion::new(&secret, pda.to_bytes());
        Ok(Self {
            pda,
            nullifier_key: expansion.nullifier_key()?,
            viewing_key: expansion.viewing_key()?,
        })
    }

    /// Supplied roles, for the flows the exchange cannot express: three or
    /// more parties that must each build spend proofs, or a protocol that
    /// fixes the values itself. A PDA has no signing key, so nothing can
    /// re-derive a supplied role.
    pub fn with_viewing_key(
        pda: Address,
        nullifier_key: NullifierKey,
        viewing_key: ViewingKey,
    ) -> Self {
        Self {
            pda,
            nullifier_key,
            viewing_key,
        }
    }

    pub fn pda(&self) -> &Address {
        &self.pda
    }

    pub fn signing_pubkey(&self) -> SigningPubkey {
        SigningPubkey::from_pda(&self.pda)
    }

    pub fn viewing_key(&self) -> &ViewingKey {
        &self.viewing_key
    }

    pub fn viewing_pubkey(&self) -> X25519Pubkey {
        self.viewing_key.pubkey()
    }

    pub fn shielded_address(&self) -> Result<ShieldedAddress, KeypairError> {
        Ok(ShieldedAddress {
            signing_pubkey: self.signing_pubkey(),
            nullifier_pubkey: self.nullifier_key.pubkey()?,
            viewing_pubkey: self.viewing_pubkey(),
        })
    }

    /// The published half of the nullifier role: a PDA identity publishes this
    /// value (in the governing account or the registry) so verifiers can bind
    /// the owner hash without holding the secret.
    pub fn nullifier_pubkey(&self) -> Result<NullifierPubkey, KeypairError> {
        self.nullifier_key.pubkey()
    }

    pub fn owner_hash(&self) -> Result<[u8; 32], KeypairError> {
        owner_hash(&self.signing_pubkey(), &self.nullifier_key.pubkey()?)
    }

    pub fn compressed_address(&self) -> Result<CompressedShieldedAddress, KeypairError> {
        Ok(CompressedShieldedAddress {
            owner_hash: self.owner_hash()?,
            viewing_pubkey: self.viewing_pubkey().into(),
        })
    }

    pub fn nullifier(
        &self,
        utxo_hash: &[u8; 32],
        blinding: &[u8; 32],
    ) -> Result<[u8; 32], KeypairError> {
        self.nullifier_key.nullifier(utxo_hash, blinding)
    }
}

impl ShieldedPda {
    fn local_keys(&self) -> Result<LocalShieldedKeys, TransactionError> {
        LocalShieldedKeys::new(
            self.shielded_address()?,
            vec![self.viewing_key.clone()],
            self.nullifier_key.clone(),
        )
    }
}

/// Answers wallet sync and merge for the PDA owner; spending it still takes
/// the owning program's `invoke_signed`.
impl ShieldedKeys for ShieldedPda {
    fn address(&self) -> Result<ShieldedAddress, TransactionError> {
        Ok(self.shielded_address()?)
    }

    fn viewing_public_keys(&self) -> Vec<X25519Pubkey> {
        vec![self.viewing_pubkey()]
    }

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError> {
        self.local_keys()?.decrypt(requests)
    }

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
        self.local_keys()?.derive(requests)
    }

    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError> {
        self.local_keys()?.transaction_keys(requests)
    }
}

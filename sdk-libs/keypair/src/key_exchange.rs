//! Experimental non-interactive ML-KEM key exchange.
//!
//! A sender derives one [`PairSecret`] per recipient from its own
//! [`MlKemRecoveryKey`] and hands it to the recipient's [`MlKemPubkey`] once;
//! the recipient never answers. Every later output from that sender to that
//! recipient is encrypted with AES alone.
//!
//! ```text
//! pair_secret   = HKDF(IKM = recovery_key, info = send || recipient)
//! shared        = ML-KEM.Encaps(recipient_pubkey)            -> kem_ciphertext
//! wrapped       = pair_secret XOR AES-CTR(HKDF(salt = kem_ciphertext,
//!                                              IKM = shared,      info = wrap    || context))
//! confirmation  = HKDF(salt = kem_ciphertext, IKM = pair_secret, info = confirm || context)[..16]
//! body          = kem_ciphertext || wrapped || confirmation
//! ```
//!
//! A pair secret covers one direction: the recipient sends back under a
//! secret of its own. The sender recomputes any of its secrets from the
//! recovery key, so it reads what it sent without the published body, and a
//! repeated exchange hands over the same secret. A KEM cannot transport a
//! chosen value, so `wrapped` carries the secret under the KEM's shared
//! secret.

use zeroize::Zeroizing;

use crate::{
    constants::CTR_NONCE_LEN,
    derivation::{
        hkdf_expand, INFO_ML_KEM_PAIR_CONFIRMATION, INFO_ML_KEM_PAIR_SEND, INFO_ML_KEM_PAIR_UTXO,
        INFO_ML_KEM_PAIR_WRAP,
    },
    encryption::ctr_apply,
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemPubkey, MlKemRecoveryKey},
    KeypairError,
};

pub const PAIR_SECRET_LEN: usize = 32;
const KEY_EXCHANGE_CONFIRMATION_LEN: usize = 16;

/// The symmetric secret a sender encrypts its outputs to one recipient under.
/// AES-256-CTR carries no authentication tag: the reader checks the plaintext
/// against the output's proof-verified commitment.
#[derive(Clone)]
pub struct PairSecret {
    secret: Zeroizing<[u8; PAIR_SECRET_LEN]>,
}

impl MlKemParameterSet {
    /// Length of a [`MlKemPubkey::key_exchange`] body.
    pub const fn key_exchange_len(self) -> usize {
        self.ciphertext_len() + PAIR_SECRET_LEN + KEY_EXCHANGE_CONFIRMATION_LEN
    }
}

impl MlKemRecoveryKey {
    /// The secret the holder encrypts outputs to `recipient` under. The
    /// holder's own outputs, such as change, use its own name as `recipient`
    /// and need no key exchange.
    pub fn pair_secret(&self, recipient: &[u8]) -> Result<PairSecret, KeypairError> {
        let mut secret = Zeroizing::new([0u8; PAIR_SECRET_LEN]);
        hkdf_expand(
            None,
            self.secret.as_slice(),
            &[INFO_ML_KEM_PAIR_SEND, recipient],
            secret.as_mut_slice(),
        )?;
        Ok(PairSecret { secret })
    }
}

impl MlKemPubkey {
    /// Returns the body that hands `pair_secret` to the holder of this key.
    /// `context` names the exchange and is bound into the wrap and the
    /// confirmation.
    pub fn key_exchange(
        &self,
        pair_secret: &PairSecret,
        context: &[u8],
    ) -> Result<Vec<u8>, KeypairError> {
        let (encapsulation, shared_secret) = self.encapsulate();
        let mut wrapped_secret = pair_secret.secret.clone();
        wrap(
            &shared_secret,
            &encapsulation,
            context,
            wrapped_secret.as_mut_slice(),
        )?;
        let confirmation = pair_secret.confirmation(&encapsulation, context)?;
        let mut body = encapsulation;
        body.extend_from_slice(wrapped_secret.as_slice());
        body.extend_from_slice(&confirmation);
        Ok(body)
    }
}

impl MlKemKeypair {
    /// Recipient side of [`MlKemPubkey::key_exchange`]. ML-KEM answers a
    /// ciphertext made for another key with an unrelated secret rather than an
    /// error, so a wrong key, a wrong `context` and a change to any part of
    /// the body all fail the confirmation.
    pub fn accept_key_exchange(
        &self,
        body: &[u8],
        context: &[u8],
    ) -> Result<PairSecret, KeypairError> {
        let exchange = KeyExchangeBody::parse(self.parameter_set(), body)?;
        let shared_secret = self.decapsulate(exchange.encapsulation)?;
        let mut secret = Zeroizing::new(*exchange.wrapped_secret);
        wrap(
            &shared_secret,
            exchange.encapsulation,
            context,
            secret.as_mut_slice(),
        )?;
        PairSecret { secret }.confirmed(&exchange, context)
    }
}

impl PairSecret {
    pub fn from_bytes(secret: &[u8; PAIR_SECRET_LEN]) -> Self {
        Self {
            secret: Zeroizing::new(*secret),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; PAIR_SECRET_LEN]> {
        self.secret.clone()
    }

    /// `context` must not repeat for two plaintexts under one secret: it fully
    /// determines the keystream, and CTR keystream reuse leaks their XOR.
    pub fn encrypt(&self, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, KeypairError> {
        self.apply(plaintext, context)
    }

    /// A wrong secret or context is not an error here; it yields unrelated
    /// bytes.
    pub fn decrypt(&self, ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>, KeypairError> {
        self.apply(ciphertext, context)
    }

    fn apply(&self, bytes: &[u8], context: &[u8]) -> Result<Vec<u8>, KeypairError> {
        let (key, nonce) = key_nonce(&self.secret, None, INFO_ML_KEM_PAIR_UTXO, context)?;
        let mut buffer = bytes.to_vec();
        ctr_apply(&key, &nonce, &mut buffer);
        Ok(buffer)
    }

    fn confirmation(
        &self,
        encapsulation: &[u8],
        context: &[u8],
    ) -> Result<[u8; KEY_EXCHANGE_CONFIRMATION_LEN], KeypairError> {
        let mut confirmation = [0u8; KEY_EXCHANGE_CONFIRMATION_LEN];
        hkdf_expand(
            Some(encapsulation),
            self.secret.as_slice(),
            &[INFO_ML_KEM_PAIR_CONFIRMATION, context],
            &mut confirmation,
        )?;
        Ok(confirmation)
    }

    /// Compares without an early exit, so timing does not reveal how much of a
    /// forged confirmation matched.
    fn confirmed(
        self,
        exchange: &KeyExchangeBody<'_>,
        context: &[u8],
    ) -> Result<Self, KeypairError> {
        let expected = self.confirmation(exchange.encapsulation, context)?;
        let difference = expected
            .iter()
            .zip(exchange.confirmation)
            .fold(0u8, |difference, (expected, got)| {
                difference | (expected ^ got)
            });
        if difference != 0 {
            return Err(KeypairError::AuthenticationFailed);
        }
        Ok(self)
    }
}

struct KeyExchangeBody<'a> {
    encapsulation: &'a [u8],
    wrapped_secret: &'a [u8; PAIR_SECRET_LEN],
    confirmation: &'a [u8; KEY_EXCHANGE_CONFIRMATION_LEN],
}

impl<'a> KeyExchangeBody<'a> {
    fn parse(parameter_set: MlKemParameterSet, body: &'a [u8]) -> Result<Self, KeypairError> {
        let (encapsulation, rest) = body
            .split_at_checked(parameter_set.ciphertext_len())
            .ok_or(KeypairError::InvalidCiphertext)?;
        let (wrapped_secret, confirmation) = rest
            .split_first_chunk::<PAIR_SECRET_LEN>()
            .ok_or(KeypairError::InvalidCiphertext)?;
        Ok(Self {
            encapsulation,
            wrapped_secret,
            confirmation: confirmation
                .try_into()
                .map_err(|_| KeypairError::InvalidCiphertext)?,
        })
    }
}

/// Wraps and unwraps: the shared secret, and so the keystream, is unique per
/// encapsulation, and CTR is its own inverse.
fn wrap(
    shared_secret: &[u8; 32],
    encapsulation: &[u8],
    context: &[u8],
    pair_secret: &mut [u8],
) -> Result<(), KeypairError> {
    let (key, nonce) = key_nonce(
        shared_secret,
        Some(encapsulation),
        INFO_ML_KEM_PAIR_WRAP,
        context,
    )?;
    ctr_apply(&key, &nonce, pair_secret);
    Ok(())
}

fn key_nonce(
    secret: &[u8; 32],
    salt: Option<&[u8]>,
    domain: &[u8],
    context: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; CTR_NONCE_LEN]), KeypairError> {
    let mut expanded = Zeroizing::new([0u8; 32 + CTR_NONCE_LEN]);
    hkdf_expand(salt, secret, &[domain, context], expanded.as_mut_slice())?;
    let (key, nonce) = expanded
        .as_slice()
        .split_first_chunk::<32>()
        .ok_or(KeypairError::Hkdf)?;
    Ok((
        Zeroizing::new(*key),
        nonce.try_into().map_err(|_| KeypairError::Hkdf)?,
    ))
}

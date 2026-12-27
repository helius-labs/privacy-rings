//! View root v2: the post-quantum viewing root, the ML-KEM key it seeds, and
//! the key exchange that hands a pair secret to a recipient.
//!
//! ```text
//! view_root_v2 = HKDF-Extract(salt = "TSPP/view_root/ml-kem/v2", IKM = derivation_seed)
//! ml_kem_seed  = HKDF-Expand(view_root_v2, "TSPP/ml-kem/seed/v1", L = 64)
//! pair_secret  = HKDF-Expand(view_root_v2, "TSPP/ml-kem/pair/send/v1" || recipient_owner_tag, L = 32)
//!
//! (kem_ciphertext, shared_secret) = Encaps(recipient_ml_kem_pk)
//! okm                   = HKDF(salt = kem_ciphertext, IKM = shared_secret,
//!                              info = "TSPP/ml-kem/pair/wrap/v1" || scheme || sender || recipient_owner_tag, L = 44)
//! encrypted_pair_secret = AES-256-GCM(okm[0..32], okm[32..44], pair_secret)
//! ```
//!
//! Every HKDF here runs over SHA3-512. A pair secret covers one direction,
//! from the holder of the root to one recipient; the sender derives it again
//! instead of reading it back from the published exchange.

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha3::Sha3_512;
use zeroize::{Zeroize, Zeroizing};

use super::{
    derivation::{
        DST_ML_KEM_VIEW_ROOT_V2, INFO_ML_KEM_PAIR_SEND, INFO_ML_KEM_PAIR_WRAP, INFO_ML_KEM_SEED,
    },
    ml_kem::{MlKemKeypair, MlKemPubkey},
};
use crate::{derivation::ED25519_SEED_LEN, KeypairError, ViewingScheme};

pub const PAIR_SECRET_LEN: usize = 32;

pub const VIEW_ROOT_LEN: usize = 64;

/// A pair secret under AES-256-GCM: 32-byte ciphertext and 16-byte tag.
pub const ENCRYPTED_PAIR_SECRET_LEN: usize = PAIR_SECRET_LEN + 16;

/// The symmetric secret a sender encrypts its outputs to one recipient under.
/// AES-256-CTR carries no authentication tag: the reader checks the plaintext
/// against the output's proof-verified commitment.
#[derive(Clone)]
pub struct PairSecret {
    pub(super) secret: Zeroizing<[u8; PAIR_SECRET_LEN]>,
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
}

#[derive(Clone)]
pub struct ViewRoot {
    root: Zeroizing<[u8; VIEW_ROOT_LEN]>,
}

impl ViewRoot {
    /// `derivation_seed` is the signature over the
    /// [`OffchainV1`](crate::derivation::DerivationVersion::OffchainV1)
    /// derivation message.
    pub fn from_derivation_seed(derivation_seed: &[u8]) -> Result<Self, KeypairError> {
        if derivation_seed.len() != ED25519_SEED_LEN {
            return Err(KeypairError::InvalidDerivationSeed {
                got: derivation_seed.len(),
                expected: ED25519_SEED_LEN,
            });
        }
        let (mut prk, _) =
            Hkdf::<Sha3_512>::extract(Some(DST_ML_KEM_VIEW_ROOT_V2), derivation_seed);
        let root = Zeroizing::new(prk.into());
        prk.as_mut_slice().zeroize();
        Ok(Self { root })
    }

    /// Rebuilds a root from [`Self::secret_bytes`].
    pub fn from_bytes(root: &[u8; VIEW_ROOT_LEN]) -> Self {
        Self {
            root: Zeroizing::new(*root),
        }
    }

    /// Whoever holds the root can open every output sent to its ML-KEM keys and
    /// every output sent under its pair secrets.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; VIEW_ROOT_LEN]> {
        self.root.clone()
    }

    /// One seed serves every ML-KEM scheme; X25519 is refused.
    pub fn ml_kem_keypair(&self, scheme: ViewingScheme) -> Result<MlKemKeypair, KeypairError> {
        let mut seed = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha3_512>::from_prk(self.root.as_slice())
            .map_err(|_| KeypairError::Hkdf)?
            .expand_multi_info(&[INFO_ML_KEM_SEED], seed.as_mut_slice())
            .map_err(|_| KeypairError::Hkdf)?;
        MlKemKeypair::from_seed(scheme, &seed)
    }

    /// The secret the holder encrypts outputs to `recipient_owner_tag` under.
    /// The holder's own outputs use its own owner tag and need no key exchange.
    pub fn pair_secret(&self, recipient_owner_tag: &[u8; 32]) -> Result<PairSecret, KeypairError> {
        let mut secret = Zeroizing::new([0u8; PAIR_SECRET_LEN]);
        Hkdf::<Sha3_512>::from_prk(self.root.as_slice())
            .map_err(|_| KeypairError::Hkdf)?
            .expand_multi_info(
                &[INFO_ML_KEM_PAIR_SEND, recipient_owner_tag],
                secret.as_mut_slice(),
            )
            .map_err(|_| KeypairError::Hkdf)?;
        Ok(PairSecret { secret })
    }
}

impl MlKemPubkey {
    /// Returns `(kem_ciphertext, encrypted_pair_secret)`, handing `pair_secret`
    /// to the holder of this key. Binding `sender` stops another owner from
    /// publishing a copy as its own exchange.
    pub fn wrap_pair_secret(
        &self,
        pair_secret: &PairSecret,
        sender: &[u8; 32],
        recipient_owner_tag: &[u8; 32],
    ) -> Result<(Vec<u8>, [u8; ENCRYPTED_PAIR_SECRET_LEN]), KeypairError> {
        let (kem_ciphertext, shared_secret) = self.encapsulate_shared_secret();
        let (cipher, nonce) = wrap_cipher(
            &shared_secret,
            &kem_ciphertext,
            self.scheme(),
            sender,
            recipient_owner_tag,
        )?;
        let mut encrypted_pair_secret = [0u8; ENCRYPTED_PAIR_SECRET_LEN];
        let (ciphertext, tag) = encrypted_pair_secret.split_at_mut(PAIR_SECRET_LEN);
        ciphertext.copy_from_slice(pair_secret.secret.as_slice());
        tag.copy_from_slice(
            &cipher
                .encrypt_in_place_detached(&nonce, &[], ciphertext)
                .map_err(|_| KeypairError::EncryptionFailed)?,
        );
        Ok((kem_ciphertext, encrypted_pair_secret))
    }
}

impl MlKemKeypair {
    /// Recipient side of [`MlKemPubkey::wrap_pair_secret`]. ML-KEM answers a
    /// ciphertext made for another key with an unrelated secret rather than an
    /// error, so a wrong key, sender or owner tag fails the GCM tag.
    pub fn unwrap_pair_secret(
        &self,
        kem_ciphertext: &[u8],
        encrypted_pair_secret: &[u8; ENCRYPTED_PAIR_SECRET_LEN],
        sender: &[u8; 32],
        recipient_owner_tag: &[u8; 32],
    ) -> Result<PairSecret, KeypairError> {
        let shared_secret = self.decapsulate_shared_secret(kem_ciphertext)?;
        let (cipher, nonce) = wrap_cipher(
            &shared_secret,
            kem_ciphertext,
            self.scheme(),
            sender,
            recipient_owner_tag,
        )?;
        let (ciphertext, tag) = encrypted_pair_secret.split_at(PAIR_SECRET_LEN);
        let mut secret = Zeroizing::new([0u8; PAIR_SECRET_LEN]);
        secret.copy_from_slice(ciphertext);
        cipher
            .decrypt_in_place_detached(&nonce, &[], secret.as_mut_slice(), Tag::from_slice(tag))
            .map_err(|_| KeypairError::AuthenticationFailed)?;
        Ok(PairSecret { secret })
    }
}

fn wrap_cipher(
    shared_secret: &[u8; 32],
    kem_ciphertext: &[u8],
    scheme: ViewingScheme,
    sender: &[u8; 32],
    recipient_owner_tag: &[u8; 32],
) -> Result<(Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>), KeypairError> {
    let mut okm = Zeroizing::new([0u8; 44]);
    Hkdf::<Sha3_512>::new(Some(kem_ciphertext), shared_secret)
        .expand_multi_info(
            &[
                INFO_ML_KEM_PAIR_WRAP,
                &[scheme.tag()],
                sender,
                recipient_owner_tag,
            ],
            okm.as_mut_slice(),
        )
        .map_err(|_| KeypairError::Hkdf)?;
    let (key, nonce) = okm.split_at(32);
    Ok((Aes256Gcm::new(key.into()), *Nonce::from_slice(nonce)))
}

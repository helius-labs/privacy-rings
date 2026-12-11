use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::{X25519HkdfSha256, XWingRejectNonContrib},
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use rand_core::{OsRng, TryRngCore};
use zeroize::Zeroizing;

use super::{v1, v2, TeeError, API_KEY_PARAM};

/// The key requests are encrypted to. Its length names the wire version: 32
/// bytes is the X25519 key of v1, 1216 bytes the X-Wing key of [`v2`].
pub trait HpkeKey: sealed::Sealed + AsRef<[u8]> + AsMut<[u8]> + Copy {
    /// The `Spr-Tee` value of the wire version.
    const VERSION: &'static str;
    #[doc(hidden)]
    type Kem: Kem;
    #[doc(hidden)]
    const ZERO: Self;
    #[doc(hidden)]
    const HPKE_INFO: &'static [u8];
    #[doc(hidden)]
    const RESPONSE_EXPORT: &'static [u8];
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for [u8; 32] {}
    impl Sealed for super::v2::HpkePublicKey {}
}

impl HpkeKey for [u8; 32] {
    const VERSION: &'static str = v1::VERSION;
    type Kem = X25519HkdfSha256;
    const ZERO: Self = [0; 32];
    const HPKE_INFO: &'static [u8] = b"zolana/prover-tee/v1";
    const RESPONSE_EXPORT: &'static [u8] = b"zolana/prover-tee/v1/response";
}

impl HpkeKey for v2::HpkePublicKey {
    const VERSION: &'static str = v2::VERSION;
    /// X-Wing that rejects an all-zero X25519 shared secret. The CFRG picked
    /// one behaviour for the RFC and hpke's `XWing` will change to it; this
    /// variant has the same KEM id and encoding and does not change when it
    /// does.
    type Kem = XWingRejectNonContrib;
    const ZERO: Self = [0; v2::HPKE_PUBLIC_KEY_LEN];
    const HPKE_INFO: &'static [u8] = b"zolana/prover-tee/v2";
    const RESPONSE_EXPORT: &'static [u8] = b"zolana/prover-tee/v2/response";
}

/// The path the Helius gateway serves the prover under. The prover answers
/// every route under it with the same handler as the bare route.
const GATEWAY_PREFIX: &str = "/v1/spr";

/// One request encrypted to the attested key, holding the key that decrypts its answer.
pub struct EncryptedRequest {
    /// The `Spr-Tee` value the request is sent under.
    pub version: &'static str,
    pub enc: String,
    pub body: Vec<u8>,
    response_key: Zeroizing<[u8; 32]>,
}

impl EncryptedRequest {
    /// Binds `method` and `request_uri` without its `api-key` pairs as AAD, so
    /// the encrypted body decrypts only on the route it was sent to.
    /// `request_uri` is the path below the prover URL and its query.
    pub fn encrypt<K: HpkeKey>(
        hpke_public_key: &K,
        method: &str,
        request_uri: &str,
        plaintext: &[u8],
    ) -> Result<Self, TeeError> {
        let public_key = <K::Kem as Kem>::PublicKey::from_bytes(hpke_public_key.as_ref())
            .map_err(|_| TeeError::Encryption("malformed HPKE public key"))?;
        let (encapped, mut context) = hpke::setup_sender::<AesGcm256, HkdfSha256, K::Kem>(
            &OpModeS::Base,
            &public_key,
            K::HPKE_INFO,
        )
        .map_err(|_| TeeError::Encryption("HPKE setup failed"))?;
        let body = context
            .seal(plaintext, request_aad(method, request_uri).as_bytes())
            .map_err(|_| TeeError::Encryption("HPKE encryption failed"))?;
        let mut response_key = Zeroizing::new([0u8; 32]);
        context
            .export(K::RESPONSE_EXPORT, response_key.as_mut())
            .map_err(|_| TeeError::Encryption("HPKE export failed"))?;
        Ok(Self {
            version: K::VERSION,
            enc: hex::encode(encapped.to_bytes()),
            body,
            response_key,
        })
    }

    /// Returns the status and body the prover encrypted inside its answer.
    pub fn decrypt(&self, encrypted: &[u8]) -> Result<(u16, Vec<u8>), TeeError> {
        decrypt_response(&self.response_key, encrypted)
    }

    /// The key that decrypts the answer, for a holder other than the sender.
    /// An HPKE export, it opens no request.
    pub fn response_key(&self) -> &[u8; 32] {
        &self.response_key
    }
}

pub fn decrypt_response(key: &[u8; 32], encrypted: &[u8]) -> Result<(u16, Vec<u8>), TeeError> {
    let (nonce, ciphertext) = encrypted
        .split_first_chunk::<12>()
        .ok_or(TeeError::Encryption("response too short"))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| TeeError::Encryption("bad response key"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| TeeError::Encryption("response does not decrypt"))?;
    let (status, body) = plaintext
        .split_first_chunk::<2>()
        .ok_or(TeeError::Encryption("response too short"))?;
    Ok((u16::from_be_bytes(*status), body.to_vec()))
}

/// The prover's half: the key pair requests are encrypted to.
pub struct ProverKeyPair<K: HpkeKey> {
    private_key: <K::Kem as Kem>::PrivateKey,
    public_key: K,
}

/// One opened request and the key its answer is sealed under.
pub struct OpenedRequest {
    pub plaintext: Vec<u8>,
    pub response_key: Zeroizing<[u8; 32]>,
}

impl<K: HpkeKey> ProverKeyPair<K> {
    /// The key pair the HPKE KEM's `DeriveKeyPair` gives `seed`.
    pub fn derive(seed: &[u8; 32]) -> Self {
        let (private_key, derived) = K::Kem::derive_keypair(seed);
        let mut public_key = K::ZERO;
        public_key.as_mut().copy_from_slice(&derived.to_bytes());
        Self {
            private_key,
            public_key,
        }
    }

    pub fn public_key(&self) -> &K {
        &self.public_key
    }

    /// Opens a request sent as `method request_uri`, with `enc` the
    /// encapsulated key and `body` the encrypted bytes.
    pub fn open(
        &self,
        method: &str,
        request_uri: &str,
        enc: &[u8],
        body: &[u8],
    ) -> Result<OpenedRequest, TeeError> {
        let encapped = <K::Kem as Kem>::EncappedKey::from_bytes(enc)
            .map_err(|_| TeeError::Encryption("malformed encapsulated key"))?;
        let mut receiver = hpke::setup_receiver::<AesGcm256, HkdfSha256, K::Kem>(
            &OpModeR::Base,
            &self.private_key,
            &encapped,
            K::HPKE_INFO,
        )
        .map_err(|_| TeeError::Encryption("HPKE setup failed"))?;
        let plaintext = receiver
            .open(body, request_aad(method, request_uri).as_bytes())
            .map_err(|_| TeeError::Encryption("request does not decrypt"))?;
        let mut response_key = Zeroizing::new([0u8; 32]);
        receiver
            .export(K::RESPONSE_EXPORT, response_key.as_mut())
            .map_err(|_| TeeError::Encryption("HPKE export failed"))?;
        Ok(OpenedRequest {
            plaintext,
            response_key,
        })
    }
}

/// An answer's bytes: a fresh nonce, then AES-256-GCM over the status as a
/// big-endian `u16` followed by the body.
pub fn seal_response(
    response_key: &[u8; 32],
    status: u16,
    body: &[u8],
) -> Result<Vec<u8>, TeeError> {
    let mut nonce = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| TeeError::Encryption("no OS randomness for the response nonce"))?;
    let cipher = Aes256Gcm::new_from_slice(response_key)
        .map_err(|_| TeeError::Encryption("bad response key"))?;
    let mut plaintext = status.to_be_bytes().to_vec();
    plaintext.extend_from_slice(body);
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| TeeError::Encryption("response encryption failed"))?;
    Ok([nonce.as_slice(), &sealed].concat())
}

/// The route of a request path, as the AAD binds it and the prover dispatches
/// on it: without trailing slashes and then without the gateway's `/v1/spr`.
pub fn request_route(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    let path = path
        .strip_prefix(GATEWAY_PREFIX)
        .filter(|route| route.starts_with('/'))
        .unwrap_or(path);
    if path.is_empty() {
        "/"
    } else {
        path
    }
}

/// The method, route and query minus every `api-key` parameter, so a proxy can
/// move the credential while the route and job stay bound. The route drops
/// trailing slashes and then [`GATEWAY_PREFIX`], in the order a gateway trims
/// and forwards; a client passes the path below its prover URL, so a proxy can
/// serve the prover under any path.
pub fn request_aad(method: &str, request_uri: &str) -> String {
    let (path, query) = request_uri.split_once('?').unwrap_or((request_uri, ""));
    let path = request_route(path);
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            !pair.is_empty()
                && form_urlencoded::parse(pair.as_bytes())
                    .next()
                    .is_none_or(|(key, _)| key != API_KEY_PARAM)
        })
        .collect();
    if kept.is_empty() {
        format!("{method} {path}")
    } else {
        format!("{method} {path}?{}", kept.join("&"))
    }
}

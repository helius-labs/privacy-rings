//! KMS's `CiphertextForRecipient`: a BER-encoded CMS EnvelopedData whose
//! content key is wrapped to the enclave's RSA key with RSAES-OAEP-SHA256 and
//! whose content is AES-256-CBC. The reader accepts exactly that shape.

use aws_lc_rs::{
    cipher::{DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey, AES_256},
    encoding::AsDer,
    iv::FixedLength,
    rsa::{KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA256_MGF1SHA256},
};
use zeroize::Zeroizing;

/// KMS caps `CiphertextBlob` and `CiphertextForRecipient` here.
pub const MAX_KMS_CIPHERTEXT: usize = 6144;
const MAX_BER_DEPTH: usize = 12;
const AES_BLOCK: usize = 16;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CONTEXT_0: u8 = 0x80;
const TAG_CONSTRUCTED: u8 = 0x20;

/// Object identifier contents (without tag and length).
const OID_ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_AES_256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

/// The RSA-2048 key KMS encrypts to, named as the attestation document's
/// `public_key`.
pub struct RecipientKey {
    private_key: OaepPrivateDecryptingKey,
    public_key_der: Vec<u8>,
}

impl RecipientKey {
    pub fn generate() -> Result<Self, String> {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
            .map_err(|_| "RSA key generation failed".to_string())?;
        Self::new(key)
    }

    /// From a PKCS#8 DER private key.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let key =
            PrivateDecryptingKey::from_pkcs8(der).map_err(|e| format!("RSA private key: {e}"))?;
        Self::new(key)
    }

    fn new(key: PrivateDecryptingKey) -> Result<Self, String> {
        let public_key_der = key
            .public_key()
            .as_der()
            .map_err(|_| "RSA public key does not encode".to_string())?
            .as_ref()
            .to_vec();
        let private_key = OaepPrivateDecryptingKey::new(key)
            .map_err(|_| "RSA key does not support OAEP".to_string())?;
        Ok(Self {
            private_key,
            public_key_der,
        })
    }

    /// X.509 `SubjectPublicKeyInfo`, DER.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public_key_der
    }

    /// The 32-byte secret an envelope holds.
    pub fn open(&self, envelope: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let plaintext = self
            .decrypt(envelope)
            .map_err(|e| format!("CiphertextForRecipient: {e}"))?;
        let mut secret = Zeroizing::new([0u8; 32]);
        if plaintext.len() != secret.len() {
            return Err(format!(
                "CiphertextForRecipient holds {} bytes, want 32",
                plaintext.len()
            ));
        }
        secret.copy_from_slice(&plaintext);
        Ok(secret)
    }

    /// The secret `what` from KMS's answer for it. The error names `what`
    /// whether KMS refused or its answer does not open.
    pub fn open_answer(
        &self,
        what: &str,
        answer: Result<Vec<u8>, String>,
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        answer
            .and_then(|envelope| self.open(&envelope))
            .map_err(|e| format!("{what}: {e}"))
    }

    fn decrypt(&self, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if envelope.len() > MAX_KMS_CIPHERTEXT {
            return Err(format!("envelope exceeds {MAX_KMS_CIPHERTEXT} bytes"));
        }
        let (root, rest) = Ber::parse(envelope, 0)?;
        if !rest.is_empty() {
            return Err("trailing bytes after the envelope".into());
        }
        let [content_type, explicit] = root.fields::<2>(TAG_SEQUENCE)?;
        if !content_type.is_oid(OID_ENVELOPED_DATA) {
            return Err("content type is not EnvelopedData".into());
        }
        let [enveloped] = explicit.fields::<1>(TAG_CONTEXT_0 | TAG_CONSTRUCTED)?;
        let [version, recipients, content] = enveloped.fields::<3>(TAG_SEQUENCE)?;
        if !version.is_version(2) {
            return Err("EnvelopedData version is not 2".into());
        }
        let [recipient] = recipients
            .fields::<1>(TAG_SET)
            .map_err(|e| format!("want exactly one recipient: {e}"))?;
        let encrypted_key = key_transport(recipient)?;
        let (iv, ciphertext) = encrypted_content(content)?;

        let mut content_key = Zeroizing::new(vec![0u8; self.private_key.min_output_size()]);
        let content_key = self
            .private_key
            .decrypt(
                &OAEP_SHA256_MGF1SHA256,
                &encrypted_key,
                content_key.as_mut_slice(),
                None,
            )
            .map_err(|_| "unwrap the content key: OAEP decryption failed".to_string())?;
        if content_key.len() != 32 {
            return Err(format!(
                "content key has {} bytes, want 32",
                content_key.len()
            ));
        }
        decrypt_cbc(content_key, iv, &ciphertext)
    }
}

fn key_transport(recipient: &Ber) -> Result<Vec<u8>, String> {
    let [version, key_id, algorithm, encrypted_key] = recipient.fields::<4>(TAG_SEQUENCE)?;
    // Version 2 carries a subjectKeyIdentifier.
    if !version.is_version(2) || key_id.tag != TAG_CONTEXT_0 {
        return Err("recipient is not a version 2 KeyTransRecipientInfo".into());
    }
    let [params] = algorithm.algorithm::<1>(OID_RSAES_OAEP)?;
    // An absent pSourceFunc is the empty label.
    let [hash, mask] = params.fields::<2>(TAG_SEQUENCE)?;
    let hash_is_sha256 = hash
        .fields::<1>(TAG_CONTEXT_0 | TAG_CONSTRUCTED)
        .is_ok_and(|[hash]| hash.is_sha256());
    if !hash_is_sha256 {
        return Err("OAEP hash is not SHA-256".into());
    }
    let [mask] = mask
        .fields::<1>(TAG_CONTEXT_0 | TAG_CONSTRUCTED | 1)
        .map_err(|_| "OAEP mask generation is not MGF1".to_string())?;
    let mask_is_sha256 = mask
        .algorithm::<1>(OID_MGF1)
        .is_ok_and(|[hash]| hash.is_sha256());
    if !mask_is_sha256 {
        return Err("OAEP mask generation is not MGF1 SHA-256".into());
    }
    encrypted_key.octets(TAG_OCTET_STRING)
}

fn encrypted_content(content: &Ber) -> Result<([u8; AES_BLOCK], Vec<u8>), String> {
    let [content_type, algorithm, encrypted] = content.fields::<3>(TAG_SEQUENCE)?;
    if !content_type.is_oid(OID_DATA) {
        return Err("encrypted content type is not data".into());
    }
    let [iv] = algorithm.algorithm::<1>(OID_AES_256_CBC)?;
    let iv = (iv.tag == TAG_OCTET_STRING)
        .then(|| <[u8; AES_BLOCK]>::try_from(iv.content).ok())
        .flatten()
        .ok_or("AES-256-CBC IV is malformed")?;
    Ok((iv, encrypted.octets(TAG_CONTEXT_0)?))
}

fn decrypt_cbc(
    key: &[u8],
    iv: [u8; AES_BLOCK],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(AES_BLOCK) {
        return Err("ciphertext is not whole AES blocks".into());
    }
    let key = UnboundCipherKey::new(&AES_256, key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .map_err(|_| "content key is not an AES-256 key".to_string())?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    let plaintext = key
        .decrypt(
            buffer.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::from(iv)),
        )
        .map_err(|_| "PKCS#7 padding is invalid".to_string())?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// A BER value with a low tag number; constructed values keep their children.
struct Ber<'a> {
    tag: u8,
    content: &'a [u8],
    children: Vec<Ber<'a>>,
}

impl<'a> Ber<'a> {
    /// Accepts the indefinite lengths KMS emits.
    fn parse(input: &'a [u8], depth: usize) -> Result<(Self, &'a [u8]), String> {
        if depth > MAX_BER_DEPTH {
            return Err("BER nests too deep".into());
        }
        let Some((&[tag, length], mut rest)) = input.split_first_chunk() else {
            return Err("BER is truncated".into());
        };
        if tag & 0x1f == 0x1f {
            return Err("BER high tag numbers are unsupported".into());
        }
        let constructed = tag & TAG_CONSTRUCTED != 0;
        let mut value = Ber {
            tag,
            content: &[],
            children: Vec::new(),
        };
        let length = match length {
            0x80 => {
                if !constructed {
                    return Err("BER primitive has an indefinite length".into());
                }
                loop {
                    if let Some(after) = rest.strip_prefix(&[0, 0]) {
                        return Ok((value, after));
                    }
                    let (child, next) = Ber::parse(rest, depth + 1)?;
                    value.children.push(child);
                    rest = next;
                }
            }
            short if short < 0x80 => usize::from(short),
            long => {
                let size = usize::from(long & 0x7f);
                if size > 2 || rest.len() < size {
                    return Err("BER length is malformed".into());
                }
                let (bytes, after) = rest.split_at(size);
                rest = after;
                bytes
                    .iter()
                    .fold(0usize, |length, byte| length << 8 | usize::from(*byte))
            }
        };
        if length > rest.len() {
            return Err("BER is truncated".into());
        }
        let (content, after) = rest.split_at(length);
        if !constructed {
            value.content = content;
            return Ok((value, after));
        }
        let mut body = content;
        while !body.is_empty() {
            let (child, next) = Ber::parse(body, depth + 1)?;
            value.children.push(child);
            body = next;
        }
        Ok((value, after))
    }

    fn fields<const N: usize>(&self, tag: u8) -> Result<[&Ber<'a>; N], String> {
        let wrong = || {
            format!(
                "want tag {tag:#x} with {N} fields, got {:#x} with {}",
                self.tag,
                self.children.len()
            )
        };
        if self.tag != tag {
            return Err(wrong());
        }
        let children: Vec<&Ber<'a>> = self.children.iter().collect();
        <[&Ber<'a>; N]>::try_from(children).map_err(|_| wrong())
    }

    /// The parameters of an `AlgorithmIdentifier` for `oid`.
    fn algorithm<const N: usize>(&self, oid: &[u8]) -> Result<[&Ber<'a>; N], String> {
        let not = || format!("algorithm is not {}", hex::encode(oid));
        if self.tag != TAG_SEQUENCE || self.children.len() != N + 1 {
            return Err(not());
        }
        let Some((identifier, params)) = self.children.split_first() else {
            return Err(not());
        };
        if !identifier.is_oid(oid) {
            return Err(not());
        }
        let params: Vec<&Ber<'a>> = params.iter().collect();
        <[&Ber<'a>; N]>::try_from(params).map_err(|_| not())
    }

    /// BER may split a string into constructed segments.
    fn octets(&self, tag: u8) -> Result<Vec<u8>, String> {
        if self.tag == tag {
            return Ok(self.content.to_vec());
        }
        if self.tag != tag | TAG_CONSTRUCTED {
            return Err(format!("want string tag {tag:#x}, got {:#x}", self.tag));
        }
        self.children
            .iter()
            .map(|segment| {
                (segment.tag == TAG_OCTET_STRING)
                    .then_some(segment.content)
                    .ok_or_else(|| {
                        "constructed string holds a non OCTET STRING segment".to_string()
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|segments| segments.concat())
    }

    /// RFC 4055 allows absent or NULL parameters.
    fn is_sha256(&self) -> bool {
        self.algorithm::<0>(OID_SHA256).is_ok()
            || self
                .algorithm::<1>(OID_SHA256)
                .is_ok_and(|[params]| params.tag == TAG_NULL && params.content.is_empty())
    }

    fn is_oid(&self, oid: &[u8]) -> bool {
        self.tag == TAG_OID && self.content == oid
    }

    fn is_version(&self, version: u8) -> bool {
        self.tag == TAG_INTEGER && self.content == [version]
    }
}

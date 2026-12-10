//! Opening KMS's `CiphertextForRecipient`: an envelope openssl produced, and
//! envelopes built here with one field changed at a time.

use aws_lc_rs::{
    cipher::{EncryptionContext, PaddedBlockEncryptingKey, UnboundCipherKey, AES_256},
    rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256},
};
use spr_prover_server::nitro::{RecipientKey, MAX_KMS_CIPHERTEXT};

/// From `openssl cms -encrypt -stream -aes-256-cbc -keyid` with OAEP and MGF1
/// SHA-256: BER with indefinite lengths, as KMS sends it.
const OPENSSL_ENVELOPE: &[u8] =
    include_bytes!("../../server/tee/testdata/openssl_cms_envelope.ber");
const OPENSSL_RECIPIENT_PKCS8: &[u8] =
    include_bytes!("../../server/tee/testdata/openssl_cms_recipient.der");

const OID_ENVELOPED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_AES_128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES_256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

const SECRET: [u8; 32] = [7; 32];
const CONTENT_KEY: [u8; 32] = [0x42; 32];
const IV: [u8; 16] = [0x24; 16];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = vec![tag];
    match length {
        0..=0x7f => out.push(length as u8),
        0x80..=0xff => out.extend([0x81, length as u8]),
        _ => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn sequence(fields: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &fields.concat())
}

fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

fn hash_algorithm(hash: &[u8]) -> Vec<u8> {
    sequence(&[oid(hash), tlv(0x05, &[])])
}

fn oaep(hash: &[u8], mask_hash: &[u8]) -> Vec<u8> {
    sequence(&[
        oid(OID_RSAES_OAEP),
        sequence(&[
            tlv(0xa0, &hash_algorithm(hash)),
            tlv(0xa1, &sequence(&[oid(OID_MGF1), hash_algorithm(mask_hash)])),
        ]),
    ])
}

/// A KMS-shaped envelope, one field per way it can be wrong.
struct Envelope {
    content_type: &'static [u8],
    version: u8,
    recipients: usize,
    key_transport: Vec<u8>,
    encrypted_key: Vec<u8>,
    content_cipher: &'static [u8],
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    /// The encrypted content as constructed segments of 16 bytes.
    segmented: bool,
}

impl Envelope {
    fn sealed(recipient: &RecipientKey, plaintext: &[u8]) -> Self {
        let public_key = OaepPublicEncryptingKey::new(
            PublicEncryptingKey::from_der(recipient.public_key_der()).expect("public key"),
        )
        .expect("OAEP key");
        let mut encrypted_key = vec![0u8; public_key.ciphertext_size()];
        let encrypted_key = public_key
            .encrypt(
                &OAEP_SHA256_MGF1SHA256,
                &CONTENT_KEY,
                &mut encrypted_key,
                None,
            )
            .expect("wrap")
            .to_vec();
        let mut ciphertext = plaintext.to_vec();
        PaddedBlockEncryptingKey::cbc_pkcs7(
            UnboundCipherKey::new(&AES_256, &CONTENT_KEY).expect("AES key"),
        )
        .expect("CBC key")
        .less_safe_encrypt(&mut ciphertext, EncryptionContext::Iv128(IV.into()))
        .expect("encrypt");
        Self {
            content_type: OID_ENVELOPED_DATA,
            version: 2,
            recipients: 1,
            key_transport: oaep(OID_SHA256, OID_SHA256),
            encrypted_key,
            content_cipher: OID_AES_256_CBC,
            iv: IV.to_vec(),
            ciphertext,
            segmented: false,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let recipient = sequence(&[
            tlv(0x02, &[2]),
            tlv(0x80, &[0u8; 32]),
            self.key_transport.clone(),
            tlv(0x04, &self.encrypted_key),
        ]);
        let content = if self.segmented {
            let segments: Vec<Vec<u8>> = self
                .ciphertext
                .chunks(16)
                .map(|segment| tlv(0x04, segment))
                .collect();
            tlv(0xa0, &segments.concat())
        } else {
            tlv(0x80, &self.ciphertext)
        };
        sequence(&[
            oid(self.content_type),
            tlv(
                0xa0,
                &sequence(&[
                    tlv(0x02, &[self.version]),
                    tlv(0x31, &vec![recipient; self.recipients].concat()),
                    sequence(&[
                        oid(OID_DATA),
                        sequence(&[oid(self.content_cipher), tlv(0x04, &self.iv)]),
                        content,
                    ]),
                ]),
            ),
        ])
    }
}

#[test]
fn an_openssl_envelope_opens_to_its_secret() {
    let recipient = RecipientKey::from_pkcs8(OPENSSL_RECIPIENT_PKCS8).expect("PKCS#8 key");
    let secret = recipient.open(OPENSSL_ENVELOPE).expect("opens");
    assert_eq!(
        hex::encode(*secret),
        "a71f9862fe05326408acc4321736e784a3bc69c950982b29d9395f2608bb17a3"
    );
}

#[test]
fn an_envelope_opens_with_whole_or_segmented_content() {
    let recipient = RecipientKey::generate().expect("RSA key");
    for segmented in [false, true] {
        let envelope = Envelope {
            segmented,
            ..Envelope::sealed(&recipient, &SECRET)
        };
        assert_eq!(*recipient.open(&envelope.encode()).expect("opens"), SECRET);
    }
}

#[test]
fn a_kms_answer_that_fails_names_its_secret() {
    let recipient = RecipientKey::generate().expect("RSA key");
    let short = Envelope::sealed(&recipient, &[7; 16]).encode();
    let cases = [
        (
            "attester key: KMS Decrypt answered 400: AccessDeniedException",
            Err("KMS Decrypt answered 400: AccessDeniedException".to_string()),
        ),
        (
            "attester key: CiphertextForRecipient holds 16 bytes, want 32",
            Ok(short),
        ),
    ];
    for (want, answer) in cases {
        match recipient.open_answer("attester key", answer) {
            Ok(_) => panic!("{want}: opened"),
            Err(error) => assert_eq!(error, want),
        }
    }
    let answer = Ok(Envelope::sealed(&recipient, &SECRET).encode());
    assert_eq!(
        *recipient.open_answer("HPKE seed", answer).expect("opens"),
        SECRET
    );
}

#[test]
fn the_recipient_public_key_is_an_rsa_2048_subject_public_key_info() {
    let recipient = RecipientKey::generate().expect("RSA key");
    let public_key = PublicEncryptingKey::from_der(recipient.public_key_der()).expect("SPKI");
    assert_eq!(public_key.key_size_bits(), 2048);
}

#[test]
fn an_envelope_that_differs_from_the_kms_shape_is_refused() {
    let recipient = RecipientKey::generate().expect("RSA key");
    let other = RecipientKey::generate().expect("RSA key");
    let sealed = || Envelope::sealed(&recipient, &SECRET);
    let mut tampered_key = sealed();
    if let Some(byte) = tampered_key.encrypted_key.get_mut(9) {
        *byte ^= 1;
    }
    let mut tampered_padding = sealed();
    if let Some(byte) = tampered_padding.ciphertext.get_mut(31) {
        *byte ^= 1;
    }
    let cases: Vec<(&str, Vec<u8>, &RecipientKey)> = vec![
        ("unwrap the content key", tampered_key.encode(), &recipient),
        ("unwrap the content key", sealed().encode(), &other),
        ("padding", tampered_padding.encode(), &recipient),
        (
            "holds 31 bytes",
            Envelope::sealed(&recipient, &[7; 31]).encode(),
            &recipient,
        ),
        (
            "holds 33 bytes",
            Envelope::sealed(&recipient, &[7; 33]).encode(),
            &recipient,
        ),
        (
            "exceeds",
            [sealed().encode(), vec![0; MAX_KMS_CIPHERTEXT]].concat(),
            &recipient,
        ),
        (
            "trailing",
            [sealed().encode(), vec![0]].concat(),
            &recipient,
        ),
        (
            "truncated",
            sealed()
                .encode()
                .split_last()
                .map(|(_, rest)| rest.to_vec())
                .unwrap_or_default(),
            &recipient,
        ),
        (
            "not EnvelopedData",
            Envelope {
                content_type: OID_SIGNED_DATA,
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "version is not 2",
            Envelope {
                version: 0,
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "exactly one recipient",
            Envelope {
                recipients: 2,
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "algorithm is not",
            Envelope {
                key_transport: sequence(&[oid(OID_RSA_ENCRYPTION), tlv(0x05, &[])]),
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "OAEP hash is not SHA-256",
            Envelope {
                key_transport: oaep(OID_SHA1, OID_SHA256),
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "not MGF1 SHA-256",
            Envelope {
                key_transport: oaep(OID_SHA256, OID_SHA1),
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "algorithm is not",
            Envelope {
                content_cipher: OID_AES_128_CBC,
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
        (
            "IV is malformed",
            Envelope {
                iv: vec![0; 8],
                ..sealed()
            }
            .encode(),
            &recipient,
        ),
    ];
    for (want, envelope, key) in cases {
        match key.open(&envelope) {
            Ok(secret) => panic!("{want}: opened {}", hex::encode(*secret)),
            Err(e) => assert!(e.contains(want), "{want}: {e}"),
        }
    }
}

#[test]
fn malformed_ber_is_refused() {
    let recipient = RecipientKey::generate().expect("RSA key");
    let cases: [(&str, Vec<u8>); 6] = [
        ("too deep", [0x30, 0x80].repeat(14)),
        ("indefinite", vec![0x04, 0x80, 0x00, 0x00]),
        ("truncated", vec![0x30, 0x80, 0x05, 0x00]),
        ("high tag", vec![0x1f, 0x81, 0x00, 0x00]),
        (
            "length is malformed",
            vec![0x04, 0x83, 0x00, 0x00, 0x01, 0x00],
        ),
        ("truncated", vec![0x04, 0x02, 0x00]),
    ];
    for (want, envelope) in cases {
        match recipient.open(&envelope) {
            Ok(_) => panic!("{want}: opened"),
            Err(e) => assert!(e.contains(want), "{want}: {e}"),
        }
    }
}

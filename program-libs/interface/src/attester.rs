//! Canonical attestation digest and the attester's public key.

use core::mem::MaybeUninit;

use spr_hasher::{sha256::Sha256, Hasher, HasherError};
use wincode::{
    config::Config,
    io::{Reader, Writer},
    ReadError, ReadResult, SchemaRead, SchemaWrite, WriteResult,
};

/// Domain prefix for attestation digests.
pub const ATTESTER_DOMAIN: &[u8] = b"zolana/attester/v1";

/// secp256k1 public key (`x || y`, big-endian) whose signature every proof
/// instruction requires, rotated by a program upgrade. All zero is not a point
/// of the curve, so a build without an attester feature accepts no attestation.
/// Each deployment's prover has a feature that sets its key.
#[cfg(not(any(
    feature = "insecure-test-attester",
    feature = "devnet-attester",
    feature = "mainnet-attester"
)))]
pub const ATTESTER: [u8; 64] = [0u8; 64];

// A build names one attester. Feature unification must not pick for it.
#[cfg(any(
    all(feature = "insecure-test-attester", feature = "devnet-attester"),
    all(feature = "insecure-test-attester", feature = "mainnet-attester"),
    all(feature = "devnet-attester", feature = "mainnet-attester")
))]
compile_error!(
    "`insecure-test-attester`, `devnet-attester` and `mainnet-attester` each set the attester: enable one of them"
);

/// The key the mainnet prover signs with, read from its attested enclave under
/// the signed mainnet policy (`xtask tee-check`).
#[cfg(all(feature = "mainnet-attester", not(feature = "devnet-attester")))]
pub const ATTESTER: [u8; 64] = [
    0x0e, 0x01, 0xc5, 0x6f, 0x9f, 0x21, 0xba, 0xc1, 0x5c, 0x80, 0x59, 0x58, 0x49, 0x5a, 0xfa, 0xd0,
    0x69, 0x34, 0x28, 0x04, 0xff, 0x82, 0x48, 0x2f, 0x8d, 0x87, 0x8a, 0xce, 0x51, 0xd1, 0xc6, 0x1c,
    0xce, 0x56, 0x40, 0x2f, 0xbe, 0xf6, 0xc8, 0xb3, 0x6d, 0x2c, 0xa1, 0x5c, 0x02, 0xe9, 0x97, 0x9d,
    0xaa, 0x72, 0x5b, 0xd7, 0x4a, 0xef, 0x52, 0xca, 0xc0, 0xe2, 0x39, 0x4f, 0x2d, 0x1d, 0x1f, 0x7b,
];

/// The key the devnet prover signs with. Its secret key is released only to
/// that prover's attested enclave images, so every image signs as this key.
#[cfg(feature = "devnet-attester")]
pub const ATTESTER: [u8; 64] = [
    0xd6, 0x50, 0x43, 0x07, 0x9b, 0x46, 0x53, 0x3d, 0xfc, 0x9a, 0xa5, 0xd9, 0x0c, 0x31, 0x96, 0x87,
    0x04, 0x44, 0xe7, 0x19, 0xfa, 0x3a, 0xdc, 0x35, 0x07, 0x7e, 0x81, 0x07, 0x40, 0xc1, 0x02, 0x49,
    0x65, 0xa4, 0x3a, 0x09, 0x89, 0xf3, 0xe2, 0x4f, 0xad, 0x7d, 0x20, 0x38, 0x3c, 0x56, 0xeb, 0xe3,
    0x9e, 0x74, 0x61, 0xb9, 0xe0, 0x88, 0xfe, 0x6e, 0xe0, 0x82, 0xf0, 0x06, 0x5c, 0x86, 0x12, 0x4b,
];

/// `publicKey` of `test-vectors/attester.json`, the key the local prover signs
/// with. Its secret key is public: test builds only.
#[cfg(all(
    feature = "insecure-test-attester",
    not(any(feature = "devnet-attester", feature = "mainnet-attester"))
))]
pub const ATTESTER: [u8; 64] = [
    0x5f, 0xd4, 0x14, 0xe0, 0xbe, 0x14, 0x89, 0xe9, 0x8d, 0x4d, 0x0b, 0x0d, 0xb4, 0x05, 0xd3, 0xfb,
    0x1e, 0xdf, 0xcb, 0x65, 0xb7, 0x28, 0xa7, 0xfd, 0x69, 0xf1, 0x76, 0x38, 0xdd, 0xaf, 0x80, 0x30,
    0xe7, 0xa8, 0xcc, 0xd1, 0xdc, 0xf4, 0xc4, 0x0c, 0x91, 0xa1, 0x39, 0x9c, 0x0b, 0x58, 0x3a, 0x89,
    0x52, 0x1a, 0x1a, 0x9c, 0x69, 0xfe, 0x3f, 0xb5, 0xce, 0x24, 0xb0, 0x57, 0x69, 0x24, 0x12, 0x2a,
];

/// Starts the program's exported attester marker; the 64 key bytes follow.
pub const ATTESTER_MARKER_PREFIX: [u8; 16] = *b"spr-attester-v1\0";

/// The attester's signature over a proof and its statement, the last field of
/// a proof instruction's data. The tag names the signature scheme, so another
/// scheme is another variant and the proof and every field before it keep
/// their layout. Unknown tags are rejected at deserialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum ProofAttestation {
    /// A secp256k1 signature `r || s` over [`attester_digest`] and its
    /// recovery id: 65 bytes after the tag.
    Secp256k1 {
        signature: [u8; 64],
        recovery_id: u8,
    },
}

impl ProofAttestation {
    /// A secp256k1 attestation from its 65 bytes, `r || s || recovery_id`.
    pub const fn secp256k1(attestation: [u8; 65]) -> Self {
        let [signature @ .., recovery_id] = attestation;
        Self::Secp256k1 {
            signature,
            recovery_id,
        }
    }

    /// An attestation no key signed, used as a placeholder before the real
    /// one is attached and as a dummy in tests.
    pub const fn zeroed() -> Self {
        Self::secp256k1([0u8; 65])
    }
}

/// Read the attestation from the bytes that follow every other field of a
/// proof instruction. No bytes is `None`: instruction data of a prover that
/// signs none ends there, and the program decides whether to accept it. Any
/// bytes must be exactly one attestation.
pub(crate) fn trailing_attestation(rest: &[u8]) -> Result<Option<ProofAttestation>, ReadError> {
    if rest.is_empty() {
        return Ok(None);
    }
    wincode::deserialize_exact(rest).map(Some)
}

/// Wire adapter for the attestation of the owned instruction data: its bytes
/// when present and nothing when absent, the layout [`trailing_attestation`]
/// reads. A read takes an attestation whenever bytes remain, so a type that
/// embeds the instruction data puts it last.
pub(crate) struct TrailingAttestation;

unsafe impl<'de, C: Config> SchemaRead<'de, C> for TrailingAttestation {
    type Dst = Option<ProofAttestation>;

    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        // The reader has no byte left only where the data ends.
        let Ok(scheme) = reader.take_byte() else {
            dst.write(None);
            return Ok(());
        };
        // The derived read of `ProofAttestation`, its tag already taken.
        match scheme {
            0 => dst.write(Some(ProofAttestation::secp256k1(reader.take_array()?))),
            unknown => return Err(ReadError::InvalidTagEncoding(unknown.into())),
        };
        Ok(())
    }
}

unsafe impl<C: Config> SchemaWrite<C> for TrailingAttestation {
    type Src = Option<ProofAttestation>;

    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        match src {
            Some(attestation) => <ProofAttestation as SchemaWrite<C>>::size_of(attestation),
            None => Ok(0),
        }
    }

    fn write(writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        match src {
            Some(attestation) => <ProofAttestation as SchemaWrite<C>>::write(writer, attestation),
            None => Ok(()),
        }
    }
}

/// Half of the secp256k1 curve order `(n - 1) / 2`, big-endian, for low-s checks.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Groth16 proof points as a proof instruction carries them: the G1 points
/// (`a`, `c`, and the BSB22 pair) are compressed, `b` is the raw big-endian G2
/// point. `commitment` is the BSB22 commitment and its proof of knowledge on
/// the in-circuit EdDSA rails.
pub struct Groth16Proof<'a> {
    pub a: &'a [u8; 32],
    pub b: &'a [u8; 128],
    pub c: &'a [u8; 32],
    pub commitment: Option<(&'a [u8; 32], &'a [u8; 32])>,
}

/// Digest the prover signs: `SHA-256("zolana/attester/v1" || vk_delta_g2 ||
/// public_input_hash || a || b || c [|| commitment || commitment_pok])`.
pub fn attester_digest(
    vk_delta_g2: &[u8; 128],
    public_input_hash: &[u8; 32],
    proof: &Groth16Proof,
) -> Result<[u8; 32], HasherError> {
    let (commitment, commitment_pok): (&[u8], &[u8]) = match proof.commitment {
        Some((commitment, commitment_pok)) => (commitment, commitment_pok),
        None => (&[], &[]),
    };
    Sha256::hashv(&[
        ATTESTER_DOMAIN,
        vk_delta_g2,
        public_input_hash,
        proof.a,
        proof.b,
        proof.c,
        commitment,
        commitment_pok,
    ])
}

/// Reports whether the `s` half of an `r || s` signature is nonzero and at
/// most `(n - 1) / 2` (BIP-62 low-s), so a signature has no accepted twin.
pub fn is_low_s(signature: &[u8; 64]) -> bool {
    let (_, s) = signature.split_at(32);
    s != [0u8; 32] && s <= SECP256K1_HALF_ORDER.as_slice()
}

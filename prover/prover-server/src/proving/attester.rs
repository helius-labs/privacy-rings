//! The attester's signature over a verified proof and its statement, which the
//! shielded pool program checks next to the Groth16 proof.

use groth16_solana::groth16::negate_g1_be;
use k256::ecdsa::SigningKey;
use solana_bn254::compression::prelude::alt_bn128_g1_compress_be;
use spr_interface::attester::{attester_digest, Groth16Proof, ProofAttestation};
use zeroize::Zeroizing;
use zopro_spr::{proof_json, ProofResult};

use crate::Error;

/// gnark's binary public witness of one element: the public count, the
/// secret count and the vector length, each a big-endian `u32`, then the value.
const PUBLIC_WITNESS_HEADER: [u8; 12] = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];

/// The secp256k1 key whose public key the program build names as its attester.
pub struct AttesterKey(SigningKey);

impl AttesterKey {
    /// A big-endian scalar in `1..n`.
    pub fn from_bytes(secret: &Zeroizing<[u8; 32]>) -> Result<Self, String> {
        SigningKey::from_slice(secret.as_slice())
            .map(Self)
            .map_err(|_| "the attester key is not a secp256k1 scalar in 1..n".to_string())
    }

    /// `x || y`, big-endian, as `/proving-keys` reports it.
    pub fn public_key(&self) -> [u8; 64] {
        let point = self.0.verifying_key().to_sec1_point(false);
        let mut key = [0u8; 64];
        if let Some(coordinates) = point.as_bytes().get(1..) {
            key.copy_from_slice(coordinates);
        }
        key
    }
}

/// A proof zopro verified, in the encoding the program hashes: `a` negated and
/// compressed, `b` the raw G2 point, `c` compressed.
pub(crate) struct VerifiedProof {
    vk_delta_g2: [u8; 128],
    public_input_hash: [u8; 32],
    a: [u8; 32],
    b: [u8; 128],
    c: [u8; 32],
}

impl VerifiedProof {
    /// Only a result of `zopro_spr::Prover::prove`, which verifies the proof
    /// before it returns, reaches the signer.
    pub(crate) fn of(vk_delta_g2: &[u8; 128], result: &ProofResult) -> Result<Self, Error> {
        let public_input_hash = result
            .public_inputs
            .strip_prefix(PUBLIC_WITNESS_HEADER.as_slice())
            .and_then(|value| <[u8; 32]>::try_from(value).ok())
            .ok_or_else(|| invalid("has other than one public input"))?;
        // The program hashes a commitment into the digest; this signer does
        // not, so it refuses a proof that carries one.
        if result.proof_json.get("proofCommitment").is_some() {
            return Err(invalid("carries a commitment the attester does not sign"));
        }
        // The raw proof is `Ar || Krs || Bs`: the G1 points as `x || y`, the
        // G2 point as `x.c1 || x.c0 || y.c1 || y.c0`.
        let raw = proof_json::from_json(&result.proof_json)
            .map_err(|_| invalid("JSON"))?
            .to_raw();
        let ([ar, krs, bs @ ..], []) = raw.as_chunks::<64>() else {
            return Err(invalid("is not three points"));
        };
        Ok(Self {
            vk_delta_g2: *vk_delta_g2,
            public_input_hash,
            a: compress(&negate_g1_be(ar))?,
            b: <[u8; 128]>::try_from(bs.as_flattened())
                .map_err(|_| invalid("is not three points"))?,
            c: compress(krs)?,
        })
    }

    /// `SHA-256("zolana/attester/v1" || vk_delta_g2 || public_input_hash || a || b || c)`.
    fn digest(&self) -> Result<[u8; 32], Error> {
        attester_digest(
            &self.vk_delta_g2,
            &self.public_input_hash,
            &Groth16Proof {
                a: &self.a,
                b: &self.b,
                c: &self.c,
                commitment: None,
            },
        )
        .map_err(|_| Error::AttesterSigningFailed)
    }

    /// The signature over the digest, with a low `s` and a nonce that mixes
    /// fresh randomness into RFC 6979, so asking twice for one statement signs
    /// with two nonces.
    pub(crate) fn sign(self, key: &AttesterKey) -> Result<ProofAttestation, Error> {
        let digest = self.digest()?;
        let (signature, recovery_id) = key
            .0
            .sign_prehash_recoverable_with_rng(&mut getrandom::SysRng, &digest)
            .map_err(|_| Error::AttesterSigningFailed)?;
        Ok(ProofAttestation::Secp256k1 {
            signature: signature.to_bytes().into(),
            recovery_id: recovery_id.to_byte(),
        })
    }
}

fn invalid(what: &str) -> Error {
    Error::ProofVerificationFailed(format!("proof {what}"))
}

fn compress(point: &[u8; 64]) -> Result<[u8; 32], Error> {
    alt_bn128_g1_compress_be(point).map_err(|_| invalid("point does not compress"))
}

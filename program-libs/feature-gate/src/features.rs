use crate::CircuitFeature;

/// Default-ring transfers authorized by an Ed25519 signature in the proof.
pub const CONFIDENTIAL_EDDSA: &str = "confidential-eddsa";

pub const fn confidential_eddsa(proving_key_sha256s: &'static [[u8; 32]]) -> CircuitFeature {
    CircuitFeature {
        name: CONFIDENTIAL_EDDSA,
        enabled: cfg!(feature = "confidential-eddsa"),
        proving_key_sha256s,
    }
}

/// Proof instructions without the attester's signature, as clients built
/// before the attestation send them. A migration window only: while it is
/// enabled the attestation protects nothing, since any sender can leave it out.
pub const UNATTESTED_PROOFS: &str = "unattested-proofs";

/// Gates an instruction rule, not a circuit, so it names no proving keys.
pub const fn unattested_proofs() -> CircuitFeature {
    CircuitFeature {
        name: UNATTESTED_PROOFS,
        enabled: cfg!(feature = "unattested-proofs"),
        proving_key_sha256s: &[],
    }
}

/// The proofless `public_withdraw` instruction. It needs no prover and no
/// attester, so a build that enables it lets an owner leave the pool without
/// either.
pub const PUBLIC_WITHDRAW: &str = "public-withdraw";

/// Gates an instruction, not a circuit, so it names no proving keys.
pub const fn public_withdraw() -> CircuitFeature {
    CircuitFeature {
        name: PUBLIC_WITHDRAW,
        enabled: cfg!(feature = "public-withdraw"),
        proving_key_sha256s: &[],
    }
}

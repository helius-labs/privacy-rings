//! Hermetic reference test: proves `hw_wallet_tests::assert_derivation_flow`
//! matches `ShieldedKeypair::from_keypair` byte-for-byte without any USB device.

use hw_wallet_tests::{
    assert_derivation_deterministic, assert_derivation_flow, HardwareWallet, HwWalletError,
};
use spr_keypair::{ShieldedKeypair, SigningKey};
use zeroize::Zeroizing;

struct SoftwareReferenceWallet {
    signing_key: SigningKey,
}

impl HardwareWallet for SoftwareReferenceWallet {
    fn name(&self) -> &'static str {
        "Software reference Ed25519"
    }

    fn pubkey(&self) -> Result<[u8; 32], HwWalletError> {
        Ok(self.signing_key.pubkey().as_ed25519()?)
    }

    fn sign_offchain_message(&self, message: &[u8]) -> Result<Zeroizing<[u8; 64]>, HwWalletError> {
        // Software `SigningKey::sign_message` guards derivation messages;
        // `derivation_seed` performs the exact RFC 8032 signature over the
        // canonical derivation envelope.
        let expected = spr_keypair::derivation::ed25519_derivation_message(&self.pubkey()?);
        assert_eq!(message, expected.as_slice());
        let seed = self.signing_key.derivation_seed()?;
        let sig: [u8; 64] = seed
            .as_slice()
            .try_into()
            .expect("ed25519 signature is 64 bytes");
        Ok(Zeroizing::new(sig))
    }
}

#[test]
fn software_reference_matches_shielded_keypair() {
    let secret = [42u8; 32];
    let wallet = SoftwareReferenceWallet {
        signing_key: SigningKey::from_ed25519_bytes(&secret),
    };
    let expected = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&secret))
        .expect("software keypair");

    let derived = assert_derivation_flow(&wallet).expect("derivation flow");
    assert_eq!(
        derived.shielded_address,
        expected.shielded_address().unwrap()
    );
    assert_eq!(derived.owner_hash, expected.owner_hash().unwrap());
    assert_eq!(derived.viewing_pubkey, expected.viewing_pubkey());
    assert_eq!(
        derived.nullifier_pubkey,
        expected.nullifier_key.pubkey().unwrap()
    );

    let deterministic = assert_derivation_deterministic(&wallet).expect("deterministic derivation");
    assert_eq!(deterministic, derived);
}

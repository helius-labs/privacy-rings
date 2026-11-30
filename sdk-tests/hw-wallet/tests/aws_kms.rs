//! Live integration tests for AWS KMS Ed25519 keys (`ECC_NIST_EDWARDS25519`).
//!
//! Create a test key once (or reuse an existing Ed25519 KMS key):
//! ```bash
//! aws kms create-key --region us-east-1 --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY
//! ```
//! Then run:
//! ```bash
//! AWS_REGION=us-east-1 AWS_KMS_KEY_ID=<key-id-or-arn-or-alias> \
//!   cargo test -p hw-wallet-tests --features aws-kms --test aws_kms -- --ignored --nocapture
//! ```

use hw_wallet_tests::{
    assert_derivation_deterministic, assert_derivation_flow, kms::KmsWallet, HardwareWallet,
};
use spr_keypair::PublicKey;

fn connect_kms() -> KmsWallet {
    let key_id = std::env::var("AWS_KMS_KEY_ID").expect(
        "set AWS_KMS_KEY_ID to an ECC_NIST_EDWARDS25519 SIGN_VERIFY KMS key ID, ARN, or alias \
         (create one with: aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY)",
    );
    let wallet = KmsWallet::connect(key_id).expect("initialize AWS KMS client");
    let info = wallet
        .key_info()
        .expect("describe/fetch AWS KMS Ed25519 public key");
    println!(
        "[aws-kms] key_id={} | spec={:?} | usage={:?}",
        info.key_id, info.key_spec, info.key_usage
    );
    wallet
}

#[test]
#[ignore = "requires AWS credentials and AWS_KMS_KEY_ID pointing to an ECC_NIST_EDWARDS25519 key"]
fn kms_derives_viewing_and_nullifier_keys() {
    let wallet = connect_kms();
    let identity = assert_derivation_flow(&wallet).expect("AWS KMS derivation flow succeeded");
    println!("[aws-kms] solana_address: {}", identity.solana_address);
    println!(
        "[aws-kms] viewing_pubkey: {}",
        hex::encode(identity.viewing_pubkey.as_bytes())
    );
    println!("[aws-kms] shielded_addr:  {}", identity.shielded_address);
}

#[test]
#[ignore = "requires AWS credentials and AWS_KMS_KEY_ID pointing to an ECC_NIST_EDWARDS25519 key"]
fn kms_derivation_is_deterministic() {
    let wallet = connect_kms();
    let identity = assert_derivation_deterministic(&wallet)
        .expect("AWS KMS derivation is deterministic across repeated Sign calls");
    println!(
        "[aws-kms] deterministic viewing_pubkey: {}",
        hex::encode(identity.viewing_pubkey.as_bytes())
    );
}

#[test]
#[ignore = "requires AWS credentials and AWS_KMS_KEY_ID pointing to an ECC_NIST_EDWARDS25519 key"]
fn kms_signs_non_derivation_spend_hash() {
    let wallet = connect_kms();
    let pubkey = PublicKey::from_ed25519(&wallet.pubkey().expect("KMS pubkey"));
    let spend_hash = [0xab_u8; 32];
    let sig = wallet
        .sign_raw(&spend_hash)
        .expect("KMS signs 32-byte raw spend hash");
    assert!(
        pubkey.verify_message(&spend_hash, &sig),
        "AWS KMS signature did not verify over 32-byte raw spend hash"
    );
}

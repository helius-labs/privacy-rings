//! A TEE endpoint attests before any call, and the live tests prove through a
//! deployed enclave.

use std::time::Duration;

use spr_client::{
    prover::{
        indexed::ProofDataSource,
        known_proving_keys,
        tee::{PolicySigners, SignedTeePolicy, TeePolicy},
        verify_proof_statement, Delivery, ExpectedProvingKey, ProveRequest, ProverClient,
    },
    ClientError, Prover,
};
use spr_interface::{verifying_keys::CircuitId, N_PUBLIC_SLOTS};
use spr_prover_tee::NitroFixture;
use zeroize::Zeroizing;

const TRANSFER: &str =
    include_str!("../../../prover/server/prover/request/testdata/transfer-2x2.json");
const TRANSFER_KEY: &str = "transfer_confidential_2_2.key";

#[test]
fn a_tee_endpoint_requires_attestation_and_prover_proof_data() {
    let prover = ProverClient::new("https://prover.example".into())
        .with_fixed_tee(NitroFixture::default().policy().clone());
    assert_eq!(
        (prover.has_tee(), prover.proof_data_source()),
        (true, ProofDataSource::Prover)
    );
}

struct TransferFixture;

impl ProveRequest for TransferFixture {
    fn body(&self) -> Result<Zeroizing<String>, ClientError> {
        Ok(Zeroizing::new(TRANSFER.to_owned()))
    }

    fn proving_key(&self) -> Result<ExpectedProvingKey, ClientError> {
        let (name, sha256) = known_proving_keys()
            .find(|(name, _)| *name == TRANSFER_KEY)
            .ok_or_else(|| ClientError::Prover("the fixture's proving key is not pinned".into()))?;
        Ok(ExpectedProvingKey {
            name: name.into(),
            sha256,
        })
    }

    fn delivery(&self) -> Delivery {
        Delivery::InResponse
    }
}

/// No chain access or wallet data: this asks the release-pinned enclave to prove
/// the committed synthetic witness and checks the proof against the on-chain VK.
#[test]
#[ignore = "contacts the default devnet TEE and generates one synthetic transfer proof"]
fn the_default_deployment_attests_and_verifies_an_encrypted_fixture_proof() {
    assert_encrypted_fixture_proof(
        "ZOLANA_DEVNET_PROVER_URL",
        "ZOLANA_DEVNET_PROVER_TEE_POLICY",
    );
}

#[test]
#[ignore = "contacts the mainnet TEE and generates one synthetic transfer proof"]
fn the_mainnet_deployment_attests_and_verifies_an_encrypted_fixture_proof() {
    assert_encrypted_fixture_proof(
        "ZOLANA_MAINNET_PROVER_URL",
        "ZOLANA_MAINNET_PROVER_TEE_POLICY",
    );
}

/// Through any gateway, under the network's signed policy.
#[test]
#[ignore = "contacts a live TEE prover and generates one synthetic transfer proof"]
fn a_signed_policy_attests_and_verifies_an_encrypted_fixture_proof() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("supply {name}"));
    let keys = env("ZOLANA_TEE_POLICY_SIGNERS")
        .split(',')
        .map(|key| hex::decode(key).unwrap().try_into().unwrap())
        .collect();
    let signers = PolicySigners::new(
        env("ZOLANA_TEE_POLICY_NETWORK"),
        keys,
        env("ZOLANA_TEE_POLICY_THRESHOLD").parse().unwrap(),
    )
    .unwrap();
    let policy = SignedTeePolicy::new(env("ZOLANA_TEE_POLICY_URL"), signers).unwrap();
    assert_proves(ProverClient::new(env("ZOLANA_TEE_PROVER_URL")).with_tee(policy));
}

fn assert_encrypted_fixture_proof(url_env: &str, policy_env: &str) {
    let url = std::env::var(url_env).expect("supply the live prover URL");
    let policy_path = std::env::var(policy_env).expect("supply the reviewed policy file");
    let policy = TeePolicy::from_file_json(&std::fs::read_to_string(policy_path).unwrap()).unwrap();
    assert_proves(ProverClient::new(url).with_fixed_tee(policy));
}

fn assert_proves(prover: ProverClient) {
    let prover = prover.with_proof_timeout(Duration::from_secs(180));
    assert!(prover.has_tee());
    let attested = prover
        .attest()
        .expect("attest using the bundled release policy");
    println!("attested default deployment: {attested}");

    let proof = prover
        .prove(&TransferFixture)
        .expect("encrypted proof request using the attested session");
    let fixture: serde_json::Value = serde_json::from_str(TRANSFER).unwrap();
    let public_input_hash: [u8; 32] = hex::decode(
        fixture["publicInputHash"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let verifying_key = CircuitId::ConfidentialSigner(2, 2, N_PUBLIC_SLOTS as u8)
        .verifying_key()
        .unwrap();
    verify_proof_statement(&proof, public_input_hash, verifying_key)
        .expect("the enclave's proof must verify against the committed on-chain key");
    println!("encrypted transfer proof verified against the committed 2x2 verifying key");
}

//! Shared proof-backed environment and tree inspection helpers for
//! shielded-pool `transact` tests.

use solana_account::Account;
use solana_pubkey::Pubkey;
use spr_program_test::SprProgramTest;
use spr_test_utils::prover::spawn_workspace_prover;
use spr_tree::TreeAccount;

pub use super::fixtures::Pool;

/// Whether the program binary these tests load accepts proof instructions
/// without an attestation, read from its `unattested-proofs` marker.
/// `SHIELDED_POOL_PROGRAM_PATH` selects the binary, as for the pool itself.
pub fn accepts_unattested_proofs() -> bool {
    let path = std::env::var("SHIELDED_POOL_PROGRAM_PATH").map_or_else(
        |_| spr_program_test::workspace_path("target/deploy/shielded_pool_program.so"),
        std::path::PathBuf::from,
    );
    let binary = std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "read {} (run just build-test-programs): {error}",
            path.display()
        )
    });
    feature_gate::find_features(&binary)
        .expect("feature markers parse")
        .into_iter()
        .find(|feature| feature.name == feature_gate::features::UNATTESTED_PROOFS)
        .expect("the program exports its unattested-proofs marker")
        .enabled
}

/// Start the workspace prover and return an initialized pool backend.
pub fn proof_env() -> Pool {
    spawn_workspace_prover(spr_client::IndexerRequirement::Optional);
    Pool::initialized()
}

/// Read the on-chain roots used by a `transact` input.
pub fn tree_roots(rpc: &SprProgramTest, tree: &Pubkey, utxo_index: u16) -> ([u8; 32], [u8; 32]) {
    let mut data = rpc.account_data(tree).expect("tree account");
    let account = TreeAccount::from_bytes(&mut data, tree.to_bytes()).expect("load tree");
    (
        account.get_utxo_tree_root(utxo_index).expect("utxo root"),
        account.get_nullifier_tree_root(0).expect("nullifier root"),
    )
}

/// Read the latest on-chain UTXO root, its current dense history index, and the
/// current nullifier root used by a `transact` input.
pub fn current_tree_roots(rpc: &SprProgramTest, tree: &Pubkey) -> (u16, [u8; 32], [u8; 32]) {
    let mut data = rpc.account_data(tree).expect("tree account");
    let mut account = TreeAccount::from_bytes(&mut data, tree.to_bytes()).expect("load tree");
    let utxo_index = account.utxo_tree().current_root_index();
    (
        utxo_index,
        account.get_utxo_tree_root(utxo_index).expect("utxo root"),
        account.get_nullifier_tree_root(0).expect("nullifier root"),
    )
}

/// Read the two counters advanced by a successful `transact`.
pub fn tree_progress(rpc: &SprProgramTest, tree: &Pubkey) -> (u64, u64) {
    let mut data = rpc.account_data(tree).expect("tree account");
    let mut account = TreeAccount::from_bytes(&mut data, tree.to_bytes()).expect("load tree");
    (
        account.utxo_tree().next_index(),
        account.nullifier_tree().queue_next_index,
    )
}

/// Write caller-constructed ring-config bytes at an arbitrary address.
///
/// Callers retain control over the payload and owner so malformed-account
/// tests keep their defect visible at the call site.
pub fn write_ring_config_account(
    rpc: &mut SprProgramTest,
    address: Pubkey,
    owner: Pubkey,
    data: Vec<u8>,
) {
    rpc.svm
        .set_account(
            address,
            Account {
                lamports: 1_000_000_000,
                data,
                owner,
                executable: false,
                rent_epoch: 0,
            },
        )
        .expect("write fabricated ring config");
}

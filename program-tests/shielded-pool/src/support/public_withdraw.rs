//! `public_withdraw` fixtures: a deposited default-ring UTXO, local mirrors of
//! the trees it is proven against, and the inputs that spend it.

use num_bigint::BigUint;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::ComputeBudgetConfig;
use spr_hasher::Poseidon;
use spr_interface::{
    error::ShieldedPoolError,
    instruction::{
        deposit_blinding, NullifierNonInclusionProof, PublicWithdrawInputs, PublicWithdrawUtxo,
        UtxoInclusionProof,
    },
    state::STATE_HEIGHT,
};
use spr_keypair::{NullifierKey, ShieldedKeypair, ShieldedKeypairTrait};
use spr_merkle_tree::{indexed::IndexedMerkleTree, MerkleTree};
use spr_program::instruction::{PublicWithdraw, PublicWithdrawSettlement};
use spr_program_test::{IndexedTransaction, ProgramTestError, Rejection, SprProgramTest};
use spr_test_utils::transact::nullifier_tree;
use spr_tree::TreeAccount;

use super::{fixtures::Pool, transact::current_tree_roots};

/// Local mirrors of one pool tree's UTXO tree and nullifier tree. A test
/// appends every leaf it puts on chain so the mirrors produce valid paths.
pub struct Trees {
    pub state: MerkleTree<Poseidon>,
    pub nullifier: IndexedMerkleTree<Poseidon, usize>,
}

impl Trees {
    pub fn new() -> Self {
        Self {
            state: MerkleTree::new(STATE_HEIGHT, 0),
            nullifier: nullifier_tree().expect("nullifier tree"),
        }
    }

    /// Append `utxo_hash` and return the leaf index it took.
    pub fn append_utxo(&mut self, utxo_hash: &[u8; 32]) -> u32 {
        let leaf_index = u32::try_from(self.state.rightmost_index).expect("leaf index");
        self.state.append(utxo_hash).expect("append state leaf");
        leaf_index
    }
}

impl Default for Trees {
    fn default() -> Self {
        Self::new()
    }
}

/// The 31-byte nullifier secret as the 32-byte big-endian value the
/// instruction carries.
pub fn nullifier_secret(key: &NullifierKey) -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[1..].copy_from_slice(&*key.secret());
    secret
}

/// One UTXO in the pool tree and everything its owner reveals to withdraw it.
pub struct Deposited {
    pub owner: Keypair,
    pub tree_id: u16,
    pub leaf_index: u32,
    pub amount: u64,
    pub blinding: [u8; 32],
    pub nullifier_secret: [u8; 32],
    pub nullifier: [u8; 32],
}

impl Deposited {
    /// Record a `deposit` output that `owner`'s wallet key owns: mirror its
    /// leaf and derive the blinding and nullifier the withdrawal reveals.
    pub fn record(
        rpc: &SprProgramTest,
        tree: &Pubkey,
        owner: Keypair,
        amount: u64,
        utxo_hash: [u8; 32],
        trees: &mut Trees,
    ) -> Self {
        let leaf_index = trees.append_utxo(&utxo_hash);
        let blinding = deposit_blinding(&tree.to_bytes(), u64::from(leaf_index)).expect("blinding");
        let nullifier_key = ShieldedKeypair::from_keypair(&owner)
            .expect("shielded keypair")
            .nullifier_key();
        let nullifier = nullifier_key
            .nullifier(&utxo_hash, &blinding)
            .expect("nullifier");
        Self {
            owner,
            tree_id: tree_id(rpc, tree),
            leaf_index,
            amount,
            blinding,
            nullifier_secret: nullifier_secret(&nullifier_key),
            nullifier,
        }
    }

    /// Deposit `amount` lamports to a fresh funded owner.
    pub fn sol(pool: &mut Pool, amount: u64, trees: &mut Trees) -> Self {
        let owner = pool.funded_signer(5_000_000_000);
        let address = ShieldedKeypair::from_keypair(&owner)
            .expect("shielded keypair")
            .shielded_address()
            .expect("shielded address");
        let data = SprProgramTest::wallet_sol_shield_data(amount, &address).expect("shield data");
        let event = pool
            .rpc
            .deposit(&pool.tree, &owner, &data)
            .expect("deposit SOL");
        Self::record(&pool.rpc, &pool.tree, owner, amount, event.utxo_hash, trees)
    }

    /// The inputs that withdraw this UTXO against the tree's current roots.
    pub fn inputs(
        &self,
        rpc: &SprProgramTest,
        tree: &Pubkey,
        trees: &Trees,
    ) -> PublicWithdrawInputs {
        let (utxo_tree_root_index, utxo_root, nullifier_root) = current_tree_roots(rpc, tree);
        assert_eq!(trees.state.root(), utxo_root);
        assert_eq!(trees.nullifier.root(), nullifier_root);

        let utxo_proof = trees
            .state
            .get_proof_of_leaf(self.leaf_index as usize, true)
            .expect("state proof");
        let non_inclusion = trees
            .nullifier
            .get_non_inclusion_proof(&BigUint::from_bytes_be(&self.nullifier))
            .expect("non-inclusion proof");

        PublicWithdrawInputs {
            utxo: PublicWithdrawUtxo {
                amount: self.amount,
                data_hash: [0u8; 32],
                blinding: self.blinding,
                nullifier_secret: self.nullifier_secret,
            },
            utxo_inclusion: UtxoInclusionProof {
                leaf_index: self.leaf_index,
                root_index: utxo_tree_root_index,
                path: path(&utxo_proof),
            },
            nullifier_non_inclusion: NullifierNonInclusionProof {
                low_value: non_inclusion.leaf_lower_range_value,
                next_value: non_inclusion.leaf_higher_range_value,
                low_leaf_index: non_inclusion.leaf_index as u64,
                root_index: latest_nullifier_root_index(rpc, tree),
                low_path: path(&non_inclusion.merkle_proof),
            },
        }
    }

    /// The withdrawal of this UTXO, paid by `payer`, against the pool's
    /// current roots.
    pub fn withdraw(
        &self,
        pool: &Pool,
        trees: &Trees,
        payer: &Keypair,
        settlement: PublicWithdrawSettlement,
    ) -> PublicWithdraw {
        PublicWithdraw {
            payer: payer.pubkey(),
            owner: self.owner.pubkey(),
            tree: pool.tree,
            nullifier: self.nullifier,
            settlement,
            inputs: self.inputs(&pool.rpc, &pool.tree, trees),
        }
    }
}

/// Copy a sibling path into the fixed-size array the instruction carries.
pub fn path<const N: usize>(siblings: &[[u8; 32]]) -> [[u8; 32]; N] {
    siblings.try_into().expect("path length")
}

fn tree_id(rpc: &SprProgramTest, tree: &Pubkey) -> u16 {
    let mut data = rpc.account_data(tree).expect("tree data");
    let account = TreeAccount::from_bytes(&mut data, tree.to_bytes()).expect("load tree");
    account.tree_id()
}

/// History index of the nullifier root written last.
fn latest_nullifier_root_index(rpc: &SprProgramTest, tree: &Pubkey) -> u16 {
    let mut data = rpc.account_data(tree).expect("tree data");
    let mut account = TreeAccount::from_bytes(&mut data, tree.to_bytes()).expect("load tree");
    let history = &account.nullifier_tree().root_history;
    let capacity = history.roots.len() as u64;
    u16::try_from((history.current_index + capacity - 1) % capacity).expect("root index")
}

/// Send `instruction` signed by `payer`, and by `owner` when it is another key.
pub fn send(
    rpc: &mut SprProgramTest,
    payer: &Keypair,
    owner: &Keypair,
    instruction: Instruction,
) -> Result<IndexedTransaction, ProgramTestError> {
    let mut signers: Vec<&dyn Signer> = vec![payer];
    if owner.pubkey() != payer.pubkey() {
        signers.push(owner);
    }
    rpc.create_and_send_transaction_with_budget(
        &[instruction],
        &payer.pubkey(),
        &signers,
        ComputeBudgetConfig::new(400_000),
    )
}

#[track_caller]
pub fn assert_rejected(
    result: Result<IndexedTransaction, ProgramTestError>,
    expected: ShieldedPoolError,
) {
    Rejection::pool(expected).assert_litesvm(result.expect_err("expected public_withdraw failure"));
}

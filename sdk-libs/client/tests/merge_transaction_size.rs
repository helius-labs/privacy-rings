#[path = "common/input.rs"]
mod input_fixture;
#[path = "test_indexer.rs"]
mod test_indexer;

use input_fixture::wallet_utxo;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_message::v1::MAX_TRANSACTION_SIZE;
use solana_pubkey::Pubkey;
use spr_client::{
    prover::MergeCacheTarget, transaction_size, ComputeBudgetConfig, InstructionProof, MergeProver,
    Rpc, TransactionSize,
};
use spr_instruction::instruction::{CacheWriteAccounts, CreateCache, MergeRing, MergeTransact};
use spr_interface::instruction::instruction_data::{merge_transact::MergeProof, CreateCacheData};
use spr_keypair::{random_blinding, ShieldedKeypair, SigningKey};
use spr_transaction::{
    instructions::merge::{
        merge_circuit_width, MergeTransaction, MAX_MERGE_INPUTS, MAX_PLAIN_MERGE_INPUTS,
        MAX_RING_MERGE_INPUTS, MERGE_DEFAULT_INPUT_COUNT,
    },
    Data, Mint, Utxo,
};
use test_indexer::TestIndexer;

const TREE_ID: u16 = 0;

fn ring_program() -> Address {
    Address::new_from_array([9u8; 32])
}

fn output_ring_data_hash() -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[31] = 0xd2;
    hash
}

struct BuiltMerge {
    instruction: Instruction,
    circuit_slots: usize,
    compact_slots: usize,
    sent_nullifiers: usize,
}

impl BuiltMerge {
    fn size(&self) -> TransactionSize {
        let payer = self
            .instruction
            .accounts
            .iter()
            .find(|account| account.is_signer)
            .expect("fee payer")
            .pubkey;
        transaction_size(
            &payer,
            std::slice::from_ref(&self.instruction),
            ComputeBudgetConfig::new(1_400_000),
        )
        .expect("measure merge transaction")
    }
}

fn build_merge(real_inputs: usize, ring: Option<Address>) -> BuiltMerge {
    build_merge_into(real_inputs, ring, None)
}

/// `cache` is the cache a plain merge writes its output into, created by the
/// merge's payer.
fn build_merge_into(
    real_inputs: usize,
    ring: Option<Address>,
    cache: Option<&CreateCache>,
) -> BuiltMerge {
    let sender = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[7u8; 32]))
        .expect("ed25519 sender keypair");
    let owner = sender.signing_pubkey();
    let nullifier_pk = sender.nullifier_key.pubkey().expect("nullifier pk");
    let mut indexer = TestIndexer::new();
    let inputs = (0..real_inputs)
        .map(|index| {
            let ring_data_hash = ring.map(|_| {
                let mut hash = [0u8; 32];
                hash[31] = u8::try_from(index + 1).expect("merge input count fits u8");
                hash
            });
            let utxo = Utxo {
                owner,
                asset: Mint::SOL,
                amount: 100,
                blinding: random_blinding(),
                ring_program_id: ring,
                data: Data::default(),
            };
            let utxo_hash = utxo
                .hash(
                    &nullifier_pk,
                    &[0u8; 32],
                    &ring_data_hash.unwrap_or_default(),
                    TREE_ID,
                )
                .expect("utxo hash");
            let leaf_index = indexer.add_utxo(utxo_hash);
            wallet_utxo(
                utxo,
                &sender.nullifier_key,
                TREE_ID,
                leaf_index,
                None,
                ring_data_hash,
            )
        })
        .collect();
    let merge = match ring {
        Some(ring) => MergeTransaction::new_with_ring(inputs, ring, Some(output_ring_data_hash())),
        None => MergeTransaction::new(inputs),
    }
    .expect("build merge");
    let prepared = merge.encrypt(&sender).expect("encrypt merge");
    let circuit_slots = prepared.input_utxos.len();
    let compact_slots = prepared
        .input_utxos
        .iter()
        .filter(|input| input.is_compact())
        .count();
    let commitments = prepared.input_utxo_hashes().expect("input commitments");
    let proofs = indexer
        .get_input_merkle_proofs(&commitments, None)
        .expect("merkle proofs");
    let dummy_nullifier_proofs = prepared
        .dummy_nullifiers()
        .into_iter()
        .map(|nullifier| indexer.dummy_nullifier_proof(nullifier))
        .collect();
    let result = MergeProver {
        transaction: prepared,
        nullifier_key: sender.nullifier_key.clone(),
        proofs,
        dummy_nullifier_proofs,
        cache: cache.map(|create| MergeCacheTarget {
            address: create.cache(),
            slot: 0,
        }),
    }
    .build()
    .expect("build merge witness");
    let tree = spr_interface::pda::tree(TREE_ID);
    let payer = cache.map_or_else(Pubkey::new_unique, |create| create.payer);
    let (instruction, sent_nullifiers) = match ring {
        Some(ring) => {
            let data =
                result.ring_instruction_data(InstructionProof::placeholder(MergeProof::zeroed()));
            let sent_nullifiers = data.merge.nullifiers.len();
            let instruction = MergeRing {
                input_tree: tree,
                output_tree: tree,
                ring_program_id: ring,
                payer,
                output_ring_data_hash: data.output_ring_data_hash,
                data: data.merge,
                cache: None,
            }
            .instruction();
            (instruction, sent_nullifiers)
        }
        None => {
            let data = result.instruction_data(InstructionProof::placeholder(MergeProof::zeroed()));
            let sent_nullifiers = data.nullifiers.len();
            let instruction = MergeTransact {
                input_tree: tree,
                output_tree: tree,
                payer,
                user_record: Pubkey::new_unique(),
                data,
                cache: cache.map(|create| CacheWriteAccounts {
                    cache: create.cache(),
                    writer: create.payer,
                }),
            }
            .instruction();
            (instruction, sent_nullifiers)
        }
    };
    BuiltMerge {
        instruction,
        circuit_slots,
        compact_slots,
        sent_nullifiers,
    }
}

fn assert_compact(merge: &BuiltMerge, real_inputs: usize) {
    let width = merge_circuit_width(real_inputs).expect("supported merge width");
    assert_eq!(
        (
            merge.circuit_slots,
            merge.compact_slots,
            merge.sent_nullifiers
        ),
        (width, width - real_inputs, real_inputs,),
        "{real_inputs} real inputs"
    );
}

#[test]
fn wide_ring_merges_pad_with_compact_slots_and_fit_a_v1_transaction() {
    // A ring merge carries no attestation: 51 real inputs fit in 4,096 bytes
    // (1 compact padding slot on the 52-wide circuit).
    for real_inputs in MERGE_DEFAULT_INPUT_COUNT + 1..=MAX_RING_MERGE_INPUTS {
        let merge = build_merge(real_inputs, Some(ring_program()));
        assert_compact(&merge, real_inputs);
        let size = merge.size();
        assert!(
            size.fits() && size.bytes <= MAX_TRANSACTION_SIZE,
            "ring merge of {real_inputs} real inputs is {size:?}"
        );
    }
}

#[test]
fn a_ring_merge_above_its_cap_misses_the_byte_ceiling() {
    let merge = build_merge(MAX_RING_MERGE_INPUTS + 1, Some(ring_program()));
    assert_compact(&merge, MAX_RING_MERGE_INPUTS + 1);
    assert!(merge.size().bytes > MAX_TRANSACTION_SIZE);
}

#[test]
fn a_plain_merge_at_its_cap_fits_and_a_full_one_misses_the_byte_ceiling() {
    let fits = build_merge(MAX_PLAIN_MERGE_INPUTS, None);
    assert_compact(&fits, MAX_PLAIN_MERGE_INPUTS);
    assert!(
        fits.size().fits(),
        "plain merge of {MAX_PLAIN_MERGE_INPUTS} inputs is {:?}",
        fits.size()
    );

    let full = build_merge(MAX_MERGE_INPUTS, None);
    assert_compact(&full, MAX_MERGE_INPUTS);
    assert!(full.size().bytes > MAX_TRANSACTION_SIZE);
}

/// The cache creation rides in the merge's transaction, as in the optimized
/// merge example, and costs the merge one more input.
#[test]
fn a_merge_sent_with_its_cache_creation_holds_one_input_fewer() {
    let payer = Pubkey::new_unique();
    let create = CreateCache {
        payer,
        data: CreateCacheData {
            write_authority: payer,
            nonce: 1,
            tree_id: TREE_ID,
            expires_at: i64::MAX,
        },
    };
    let size = |real_inputs| {
        let merge = build_merge_into(real_inputs, None, Some(&create));
        transaction_size(
            &payer,
            &[create.instruction(), merge.instruction],
            ComputeBudgetConfig::new(1_400_000),
        )
        .expect("measure merge transaction")
    };
    let fits = size(MAX_PLAIN_MERGE_INPUTS - 1);
    assert!(fits.fits(), "{fits:?}");
    assert!(!size(MAX_PLAIN_MERGE_INPUTS).fits());
}

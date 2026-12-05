use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use solana_address::Address;
use solana_signature::Signature;
use spr_client::{
    rpc::{
        GetEncryptedUtxosByTagsResponse, GetShieldedTransactionsByNullifiersResponse,
        GetShieldedTransactionsByTagsResponse, TransactionEvents,
    },
    ClientError, Context, EncryptedUtxoMatch, HistoryFilters, IndexerRpcConfig, OutputContext,
    OutputSlot, PaginationToken, Rpc, ShieldedTransaction, UtxoScan,
};
use spr_hasher::{Hasher, Poseidon};
use spr_keypair::{ShieldedKeypair, SigningKey, ViewingKey};
use spr_transaction::{
    decrypt,
    serialization::{
        confidential::{Confidential, ConfidentialEncode},
        proofless::{Proofless, ProoflessEncode},
    },
    verify_owned, AssetRegistry, Data, LocalShieldedKeys, Mint, OwnerCx, Utxo, UtxoSerialization,
};

const TREE: u16 = 2;
const CONTEXT: Context = Context {
    block_time: 1_700_000_000,
    slot: 400_000_000,
};

struct BenchIndexer {
    tagged_pages: Vec<Vec<ShieldedTransaction>>,
}

impl Rpc for BenchIndexer {
    fn get_shielded_transactions_by_tags(
        &self,
        _tags: Vec<[u8; 32]>,
        pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        if filters.slot.gt.is_some_and(|gt| gt >= CONTEXT.slot) {
            return Ok(GetShieldedTransactionsByTagsResponse {
                context: CONTEXT,
                output_tree_id: Some(TREE),
                data: Vec::new(),
                pagination_token: None,
            });
        }
        let page_idx = pagination_token.map_or(0, |t| t.slot() as usize);
        let txs = self.tagged_pages[page_idx].clone();
        let next = if page_idx + 1 < self.tagged_pages.len() {
            Some(PaginationToken::new((page_idx + 1) as u64, Signature::default()))
        } else {
            None
        };
        Ok(GetShieldedTransactionsByTagsResponse {
            context: CONTEXT,
            output_tree_id: Some(TREE),
            data: TransactionEvents::group(txs, |e| (e.slot, e.tx_signature)),
            pagination_token: next,
        })
    }

    fn get_encrypted_utxos_by_tags(
        &self,
        _tags: Vec<[u8; 32]>,
        _pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        _filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetEncryptedUtxosByTagsResponse, ClientError> {
        panic!("UtxoScan must not call get_encrypted_utxos_by_tags")
    }

    fn get_shielded_transactions_by_nullifiers(
        &self,
        _nullifiers: Vec<[u8; 32]>,
        _pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        _filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByNullifiersResponse, ClientError> {
        Ok(GetShieldedTransactionsByNullifiersResponse {
            context: CONTEXT,
            output_tree_id: Some(TREE),
            data: Vec::new(),
            pagination_token: None,
        })
    }
}

fn bench_op<T>(label: &str, iters: usize, mut f: impl FnMut() -> T) -> Duration {
    for _ in 0..10 {
        black_box(f());
    }
    let start = Instant::now();
    for _ in 0..iters {
        black_box(f());
    }
    let elapsed = start.elapsed();
    let ns_per = elapsed.as_nanos() as f64 / iters as f64;
    println!("  {label:<40} {:>9.1} ns/op ({iters} iters)", ns_per);
    elapsed
}

fn build_canary_chain(
    owner: &ShieldedKeypair,
    num_txs: usize,
) -> (Vec<ShieldedTransaction>, Vec<EncryptedUtxoMatch>) {
    let assets = AssetRegistry::default();
    let address = owner.shielded_address().unwrap();
    let owner_tag = address.signing_pubkey.confidential_view_tag().unwrap();
    let nullifier_pk = address.nullifier_pubkey;
    let viewing_pk = address.viewing_pubkey;
    let owner_cx = OwnerCx {
        owner: address.signing_pubkey,
        assets: &assets,
        ring_program_id: None,
        first_nullifier: None,
    };

    // Initial proofless deposit of 2 notes (so chain starts with 2 UTXOs, matching canary 2x2).
    let mut active_nullifiers = Vec::with_capacity(2);
    let mut utxo_matches = Vec::with_capacity(num_txs * 2 + 2);
    let mut leaf_index = 1u64;
    for init_i in 0..2u64 {
        let mut blinding = [0u8; 32];
        blinding[24..].copy_from_slice(&(init_i + 1).to_be_bytes());
        let utxo = Utxo {
            owner: address.signing_pubkey,
            asset: Mint::SOL,
            amount: 100_000,
            blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        let hash = utxo.hash(&nullifier_pk, &[0; 32], &[0; 32], TREE).unwrap();
        let nullifier = owner.nullifier(&hash, &blinding).unwrap();
        let msg = Proofless::encode(
            std::slice::from_ref(&utxo),
            &owner_cx,
            [0; 32],
            &ProoflessEncode {
                owner_hash: address.owner_hash().unwrap(),
                data_hash: None,
                ring_data_hash: None,
            },
        )
        .unwrap();
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0..8].copy_from_slice(&(init_i + 1).to_be_bytes());
        utxo_matches.push(EncryptedUtxoMatch {
            slot: 1 + init_i,
            tx_signature: Signature::from(sig_bytes),
            output_slot: OutputSlot {
                view_tag: viewing_pk.u(),
                output_context: OutputContext {
                    hash,
                    tree_id: TREE,
                    leaf_index,
                },
                payload: msg.data,
            },
            tx_viewing_pk: None,
            salt: None,
        });
        leaf_index += 1;
        active_nullifiers.push(nullifier);
    }

    let mut txs = Vec::with_capacity(num_txs);
    for i in 0..num_txs {
        let slot = 100 + i as u64;
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0..8].copy_from_slice(&slot.to_be_bytes());
        let sig = Signature::from(sig_bytes);

        let mut tx_key_seed = [0u8; 32];
        tx_key_seed[0..8].copy_from_slice(&slot.to_be_bytes());
        let tx_key = ViewingKey::from_bytes(&tx_key_seed);
        let tx_viewing_pk = tx_key.pubkey();
        let mut salt = [0u8; 16];
        salt[0..8].copy_from_slice(&slot.to_be_bytes());

        let mut slots = Vec::with_capacity(2);
        let mut next_nullifiers = Vec::with_capacity(2);
        for slot_idx in 0..2u32 {
            let mut blinding = [0u8; 32];
            blinding[20..28].copy_from_slice(&slot.to_be_bytes());
            blinding[28..32].copy_from_slice(&slot_idx.to_be_bytes());
            let utxo = Utxo {
                owner: address.signing_pubkey,
                asset: Mint::SOL,
                amount: 100_000,
                blinding,
                ring_program_id: None,
                data: Data::default(),
            };
            let hash = utxo.hash(&nullifier_pk, &[0; 32], &[0; 32], TREE).unwrap();
            let nullifier = owner.nullifier(&hash, &blinding).unwrap();
            let msg = Confidential::encode(
                std::slice::from_ref(&utxo),
                &owner_cx,
                [0; 32],
                &ConfidentialEncode {
                    tx: tx_key.clone(),
                    recipient_pubkey: viewing_pk,
                    salt,
                    slot_index: slot_idx,
                },
            )
            .unwrap();
            let out_slot = OutputSlot {
                view_tag: owner_tag,
                output_context: OutputContext {
                    hash,
                    tree_id: TREE,
                    leaf_index,
                },
                payload: msg.data,
            };
            utxo_matches.push(EncryptedUtxoMatch {
                slot,
                tx_signature: sig,
                output_slot: out_slot.clone(),
                tx_viewing_pk: Some(tx_viewing_pk),
                salt: Some(salt),
            });
            slots.push(out_slot);
            leaf_index += 1;
            next_nullifiers.push(nullifier);
        }

        txs.push(ShieldedTransaction {
            slot,
            tx_signature: sig,
            event_index: Some(0),
            tx_viewing_pk: Some(tx_viewing_pk),
            salt: Some(salt),
            output_slots: slots,
            messages: Vec::new(),
            nullifiers: active_nullifiers,
            proofless: false,
            ring_config: None,
            ring_program_id: None,
        });
        active_nullifiers = next_nullifiers;
    }

    (txs, utxo_matches)
}

fn main() {
    let num_txs: usize = std::env::var("SYNC_PROFILE_TXS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);
    let num_outputs = num_txs * 2;
    let owner = ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[7; 32])).unwrap();
    let local_keys = LocalShieldedKeys::from_keypair(&owner).unwrap();
    let assets = AssetRegistry::default();
    let address = owner.shielded_address().unwrap();

    println!("=== Micro-benchmarks (single-core release) ===");
    let f1 = [1u8; 32];
    let f2 = [2u8; 32];
    let f3 = [3u8; 32];
    let f4 = [4u8; 32];
    let f5 = [5u8; 32];
    let f6 = [6u8; 32];
    let f7 = [7u8; 32];
    bench_op("Poseidon::hashv(1)", 2_000, || {
        Poseidon::hashv(black_box(&[&f1[..]])).unwrap()
    });
    bench_op("Poseidon::hashv(2)", 2_000, || {
        Poseidon::hashv(black_box(&[&f1[..], &f2[..]])).unwrap()
    });
    bench_op("Poseidon::hashv(3)", 2_000, || {
        Poseidon::hashv(black_box(&[&f1[..], &f2[..], &f3[..]])).unwrap()
    });
    bench_op("Poseidon::hashv(7)", 1_000, || {
        Poseidon::hashv(black_box(&[
            &f1[..], &f2[..], &f3[..], &f4[..], &f5[..], &f6[..], &f7[..],
        ]))
        .unwrap()
    });
    bench_op("ViewingKey::pubkey()", 2_000, || {
        owner.viewing_key.pubkey()
    });
    let peer = ViewingKey::from_bytes(&[9; 32]).pubkey();
    bench_op("ViewingKey::ecdh()", 2_000, || {
        owner.viewing_key.ecdh(black_box(&peer)).unwrap()
    });
    bench_op("ShieldedKeypair::shielded_address()", 1_000, || {
        owner.shielded_address().unwrap()
    });
    bench_op("LocalShieldedKeys::from_keypair()", 1_000, || {
        LocalShieldedKeys::from_keypair(black_box(&owner)).unwrap()
    });
    let sample_utxo = Utxo {
        owner: address.signing_pubkey,
        asset: Mint::SOL,
        amount: 100_000,
        blinding: [0; 32],
        ring_program_id: None,
        data: Data::default(),
    };
    bench_op("Utxo::hash()", 1_000, || {
        sample_utxo
            .hash(
                black_box(&address.nullifier_pubkey),
                &[0; 32],
                &[0; 32],
                TREE,
            )
            .unwrap()
    });
    bench_op("NullifierKey::nullifier()", 2_000, || {
        owner
            .nullifier_key
            .nullifier(black_box(&f1), black_box(&f2))
            .unwrap()
    });

    println!("\n=== Building {num_txs} txs ({num_outputs} outputs) canary chain ===");
    let build_start = Instant::now();
    let (txs, utxo_matches) = build_canary_chain(&owner, num_txs);
    println!(
        "  built in {:.2}s ({} txs, {} utxo matches)",
        build_start.elapsed().as_secs_f64(),
        txs.len(),
        utxo_matches.len()
    );

    // Phase-by-phase breakdown
    println!("\n=== Phase-by-phase CPU breakdown ({num_txs} txs / {num_outputs} outputs) ===");
    let t0 = Instant::now();
    let dec_kp = decrypt(&owner, &txs, &assets).unwrap();
    let dec_kp_dt = t0.elapsed();
    println!(
        "  decrypt(&ShieldedKeypair):               {:>8.2} ms ({:.1} µs/output)",
        dec_kp_dt.as_secs_f64() * 1000.0,
        dec_kp_dt.as_secs_f64() * 1e6 / num_outputs as f64
    );

    let t1 = Instant::now();
    let dec_local = decrypt(&local_keys, &txs, &assets).unwrap();
    let dec_local_dt = t1.elapsed();
    println!(
        "  decrypt(&LocalShieldedKeys):             {:>8.2} ms ({:.1} µs/output)",
        dec_local_dt.as_secs_f64() * 1000.0,
        dec_local_dt.as_secs_f64() * 1e6 / num_outputs as f64
    );
    assert_eq!(dec_kp.utxos.len(), dec_local.utxos.len());

    let t2 = Instant::now();
    let owned = verify_owned(&owner, &dec_kp).unwrap();
    let verify_dt = t2.elapsed();
    println!(
        "  verify_owned(&ShieldedKeypair):          {:>8.2} ms ({:.1} µs/output)",
        verify_dt.as_secs_f64() * 1000.0,
        verify_dt.as_secs_f64() * 1e6 / num_outputs as f64
    );

    let t3 = Instant::now();
    let spendable = owned.spendable();
    let spendable_dt = t3.elapsed();
    println!(
        "  owned.spendable():                       {:>8.2} ms (spendable={})",
        spendable_dt.as_secs_f64() * 1000.0,
        spendable.utxos().count()
    );

    let t3b = Instant::now();
    let spendable_fast = spr_transaction::verify_spendable(&owner, &dec_kp).unwrap();
    let verify_spendable_dt = t3b.elapsed();
    println!(
        "  verify_spendable(&ShieldedKeypair):      {:>8.2} ms ({:.1} µs/output, spendable={})",
        verify_spendable_dt.as_secs_f64() * 1000.0,
        verify_spendable_dt.as_secs_f64() * 1e6 / num_outputs as f64,
        spendable_fast.utxos().count()
    );
    assert_eq!(spendable.utxos().count(), spendable_fast.utxos().count());

    let t3c = Instant::now();
    let dec_spendable = spr_transaction::decrypt_spendable(&owner, &txs, &assets).unwrap();
    let dec_spendable_dt = t3c.elapsed();
    println!(
        "  decrypt_spendable(&ShieldedKeypair):     {:>8.2} ms ({:.1} µs/output, spendable={})",
        dec_spendable_dt.as_secs_f64() * 1000.0,
        dec_spendable_dt.as_secs_f64() * 1e6 / num_outputs as f64,
        dec_spendable.utxos().count()
    );
    assert_eq!(spendable.utxos().count(), dec_spendable.utxos().count());

    // End-to-end UtxoScan::fetch / fetch_spendable / resume (in-memory paged indexer, no network)
    let mut all_txs: Vec<ShieldedTransaction> = utxo_matches
        .into_iter()
        .filter_map(EncryptedUtxoMatch::into_proofless_transaction)
        .collect();
    all_txs.extend(txs.iter().cloned());
    let tagged_pages: Vec<Vec<ShieldedTransaction>> =
        all_txs.chunks(1_000).map(|c| c.to_vec()).collect();
    let indexer = BenchIndexer { tagged_pages };

    let t4 = Instant::now();
    let res = UtxoScan::new(&owner, &assets).fetch(&indexer).unwrap();
    let scan_dt = t4.elapsed();
    println!(
        "  UtxoScan::fetch (in-memory):             {:>8.2} ms (spendable={}, history={})",
        scan_dt.as_secs_f64() * 1000.0,
        res.spendable.utxos().count(),
        res.history.utxos.len()
    );

    let t5 = Instant::now();
    let fast = UtxoScan::new(&owner, &assets)
        .fetch_spendable(&indexer)
        .unwrap();
    let fast_dt = t5.elapsed();
    println!(
        "  UtxoScan::fetch_spendable (in-memory):   {:>8.2} ms (spendable={})",
        fast_dt.as_secs_f64() * 1000.0,
        fast.spendable.utxos().count()
    );
    assert_eq!(res.spendable.utxos().count(), fast.spendable.utxos().count());

    let t6 = Instant::now();
    let resumed = UtxoScan::new(&owner, &assets)
        .resume(&fast.checkpoint, &indexer)
        .unwrap();
    let resume_dt = t6.elapsed();
    println!(
        "  UtxoScan::resume (warm checkpoint):      {:>8.3} ms (spendable={})",
        resume_dt.as_secs_f64() * 1000.0,
        resumed.spendable.utxos().count()
    );
    assert_eq!(
        resumed.spendable.utxos().count(),
        fast.spendable.utxos().count()
    );

    let scale_35k = 35_000.0 / num_txs as f64;
    println!(
        "  --> Extrapolated to 35,000 txs on this CPU: fetch={:.2}s, fetch_spendable={:.2}s, resume={:.3}ms",
        scan_dt.as_secs_f64() * scale_35k,
        fast_dt.as_secs_f64() * scale_35k,
        resume_dt.as_secs_f64() * 1000.0,
    );

    // JSON deserialization benchmark on 1 full 1,000-tx Photon page
    println!("\n=== JSON deserialization benchmark (1 page of 1,000 txs) ===");
    let api_txs: Vec<spr_api::ShieldedTransaction> = txs
        .iter()
        .take(1_000)
        .map(|tx| spr_api::ShieldedTransaction {
            slot: tx.slot,
            tx_signature: spr_api::SerializableSignature(tx.tx_signature),
            event_index: tx.event_index,
            tx_viewing_pk: tx
                .tx_viewing_pk
                .map(|pk| spr_api::Base64String(pk.as_bytes().to_vec())),
            salt: tx.salt.map(|s| spr_api::Base64String(s.to_vec())),
            output_slots: tx
                .output_slots
                .iter()
                .map(|slot| spr_api::RingsOutputSlot {
                    view_tag: spr_api::Hash(slot.view_tag),
                    output_context: spr_api::RingsOutputContext {
                        hash: spr_api::Hash(slot.output_context.hash),
                        tree: spr_api::SerializablePubkey(Address::new_from_array([1; 32])),
                        tree_id: slot.output_context.tree_id,
                        leaf_index: slot.output_context.leaf_index,
                    },
                    payload: spr_api::Base64String(slot.payload.clone()),
                })
                .collect(),
            messages: Vec::new(),
            nullifiers: tx.nullifiers.iter().copied().map(spr_api::Hash).collect(),
            proofless: tx.proofless,
            ring_config: None,
            ring_program_id: None,
        })
        .collect();
    let api_page = spr_api::GetShieldedTransactionsByTagsResponse {
        context: spr_api::Context {
            block_time: CONTEXT.block_time,
            slot: CONTEXT.slot,
        },
        output_tree_id: Some(TREE),
        data: spr_indexer_api::TransactionEvents::group(api_txs, |e| (e.slot, e.tx_signature)),
        pagination_token: None,
    };
    let json_bytes = serde_json::to_vec(&api_page).unwrap();
    println!(
        "  1 page JSON size: {:.2} MB (35 pages = {:.1} MB)",
        json_bytes.len() as f64 / (1024.0 * 1024.0),
        json_bytes.len() as f64 * 35.0 / (1024.0 * 1024.0)
    );
    let t_json2 = Instant::now();
    for _ in 0..10 {
        let _: spr_api::GetShieldedTransactionsByTagsResponse =
            black_box(serde_json::from_slice(&json_bytes).unwrap());
    }
    let dt_plain = t_json2.elapsed() / 10;
    println!(
        "  serde_json::from_slice:           {:>6.2} ms/page (35 pages = {:.2} s)",
        dt_plain.as_secs_f64() * 1000.0,
        dt_plain.as_secs_f64() * 35.0
    );
}

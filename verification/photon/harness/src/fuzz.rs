//! Seeded deterministic randomized stateful test generator (Phase 6).
//!
//! Generates reproducible execution histories exercising random block batches,
//! skipped slots, multi-tx slots, multi-event/multi-ring txs, failed txs,
//! retries, aborted DB transactions, paginated queries, checkpoint resumes,
//! nullifier lookups, encrypted UTXO queries, and `minContextSlot` gates.

use std::path::Path;

use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_indexer_api::{HistoryFilters, PaginationToken, SlotFilter};

use crate::db::BackendConfig;
use crate::runner::{NullifiersQueryInput, TagsQueryInput, TraceSession};
use crate::synth::{
    field_hash, proofless_payload, sig_bytes, tag_bytes, SynthBlock, SynthEvent, SynthEventKind,
    SynthInput, SynthMessage, SynthOutput, SynthRingReg, SynthTx,
};
use crate::trace::TraceWriter;

struct FuzzState {
    next_slot: u64,
    last_slot: u64,
    first_slot: Option<u64>,
    next_leaf_a: u64,
    next_leaf_b: u64,
    next_nul_seq_a: u64,
    next_nul_seq_b: u64,
    next_tx_id: u64,
    committed_blocks: Vec<SynthBlock>,
    committed_default_sigs: Vec<Signature>,
    used_nullifiers: Vec<[u8; 32]>,
    ring_a_registered: bool,
    checkpoints: Vec<u64>,
}

impl FuzzState {
    fn new(start_slot: u64) -> Self {
        Self {
            next_slot: start_slot,
            last_slot: start_slot.saturating_sub(1),
            first_slot: None,
            next_leaf_a: 0,
            next_leaf_b: 0,
            next_nul_seq_a: 1,
            next_nul_seq_b: 1,
            next_tx_id: 1,
            committed_blocks: Vec::new(),
            committed_default_sigs: Vec::new(),
            used_nullifiers: Vec::new(),
            ring_a_registered: false,
            checkpoints: Vec::new(),
        }
    }

    fn gen_block(
        &mut self,
        rng: &mut StdRng,
        tree_a: Pubkey,
        tree_b: Pubkey,
        ring_a: Pubkey,
        ring_b: Pubkey,
    ) -> SynthBlock {
        let skip: u64 = rng.gen_range(1..=5);
        let slot = self.next_slot + skip;
        let parent_slot = self.last_slot;
        self.next_slot = slot;
        self.last_slot = slot;

        let tx_count: usize = rng.gen_range(0..=4);
        let mut txs = Vec::with_capacity(tx_count);

        for _ in 0..tx_count {
            let id = self.next_tx_id;
            self.next_tx_id += 1;
            // Randomize first signature byte so execution order != signature byte order
            let sig = sig_bytes(rng.gen_range(0x01..=0xFE), id);
            let failed = rng.gen_ratio(1, 6);

            let mut ring_regs = Vec::new();
            if !failed && !self.ring_a_registered && rng.gen_ratio(1, 4) {
                ring_regs.push(SynthRingReg {
                    ring_program: ring_a,
                    authority: Pubkey::new_from_array([0xAA; 32]),
                });
                self.ring_a_registered = true;
            }

            let ev_count: usize = rng.gen_range(0..=3);
            let mut events = Vec::with_capacity(ev_count);
            let mut all_default_ring = true;

            for ev_idx in 0..ev_count {
                let ev_id = u64::try_from(ev_idx).unwrap();
                let use_tree_a = rng.gen_bool(0.7);
                let out_tree = if use_tree_a { tree_a } else { tree_b };
                let out_count: usize = rng.gen_range(1..=3);
                let first_leaf = if !failed {
                    if use_tree_a {
                        let base = self.next_leaf_a;
                        self.next_leaf_a += u64::try_from(out_count).unwrap();
                        base
                    } else {
                        let base = self.next_leaf_b;
                        self.next_leaf_b += u64::try_from(out_count).unwrap();
                        base
                    }
                } else {
                    999_000 + id
                };

                let kind_roll: u8 = rng.gen_range(0..10);
                let kind = match kind_roll {
                    0..=4 => SynthEventKind::Transact,
                    5..=6 => SynthEventKind::Deposit,
                    7..=8 => {
                        all_default_ring = false;
                        SynthEventKind::RingTransact {
                            ring_program: ring_a,
                        }
                    }
                    _ => {
                        all_default_ring = false;
                        SynthEventKind::RingDeposit {
                            ring_program: ring_b,
                        }
                    }
                };
                let is_deposit = matches!(
                    kind,
                    SynthEventKind::Deposit | SynthEventKind::RingDeposit { .. }
                );

                let outputs = (0..out_count)
                    .map(|j| {
                        let tag_id: u8 = rng.gen_range(1..=6);
                        let hash_id = id * 1000 + ev_id * 100 + u64::try_from(j).unwrap();
                        let payload = if is_deposit {
                            proofless_payload(100 + hash_id, tag_id)
                        } else {
                            vec![tag_id, u8::try_from(j).unwrap()]
                        };
                        SynthOutput {
                            view_tag: tag_bytes(tag_id),
                            utxo_hash: field_hash(0x50, hash_id),
                            payload,
                        }
                    })
                    .collect();

                let msg_count: usize = if is_deposit { 0 } else { rng.gen_range(0..=2) };
                let messages = (0..msg_count)
                    .map(|j| {
                        let tag_id: u8 = rng.gen_range(1..=7);
                        SynthMessage {
                            view_tag: tag_bytes(tag_id),
                            payload: vec![0xD0, tag_id, u8::try_from(j).unwrap()],
                        }
                    })
                    .collect();

                let inp_count: usize = if is_deposit { 0 } else { rng.gen_range(0..=2) };
                let mut inputs = Vec::with_capacity(inp_count);
                for j in 0..inp_count {
                    let inp_tree_a = rng.gen_bool(0.7);
                    let inp_tree = if inp_tree_a { tree_a } else { tree_b };
                    let seq = if !failed {
                        if inp_tree_a {
                            let s = self.next_nul_seq_a;
                            self.next_nul_seq_a += 1;
                            s
                        } else {
                            let s = self.next_nul_seq_b;
                            self.next_nul_seq_b += 1;
                            s
                        }
                    } else {
                        888_000 + id * 100 + ev_id * 10 + u64::try_from(j).unwrap()
                    };
                    let nul = field_hash(
                        0x60,
                        id * 1000 + ev_id * 100 + u64::try_from(j).unwrap() + 1,
                    );
                    if !failed {
                        self.used_nullifiers.push(nul);
                    }
                    inputs.push(SynthInput {
                        tree: inp_tree,
                        input_queue_seq: seq,
                        nullifier: nul,
                    });
                }

                events.push(SynthEvent {
                    kind,
                    output_tree: out_tree,
                    first_output_leaf_index: first_leaf,
                    tx_viewing_pk: if !is_deposit && rng.gen_bool(0.4) {
                        [0x33; 33]
                    } else {
                        [0; 33]
                    },
                    salt: if !is_deposit && rng.gen_bool(0.4) {
                        [0x44; 16]
                    } else {
                        [0; 16]
                    },
                    outputs,
                    messages,
                    inputs,
                });
            }

            if !failed && !events.is_empty() && all_default_ring {
                self.committed_default_sigs.push(sig);
            }

            txs.push(SynthTx {
                signature: sig,
                failed,
                events,
                ring_regs,
                add_noise_ix: rng.gen_bool(0.3),
            });
        }

        SynthBlock {
            slot,
            parent_slot,
            block_time: i64::try_from(slot * 10).unwrap(),
            transactions: txs,
        }
    }
}

pub async fn run_seeded_fuzz_trace(
    backend: &BackendConfig,
    seed: u64,
    rounds: usize,
) -> Result<TraceWriter> {
    let mut rng = StdRng::seed_from_u64(seed);
    let tree_a = Pubkey::new_from_array([0x31; 32]);
    let tree_b = Pubkey::new_from_array([0x32; 32]);
    let ring_a = Pubkey::new_from_array([0xA1; 32]);
    let ring_b = Pubkey::new_from_array([0xA2; 32]);
    let start_slot: u64 = rng.gen_range(1..=40);

    let scenario = format!("fuzz_seed_{seed}");
    let mut session = TraceSession::start(
        backend,
        &scenario,
        &[(tree_a, 1, false), (tree_b, 2, false)],
    )
    .await?;
    let mut st = FuzzState::new(start_slot);

    for _ in 0..rounds {
        let op: u8 = rng.gen_range(0..100);
        match op {
            // Ingest single block or multi-block batch (30%)
            0..=29 => {
                let batch_len = rng.gen_range(1..=3);
                let mut batch = Vec::with_capacity(batch_len);
                for _ in 0..batch_len {
                    let b = st.gen_block(&mut rng, tree_a, tree_b, ring_a, ring_b);
                    if st.first_slot.is_none() {
                        st.first_slot = Some(b.slot);
                    }
                    batch.push(b);
                }
                if batch.len() == 1 {
                    session.index_block(&batch[0]).await?;
                } else {
                    session.index_batch(&batch).await?;
                }
                st.committed_blocks.extend(batch);
            }
            // Retry an already committed block/batch (8%)
            30..=37 if !st.committed_blocks.is_empty() => {
                let idx = rng.gen_range(0..st.committed_blocks.len());
                let blk = st.committed_blocks[idx].clone();
                session.retry_batch(&[blk]).await?;
            }
            // Aborted batch (stage -> query -> rollback) (8%)
            38..=45 => {
                let saved_next_slot = st.next_slot;
                let saved_last_slot = st.last_slot;
                let saved_leaf_a = st.next_leaf_a;
                let saved_leaf_b = st.next_leaf_b;
                let saved_nul_a = st.next_nul_seq_a;
                let saved_nul_b = st.next_nul_seq_b;
                let saved_ring_reg = st.ring_a_registered;
                let saved_sigs_len = st.committed_default_sigs.len();
                let saved_nuls_len = st.used_nullifiers.len();

                let b = st.gen_block(&mut rng, tree_a, tree_b, ring_a, ring_b);
                let txn = session.begin_uncommitted_batch(&[b]).await?;
                let tag_id: u8 = rng.gen_range(1..=6);
                session
                    .query_by_tags(&TagsQueryInput {
                        tags: vec![tag_bytes(tag_id)],
                        limit: 3,
                        ..Default::default()
                    })
                    .await;
                session.abort_uncommitted_batch(txn).await?;

                // Restore generator counters since the batch rolled back!
                st.next_slot = saved_next_slot;
                st.last_slot = saved_last_slot;
                st.next_leaf_a = saved_leaf_a;
                st.next_leaf_b = saved_leaf_b;
                st.next_nul_seq_a = saved_nul_a;
                st.next_nul_seq_b = saved_nul_b;
                st.ring_a_registered = saved_ring_reg;
                st.committed_default_sigs.truncate(saved_sigs_len);
                st.used_nullifiers.truncate(saved_nuls_len);
            }
            // Full paginated tag scan + save checkpoint (22%)
            46..=67 => {
                let tag_count = rng.gen_range(0..=3);
                let tags: Vec<[u8; 32]> = (0..tag_count)
                    .map(|_| tag_bytes(rng.gen_range(1..=7)))
                    .collect();
                let ring_program_id = match rng.gen_range(0..4) {
                    0 => Some(ring_a),
                    1 => Some(ring_b),
                    _ => None,
                };
                let limit: u64 = [1, 2, 3, 10][rng.gen_range(0..4)];
                let min_ctx = if rng.gen_ratio(1, 5) {
                    Some(st.last_slot + rng.gen_range(0..=4))
                } else {
                    None
                };
                let mut tok: Option<PaginationToken> = None;
                for page_no in 0..6 {
                    let req = TagsQueryInput {
                        tags: tags.clone(),
                        ring_program_id,
                        pagination_token: tok,
                        limit,
                        min_context_slot: min_ctx,
                        ..Default::default()
                    };
                    let page = if page_no == 0 {
                        session.query_by_tags(&req).await
                    } else {
                        session.query_next_page_tags(&req).await
                    };
                    match page {
                        None => break,
                        Some(p) => {
                            if p.pagination_token.is_none() {
                                st.checkpoints.push(p.context.slot);
                                break;
                            }
                            tok = p.pagination_token;
                        }
                    }
                }
            }
            // Resume from an earlier checkpoint (10%)
            68..=77 if !st.checkpoints.is_empty() => {
                let cp = st.checkpoints[rng.gen_range(0..st.checkpoints.len())];
                let tag_id: u8 = rng.gen_range(1..=6);
                session
                    .resume_from_checkpoint_tags(&TagsQueryInput {
                        tags: vec![tag_bytes(tag_id)],
                        slot_filter: HistoryFilters::after_slot(cp).slot,
                        limit: 2,
                        ..Default::default()
                    })
                    .await;
            }
            // Encrypted UTXOs query (10%)
            78..=87 => {
                let tag_id: u8 = rng.gen_range(1..=7);
                let ring_program_id = if rng.gen_bool(0.3) {
                    Some(ring_a)
                } else {
                    None
                };
                let slot_filter = if let Some(first) = st.first_slot {
                    if rng.gen_bool(0.4) {
                        SlotFilter {
                            gte: Some(first),
                            lte: Some(st.last_slot),
                            ..Default::default()
                        }
                    } else {
                        SlotFilter::default()
                    }
                } else {
                    SlotFilter::default()
                };
                session
                    .query_encrypted_utxos(&TagsQueryInput {
                        tags: vec![tag_bytes(tag_id)],
                        ring_program_id,
                        slot_filter,
                        limit: 2,
                        ..Default::default()
                    })
                    .await;
            }
            // Nullifier query (7%)
            88..=94 => {
                let mut nuls = Vec::new();
                if !st.used_nullifiers.is_empty() {
                    nuls.push(st.used_nullifiers[rng.gen_range(0..st.used_nullifiers.len())]);
                }
                nuls.push(field_hash(0x60, 999_999));
                session
                    .query_by_nullifiers(&NullifiersQueryInput {
                        nullifiers: nuls,
                        limit: 2,
                        ..Default::default()
                    })
                    .await;
            }
            // Default-ring signature lookup (5%)
            _ => {
                let sig = if !st.committed_default_sigs.is_empty() && rng.gen_bool(0.75) {
                    st.committed_default_sigs[rng.gen_range(0..st.committed_default_sigs.len())]
                } else {
                    sig_bytes(0xFF, 999_999)
                };
                session.query_by_signature(sig).await;
            }
        }
    }

    Ok(session.finish().await)
}

pub async fn generate_fuzz_corpus(
    backend: &BackendConfig,
    out_dir: &Path,
    seeds: &[u64],
    rounds: usize,
) -> Result<Vec<String>> {
    let mut paths = Vec::with_capacity(seeds.len());
    for &seed in seeds {
        let trace = run_seeded_fuzz_trace(backend, seed, rounds).await?;
        let path = out_dir.join(format!("{}_fuzz_seed_{seed}.jsonl", backend.name()));
        trace.write_to(&path)?;
        paths.push(path.to_string_lossy().into_owned());
    }
    Ok(paths)
}

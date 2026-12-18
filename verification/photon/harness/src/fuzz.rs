//! Seeded deterministic randomized stateful trace generator (Findings #25, #26).
//!
//! Exercises:
//! - Multi-page pagination on ALL THREE endpoints (`getShieldedTransactionsByTags`,
//!   `getShieldedTransactionsByNullifiers`, `getEncryptedUtxosByTags`)
//! - Scope-preserving checkpoints (`SavedCheckpoint` stores original `tags`,
//!   `ring_program_id`, and `phase1_sigs`; resumes on the EXACT same scope and
//!   asserts `phase1 ++ phase2 == fresh_full_scan`)
//! - Random skipped slots, multi-tx slots, multi-event/multi-ring txs, failed
//!   txs, replays, aborted DB transactions, `pause_tree`, signature lookups
//!   (including custom-ring txs), and `minContextSlot` gates.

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
    field_hash, proofless_payload, sig_bytes, tag_bytes, BlockBuilder, EventBuilder, SynthBlock,
    SynthEventKind, TxBuilder,
};
use crate::trace::TraceWriter;

#[derive(Debug, Clone)]
struct SavedTagCheckpoint {
    slot: u64,
    tags: Vec<[u8; 32]>,
    ring_program_id: Option<Pubkey>,
    phase1_sigs: Vec<Signature>,
}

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
    committed_sigs: Vec<Signature>,
    used_nullifiers: Vec<[u8; 32]>,
    ring_a_registered: bool,
    checkpoints: Vec<SavedTagCheckpoint>,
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
            committed_sigs: Vec::new(),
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

        let mut bb = BlockBuilder::new(slot, parent_slot, i64::try_from(slot * 10).unwrap());
        let tx_count: usize = rng.gen_range(0..=4);

        for _ in 0..tx_count {
            let id = self.next_tx_id;
            self.next_tx_id += 1;
            let sig = sig_bytes(rng.gen_range(0x01..=0xFE), id);
            let failed = rng.gen_ratio(1, 6);
            let mut tb = TxBuilder::new(sig);
            if failed {
                tb = tb.failed();
            }
            if rng.gen_bool(0.3) {
                tb = tb.noise();
            }
            if !failed && !self.ring_a_registered && rng.gen_ratio(1, 4) {
                tb = tb.ring_reg(ring_a, Pubkey::new_from_array([0xAA; 32]));
                self.ring_a_registered = true;
            }

            let ev_count: usize = rng.gen_range(0..=3);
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
                let mut eb = match kind_roll {
                    0..=4 => EventBuilder::transact(out_tree, first_leaf),
                    5..=6 => EventBuilder::deposit(out_tree, first_leaf),
                    7..=8 => EventBuilder::ring_transact(ring_a, out_tree, first_leaf),
                    _ => EventBuilder::ring_deposit(ring_b, out_tree, first_leaf),
                };
                let is_deposit = matches!(kind_roll, 5..=6 | 9);
                if !is_deposit && rng.gen_bool(0.4) {
                    eb = eb.viewing([0x33; 33], [0x44; 16]);
                }

                for j in 0..out_count {
                    let tag_id: u8 = rng.gen_range(1..=6);
                    let hash_id = id * 1000 + ev_id * 100 + u64::try_from(j).unwrap();
                    let payload = if is_deposit {
                        proofless_payload(100 + hash_id, tag_id)
                    } else {
                        vec![tag_id, u8::try_from(j).unwrap()]
                    };
                    eb = eb.output(tag_bytes(tag_id), field_hash(0x50, hash_id), payload);
                }

                let msg_count: usize = if is_deposit { 0 } else { rng.gen_range(0..=2) };
                for j in 0..msg_count {
                    let tag_id: u8 = rng.gen_range(1..=7);
                    eb = eb.message(
                        tag_bytes(tag_id),
                        vec![0xD0, tag_id, u8::try_from(j).unwrap()],
                    );
                }

                let inp_count: usize = if is_deposit { 0 } else { rng.gen_range(0..=2) };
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
                    eb = eb.input(inp_tree, seq, nul);
                }
                let _ = SynthEventKind::Transact;
                tb = tb.event(eb.build());
            }

            if !failed && ev_count > 0 {
                self.committed_sigs.push(sig);
            }
            bb = bb.tx(tb.build());
        }
        bb.build()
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
            // Ingest single block or batch (28%)
            0..=27 => {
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
            // Retry committed block (7%)
            28..=34 if !st.committed_blocks.is_empty() => {
                let idx = rng.gen_range(0..st.committed_blocks.len());
                let blk = st.committed_blocks[idx].clone();
                session.retry_batch(&[blk]).await?;
            }
            // Aborted DB batch (7%)
            35..=41 => {
                let saved = (
                    st.next_slot,
                    st.last_slot,
                    st.next_leaf_a,
                    st.next_leaf_b,
                    st.next_nul_seq_a,
                    st.next_nul_seq_b,
                    st.ring_a_registered,
                    st.committed_sigs.len(),
                    st.used_nullifiers.len(),
                );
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

                st.next_slot = saved.0;
                st.last_slot = saved.1;
                st.next_leaf_a = saved.2;
                st.next_leaf_b = saved.3;
                st.next_nul_seq_a = saved.4;
                st.next_nul_seq_b = saved.5;
                st.ring_a_registered = saved.6;
                st.committed_sigs.truncate(saved.7);
                st.used_nullifiers.truncate(saved.8);
            }
            // Exhaustive multi-page tag scan + scope-preserving checkpoint save (20%)
            42..=61 => {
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
                let mut collected = Vec::new();
                for page_no in 0..8 {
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
                            collected.extend(p.data.iter().map(|d| d.signature.0));
                            if p.pagination_token.is_none() {
                                st.checkpoints.push(SavedTagCheckpoint {
                                    slot: p.context.slot,
                                    tags: tags.clone(),
                                    ring_program_id,
                                    phase1_sigs: collected,
                                });
                                break;
                            }
                            tok = p.pagination_token;
                        }
                    }
                }
            }
            // Scope-preserving checkpoint resume compared to fresh full scan (12%, Finding #26)
            62..=73 if !st.checkpoints.is_empty() => {
                let cp = st.checkpoints[rng.gen_range(0..st.checkpoints.len())].clone();
                let mut combined = cp.phase1_sigs.clone();
                let mut tok: Option<PaginationToken> = None;
                let mut exhausted = false;
                for _ in 0..8 {
                    let Some(p) = session
                        .resume_from_checkpoint_tags(&TagsQueryInput {
                            tags: cp.tags.clone(),
                            ring_program_id: cp.ring_program_id,
                            slot_filter: HistoryFilters::after_slot(cp.slot).slot,
                            pagination_token: tok,
                            limit: 2,
                            ..Default::default()
                        })
                        .await
                    else {
                        break;
                    };
                    combined.extend(p.data.iter().map(|d| d.signature.0));
                    if p.pagination_token.is_none() {
                        exhausted = true;
                        break;
                    }
                    tok = p.pagination_token;
                }
                if exhausted {
                    let mut fresh = Vec::new();
                    let mut ftok: Option<PaginationToken> = None;
                    let mut fresh_done = false;
                    for _ in 0..16 {
                        let Some(p) = session
                            .query_by_tags(&TagsQueryInput {
                                tags: cp.tags.clone(),
                                ring_program_id: cp.ring_program_id,
                                pagination_token: ftok,
                                limit: 100,
                                ..Default::default()
                            })
                            .await
                        else {
                            break;
                        };
                        fresh.extend(p.data.iter().map(|d| d.signature.0));
                        if p.pagination_token.is_none() {
                            fresh_done = true;
                            break;
                        }
                        ftok = p.pagination_token;
                    }
                    if fresh_done {
                        assert_eq!(
                            combined, fresh,
                            "scope-preserving two-phase checkpoint sync diverged from fresh full scan"
                        );
                    }
                }
            }
            // Multi-page Encrypted UTXOs pagination (11%, Finding #25)
            74..=84 => {
                let tag_id: u8 = rng.gen_range(1..=7);
                let ring_program_id = if rng.gen_bool(0.3) {
                    Some(ring_a)
                } else {
                    None
                };
                let slot_filter = if let Some(first) = st.first_slot {
                    if rng.gen_bool(0.35) {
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
                let mut tok: Option<PaginationToken> = None;
                for _ in 0..4 {
                    let Some(p) = session
                        .query_encrypted_utxos(&TagsQueryInput {
                            tags: vec![tag_bytes(tag_id)],
                            ring_program_id,
                            slot_filter,
                            pagination_token: tok,
                            limit: 1,
                            ..Default::default()
                        })
                        .await
                    else {
                        break;
                    };
                    if p.pagination_token.is_none() {
                        break;
                    }
                    tok = p.pagination_token;
                }
            }
            // Multi-page Nullifier pagination (10%, Finding #25)
            85..=94 => {
                let mut nuls = Vec::new();
                if !st.used_nullifiers.is_empty() {
                    for _ in 0..rng.gen_range(1..=3) {
                        nuls.push(st.used_nullifiers[rng.gen_range(0..st.used_nullifiers.len())]);
                    }
                }
                nuls.push(field_hash(0x60, 999_999));
                let mut tok: Option<PaginationToken> = None;
                for _ in 0..4 {
                    let Some(p) = session
                        .query_by_nullifiers(&NullifiersQueryInput {
                            nullifiers: nuls.clone(),
                            pagination_token: tok,
                            limit: 1,
                            ..Default::default()
                        })
                        .await
                    else {
                        break;
                    };
                    if p.pagination_token.is_none() {
                        break;
                    }
                    tok = p.pagination_token;
                }
            }
            // Signature lookup across ALL committed txs (including custom-ring txs, live D1!) (5%)
            _ => {
                let sig = if !st.committed_sigs.is_empty() && rng.gen_bool(0.75) {
                    st.committed_sigs[rng.gen_range(0..st.committed_sigs.len())]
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

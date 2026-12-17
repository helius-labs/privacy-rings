//! Executes trace operations directly against the real `photon-indexer`
//! ingestion, persistence, snapshot, and JSON-RPC query functions.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use num_bigint::BigUint;
use photon_indexer::api::error::PhotonApiError;
use photon_indexer::api::method::rings::{
    get_encrypted_utxos_by_tags, get_merkle_proofs, get_non_inclusion_proofs,
    get_nullifier_queue_elements, get_shielded_transactions_by_nullifiers,
    get_shielded_transactions_by_signature, get_shielded_transactions_by_tags,
};
use photon_indexer::api::root_index_cache::RootIndexCache;
use photon_indexer::common::rings_tree::RingsTreeKind;
use photon_indexer::dao::generated::{blocks, state_trees};
use photon_indexer::ingester::index_block_batch;
use photon_indexer::ingester::indexer::index_block_stream;
use photon_indexer::ingester::parser::state_update::StateUpdate;
use photon_indexer::ingester::parser::{parse_transaction, TreeResolver};
use photon_indexer::ingester::persist::{persist_state_update, MerkleProofWithContext};
use photon_indexer::rpc::RpcClient;
use photon_indexer::snapshot::{
    load_block_stream_from_directory_adapter, update_snapshot_helper, DirectoryAdapter,
};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryTrait, Set,
    TransactionTrait,
};
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_indexer_api::{
    GetEncryptedUtxosByTagsResponse, GetMerkleProofsRequest, GetNonInclusionProofsRequest,
    GetNullifierQueueElementsRequest, GetRingsByNullifiersRequest, GetRingsByTagsRequest,
    GetShieldedTransactionsBySignatureRequest, GetShieldedTransactionsBySignatureResponse,
    GetShieldedTransactionsByTagsResponse, Hash, HistoryFilters, Limit, PaginationToken,
    SerializablePubkey, SerializableSignature, SlotFilter,
};
use spr_interface::pda;

use crate::db::{BackendConfig, IsolatedDb};
use crate::synth::SynthBlock;
use crate::trace::{
    encode_sig_lookup_result, encode_tx_page_result, encode_utxo_page_result, hex_bytes,
    NullifiersQueryJson, RingFilterJson, SlotFilterJson, SourceBlockJson, TagsQueryJson,
    TraceWriter, TreeMetaJson, TxPosJson,
};

static SNAPSHOT_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct TagsQueryInput {
    pub tags: Vec<[u8; 32]>,
    pub ring_program_id: Option<Pubkey>,
    pub slot_filter: SlotFilter,
    pub pagination_token: Option<PaginationToken>,
    pub raw_token_str: Option<String>,
    pub limit: u64,
    pub min_context_slot: Option<u64>,
}

impl Default for TagsQueryInput {
    fn default() -> Self {
        Self {
            tags: Vec::new(),
            ring_program_id: None,
            slot_filter: SlotFilter::default(),
            pagination_token: None,
            raw_token_str: None,
            limit: spr_indexer_api::PAGE_LIMIT,
            min_context_slot: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NullifiersQueryInput {
    pub nullifiers: Vec<[u8; 32]>,
    pub slot_filter: SlotFilter,
    pub pagination_token: Option<PaginationToken>,
    pub raw_token_str: Option<String>,
    pub limit: u64,
    pub min_context_slot: Option<u64>,
}

impl Default for NullifiersQueryInput {
    fn default() -> Self {
        Self {
            nullifiers: Vec::new(),
            slot_filter: SlotFilter::default(),
            pagination_token: None,
            raw_token_str: None,
            limit: spr_indexer_api::PAGE_LIMIT,
            min_context_slot: None,
        }
    }
}

pub struct TraceSession {
    pub db: IsolatedDb,
    pub rpc: RpcClient,
    pub trace: TraceWriter,
}

impl TraceSession {
    pub async fn start(
        backend: &BackendConfig,
        scenario: &str,
        trees: &[(Pubkey, u16, bool)],
    ) -> Result<Self> {
        let db = IsolatedDb::create(backend, scenario).await?;
        let tree_meta = db.seed_trees(trees).await?;
        let trace = TraceWriter::new(scenario, backend.name(), &tree_meta);
        // Unreachable loopback RPC guarantees every run is 100% offline.
        let rpc = RpcClient::new("http://127.0.0.1:1".to_string());
        Ok(Self { db, rpc, trace })
    }

    pub async fn set_tree_meta(&mut self, trees: &[(Pubkey, u16, bool)]) -> Result<()> {
        let meta: Vec<TreeMetaJson> = self.db.seed_trees(trees).await?;
        self.trace.push(&serde_json::json!({
            "kind": "set_tree_meta",
            "trees": meta,
            "ok": true,
        }));
        Ok(())
    }

    pub async fn index_block(&mut self, sb: &SynthBlock) -> Result<()> {
        let (block_info, trace_block) = sb.build();
        let res = index_block_batch(&self.db.conn, &vec![block_info], &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "index_block",
            "block": trace_block,
            "ok": res.is_ok(),
        }));
        res.context("index_block_batch failed")?;
        Ok(())
    }

    pub async fn index_batch(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<_>) = sbs.iter().map(SynthBlock::build).unzip();
        let res = index_block_batch(&self.db.conn, &infos, &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "index_batch",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("index_block_batch failed")?;
        Ok(())
    }

    pub async fn retry_batch(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<_>) = sbs.iter().map(SynthBlock::build).unzip();
        let res = index_block_batch(&self.db.conn, &infos, &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "retry_batch",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("retry index_block_batch failed")?;
        Ok(())
    }

    /// Opens a real DB transaction and executes Photon's exact block metadata
    /// insert + `persist_state_update` inside it, returning the UNCOMMITTED
    /// `DatabaseTransaction` so callers can issue real concurrent reads against
    /// `self.db.conn` before calling `commit_uncommitted_batch` or
    /// `abort_uncommitted_batch`.
    pub async fn begin_uncommitted_batch(
        &mut self,
        sbs: &[SynthBlock],
    ) -> Result<DatabaseTransaction> {
        let (infos, trace_blocks): (Vec<_>, Vec<_>) = sbs.iter().map(SynthBlock::build).unzip();
        let mut updates = Vec::new();
        let mut resolver = TreeResolver::new(&self.rpc);
        for block in &infos {
            for tx in &block.transactions {
                updates.push(
                    parse_transaction(&self.db.conn, tx, block.metadata.slot, &mut resolver)
                        .await?,
                );
            }
        }
        let merged = StateUpdate::merge_updates(updates);

        let txn = self.db.conn.begin().await?;
        let block_models: Vec<blocks::ActiveModel> = infos
            .iter()
            .map(|b| blocks::ActiveModel {
                slot: Set(i64::try_from(b.metadata.slot).expect("slot i64")),
                parent_slot: Set(i64::try_from(b.metadata.parent_slot).expect("parent i64")),
                block_time: Set(b.metadata.block_time),
                blockhash: Set(b.metadata.blockhash.clone().into()),
                parent_blockhash: Set(b.metadata.parent_blockhash.clone().into()),
                block_height: Set(i64::try_from(b.metadata.block_height).expect("height i64")),
            })
            .collect();
        if !block_models.is_empty() {
            let query = blocks::Entity::insert_many(block_models)
                .on_conflict(
                    OnConflict::column(blocks::Column::Slot)
                        .do_nothing()
                        .to_owned(),
                )
                .build(txn.get_database_backend());
            txn.execute(query).await?;
        }
        persist_state_update(&txn, merged).await?;

        self.trace.push(&serde_json::json!({
            "kind": "begin_batch",
            "blocks": trace_blocks,
        }));
        Ok(txn)
    }

    pub async fn commit_uncommitted_batch(&mut self, txn: DatabaseTransaction) -> Result<()> {
        let res = txn.commit().await;
        self.trace.push(&serde_json::json!({
            "kind": "commit_batch",
            "ok": res.is_ok(),
        }));
        res.context("commit uncommitted batch")?;
        Ok(())
    }

    pub async fn abort_uncommitted_batch(&mut self, txn: DatabaseTransaction) -> Result<()> {
        txn.rollback().await.context("rollback uncommitted batch")?;
        self.trace.push(&serde_json::json!({
            "kind": "abort_batch",
        }));
        Ok(())
    }

    /// Generate a real Photon BlockInfo snapshot file on disk from `sbs` via
    /// `update_snapshot_helper`, then restore it through Photon's real
    /// `load_block_stream_from_directory_adapter` + `index_block_stream`.
    pub async fn restore_snapshot_via_disk(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<SourceBlockJson>) =
            sbs.iter().map(SynthBlock::build).unzip();
        let snap_id = SNAPSHOT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let snap_dir: PathBuf = std::env::temp_dir().join(format!(
            "photon-verify-snap-{}-{snap_id}",
            std::process::id()
        ));
        if snap_dir.exists() {
            fs::remove_dir_all(&snap_dir)?;
        }
        fs::create_dir_all(&snap_dir)?;

        let adapter = Arc::new(DirectoryAdapter::from_local_directory(
            snap_dir.to_string_lossy().into_owned(),
        ));
        let first_parent = infos.first().map(|b| b.metadata.parent_slot).unwrap_or(0);
        let end_slot = infos.last().map(|b| b.metadata.slot).unwrap_or(0);
        // Write incremental snapshot covering all blocks (interval = 1 writes
        // every block and merges cleanly on end).
        let stream = futures::stream::iter([infos]);
        update_snapshot_helper(adapter.clone(), stream, first_parent, 1, 100_000)
            .await
            .context("write photon snapshot")?;

        let block_stream = load_block_stream_from_directory_adapter(adapter).await;
        let db_arc = Arc::new(self.db.conn.clone());
        let rpc_arc = Arc::new(RpcClient::new("http://127.0.0.1:1".to_string()));
        let res =
            index_block_stream(block_stream, db_arc, rpc_arc, first_parent, Some(end_slot)).await;

        let _ = fs::remove_dir_all(&snap_dir);
        self.trace.push(&serde_json::json!({
            "kind": "restore_snapshot",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("restore snapshot via index_block_stream")?;
        Ok(())
    }

    pub async fn reopen_db(&mut self) -> Result<()> {
        self.db.reopen().await
    }

    fn build_tags_wire(
        &self,
        input: &TagsQueryInput,
    ) -> (
        TagsQueryJson,
        Result<GetRingsByTagsRequest, serde_json::Value>,
    ) {
        let mut raw_token_invalid = false;
        let mut parsed_tok = input.pagination_token;
        if let Some(raw) = &input.raw_token_str {
            match PaginationToken::from_str(raw) {
                Ok(t) => parsed_tok = Some(t),
                Err(_) => raw_token_invalid = true,
            }
        }
        let ring_filter = input.ring_program_id.map(|prog| RingFilterJson {
            program_id: hex_bytes(prog.as_ref()),
            derived_config: hex_bytes(pda::ring_auth(&prog).0.as_ref()),
        });
        let req_json = TagsQueryJson {
            tags: input.tags.iter().map(|t| hex_bytes(t)).collect(),
            ring_filter,
            slot_filter: SlotFilterJson::from(input.slot_filter),
            pagination_token: parsed_tok.map(TxPosJson::from),
            raw_token_invalid,
            limit: input.limit,
            min_context_slot: input.min_context_slot,
        };
        if raw_token_invalid {
            return (
                req_json,
                Err(serde_json::json!({
                    "ok": false,
                    "error_kind": "invalid_pagination_token",
                })),
            );
        }
        let limit = match Limit::new(input.limit) {
            Ok(l) => l,
            Err(_) => {
                return (
                    req_json,
                    Err(serde_json::json!({
                        "ok": false,
                        "error_kind": "invalid_limit",
                    })),
                );
            }
        };
        let wire = GetRingsByTagsRequest {
            tags: input.tags.iter().copied().map(Hash::from).collect(),
            pagination_token: parsed_tok,
            limit: Some(limit),
            filters: HistoryFilters {
                slot: input.slot_filter,
            },
            ring_program_id: input.ring_program_id.map(SerializablePubkey::from),
            min_context_slot: input.min_context_slot,
        };
        (req_json, Ok(wire))
    }

    pub async fn query_by_tags_kind(
        &mut self,
        kind: &str,
        input: &TagsQueryInput,
    ) -> Option<GetShieldedTransactionsByTagsResponse> {
        let (req_json, wire_res) = self.build_tags_wire(input);
        match wire_res {
            Err(actual) => {
                self.trace.push(&serde_json::json!({
                    "kind": kind,
                    "request": req_json,
                    "actual": actual,
                }));
                None
            }
            Ok(wire) => {
                let res = get_shielded_transactions_by_tags(&self.db.conn, wire).await;
                self.trace.push(&serde_json::json!({
                    "kind": kind,
                    "request": req_json,
                    "actual": encode_tx_page_result(&res),
                }));
                res.ok()
            }
        }
    }

    pub async fn query_by_tags(
        &mut self,
        input: &TagsQueryInput,
    ) -> Option<GetShieldedTransactionsByTagsResponse> {
        self.query_by_tags_kind("query_by_tags", input).await
    }

    pub async fn query_next_page_tags(
        &mut self,
        input: &TagsQueryInput,
    ) -> Option<GetShieldedTransactionsByTagsResponse> {
        self.query_by_tags_kind("query_next_page_tags", input).await
    }

    pub async fn resume_from_checkpoint_tags(
        &mut self,
        input: &TagsQueryInput,
    ) -> Option<GetShieldedTransactionsByTagsResponse> {
        self.query_by_tags_kind("resume_from_checkpoint_tags", input)
            .await
    }

    pub async fn concurrent_query_by_tags(
        &mut self,
        input: &TagsQueryInput,
        overlap_commit: bool,
    ) -> Result<GetShieldedTransactionsByTagsResponse, PhotonApiError> {
        let (req_json, wire_res) = self.build_tags_wire(input);
        let wire = wire_res.expect("valid concurrent tag query");
        let res = get_shielded_transactions_by_tags(&self.db.conn, wire).await;
        self.trace.push(&serde_json::json!({
            "kind": "concurrent_query_by_tags",
            "request": req_json,
            "overlap_commit": overlap_commit,
            "actual": encode_tx_page_result(&res),
        }));
        res
    }

    pub fn record_concurrent_tags_result(
        &mut self,
        input: &TagsQueryInput,
        overlap_commit: bool,
        res: &Result<GetShieldedTransactionsByTagsResponse, PhotonApiError>,
    ) {
        let (req_json, _) = self.build_tags_wire(input);
        self.trace.push(&serde_json::json!({
            "kind": "concurrent_query_by_tags",
            "request": req_json,
            "overlap_commit": overlap_commit,
            "actual": encode_tx_page_result(res),
        }));
    }

    pub fn record_concurrent_sig_result(
        &mut self,
        sig: Signature,
        overlap_commit: bool,
        res: &Result<GetShieldedTransactionsBySignatureResponse, PhotonApiError>,
    ) {
        self.trace.push(&serde_json::json!({
            "kind": "concurrent_query_by_signature",
            "signature": hex_bytes(sig.as_ref()),
            "overlap_commit": overlap_commit,
            "actual": encode_sig_lookup_result(res),
        }));
    }

    pub async fn query_by_nullifiers(
        &mut self,
        input: &NullifiersQueryInput,
    ) -> Option<GetShieldedTransactionsByTagsResponse> {
        let mut raw_token_invalid = false;
        let mut parsed_tok = input.pagination_token;
        if let Some(raw) = &input.raw_token_str {
            match PaginationToken::from_str(raw) {
                Ok(t) => parsed_tok = Some(t),
                Err(_) => raw_token_invalid = true,
            }
        }
        let req_json = NullifiersQueryJson {
            nullifiers: input.nullifiers.iter().map(|n| hex_bytes(n)).collect(),
            slot_filter: SlotFilterJson::from(input.slot_filter),
            pagination_token: parsed_tok.map(TxPosJson::from),
            raw_token_invalid,
            limit: input.limit,
            min_context_slot: input.min_context_slot,
        };
        if raw_token_invalid {
            self.trace.push(&serde_json::json!({
                "kind": "query_by_nullifiers",
                "request": req_json,
                "actual": { "ok": false, "error_kind": "invalid_pagination_token" },
            }));
            return None;
        }
        let limit = match Limit::new(input.limit) {
            Ok(l) => l,
            Err(_) => {
                self.trace.push(&serde_json::json!({
                    "kind": "query_by_nullifiers",
                    "request": req_json,
                    "actual": { "ok": false, "error_kind": "invalid_limit" },
                }));
                return None;
            }
        };
        let wire = GetRingsByNullifiersRequest {
            nullifiers: input.nullifiers.iter().copied().map(Hash::from).collect(),
            pagination_token: parsed_tok,
            limit: Some(limit),
            filters: HistoryFilters {
                slot: input.slot_filter,
            },
            min_context_slot: input.min_context_slot,
        };
        let res = get_shielded_transactions_by_nullifiers(&self.db.conn, wire).await;
        self.trace.push(&serde_json::json!({
            "kind": "query_by_nullifiers",
            "request": req_json,
            "actual": encode_tx_page_result(&res),
        }));
        res.ok()
    }

    pub async fn query_by_signature(
        &mut self,
        sig: Signature,
    ) -> Option<GetShieldedTransactionsBySignatureResponse> {
        let res = get_shielded_transactions_by_signature(
            &self.db.conn,
            GetShieldedTransactionsBySignatureRequest {
                tx_signature: SerializableSignature(sig),
            },
        )
        .await;
        self.trace.push(&serde_json::json!({
            "kind": "query_by_signature",
            "signature": hex_bytes(sig.as_ref()),
            "actual": encode_sig_lookup_result(&res),
        }));
        res.ok()
    }

    pub async fn query_encrypted_utxos(
        &mut self,
        input: &TagsQueryInput,
    ) -> Option<GetEncryptedUtxosByTagsResponse> {
        let (req_json, wire_res) = self.build_tags_wire(input);
        match wire_res {
            Err(actual) => {
                self.trace.push(&serde_json::json!({
                    "kind": "query_encrypted_utxos",
                    "request": req_json,
                    "actual": actual,
                }));
                None
            }
            Ok(wire) => {
                let res = get_encrypted_utxos_by_tags(&self.db.conn, wire).await;
                self.trace.push(&serde_json::json!({
                    "kind": "query_encrypted_utxos",
                    "request": req_json,
                    "actual": encode_utxo_page_result(&res),
                }));
                res.ok()
            }
        }
    }

    /// Phase 8: Query `getNullifierQueueElements` and record observation.
    pub async fn check_nullifier_queue(&mut self, tree: Pubkey, start_seq: u64, limit: u64) {
        let res = get_nullifier_queue_elements(
            &self.db.conn,
            GetNullifierQueueElementsRequest {
                tree_account: SerializablePubkey::from(tree),
                start_seq,
                limit: Limit::new(limit).expect("valid queue limit"),
            },
        )
        .await;
        let actual = match res {
            Err(_) => serde_json::json!({ "ok": false, "context_slot": null, "elements": [] }),
            Ok(resp) => serde_json::json!({
                "ok": true,
                "context_slot": resp.context.slot,
                "elements": resp.elements.iter().map(|e| serde_json::json!({
                    "seq": e.seq,
                    "value": hex_bytes(&e.value.0),
                })).collect::<Vec<_>>(),
            }),
        };
        self.trace.push(&serde_json::json!({
            "kind": "check_nullifier_queue",
            "tree": hex_bytes(tree.as_ref()),
            "start_seq": start_seq,
            "limit": limit,
            "actual": actual,
        }));
    }

    /// Phase 8: Query `getMerkleProofs`, independently verify every Poseidon
    /// inclusion path via `MerkleProofWithContext::validate()`, and record.
    pub async fn check_merkle_proofs(&mut self, tree: Pubkey, leaves: &[[u8; 32]]) {
        let root_node = state_trees::Entity::find()
            .filter(state_trees::Column::Tree.eq(tree.to_bytes().to_vec()))
            .filter(state_trees::Column::TreeKind.eq(i32::from(RingsTreeKind::State)))
            .filter(state_trees::Column::NodeIdx.eq(1))
            .one(&self.db.conn)
            .await
            .ok()
            .flatten();
        let cache = match root_node {
            Some(node) if node.hash.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&node.hash);
                RootIndexCache::with_roots(tree, [(42u16, h)])
            }
            _ => RootIndexCache::new(),
        };
        let res = get_merkle_proofs(
            &self.db.conn,
            &self.rpc,
            &cache,
            GetMerkleProofsRequest {
                tree_account: SerializablePubkey::from(tree),
                leaves: leaves.iter().copied().map(Hash::from).collect(),
            },
        )
        .await;
        let actual = match res {
            Err(_) => serde_json::json!({ "ok": false, "context_slot": null, "proofs": [] }),
            Ok(resp) => {
                let proofs = resp
                    .proofs
                    .iter()
                    .map(|p| {
                        let verified = MerkleProofWithContext {
                            proof: p.path.clone(),
                            root: p.root.clone(),
                            leaf_index: p.leaf_index,
                            hash: p.leaf.clone(),
                            merkle_tree: p.merkle_context.tree,
                            root_seq: Some(p.root_seq),
                        }
                        .validate()
                        .is_ok();
                        serde_json::json!({
                            "leaf": hex_bytes(&p.leaf.0),
                            "leaf_index": p.leaf_index,
                            "root": hex_bytes(&p.root.0),
                            "root_seq": p.root_seq,
                            "path_len": p.path.len(),
                            "tree_kind": p.merkle_context.tree_type,
                            "tree": hex_bytes(p.merkle_context.tree.0.as_ref()),
                            "verified": verified,
                        })
                    })
                    .collect::<Vec<_>>();
                serde_json::json!({
                    "ok": true,
                    "context_slot": resp.context.slot,
                    "proofs": proofs,
                })
            }
        };
        self.trace.push(&serde_json::json!({
            "kind": "check_merkle_proofs",
            "tree": hex_bytes(tree.as_ref()),
            "leaves": leaves.iter().map(|l| hex_bytes(l)).collect::<Vec<_>>(),
            "actual": actual,
        }));
    }

    /// Phase 8: Query `getNonInclusionProofs` and verify `low < leaf < high`.
    pub async fn check_non_inclusion(&mut self, tree: Pubkey, leaves: &[[u8; 32]]) {
        let res = get_non_inclusion_proofs(
            &self.db.conn,
            GetNonInclusionProofsRequest {
                tree_account: SerializablePubkey::from(tree),
                leaves: leaves.iter().copied().map(Hash::from).collect(),
            },
        )
        .await;
        let actual = match res {
            Err(_) => serde_json::json!({ "ok": false, "context_slot": null, "proofs": [] }),
            Ok(resp) => {
                let proofs = resp
                    .proofs
                    .iter()
                    .map(|p| {
                        let lo = BigUint::from_bytes_be(&p.low_element.0);
                        let mid = BigUint::from_bytes_be(&p.leaf.0);
                        let hi = BigUint::from_bytes_be(&p.high_element.0);
                        serde_json::json!({
                            "leaf": hex_bytes(&p.leaf.0),
                            "low_element": hex_bytes(&p.low_element.0),
                            "high_element": hex_bytes(&p.high_element.0),
                            "root_seq": p.root_seq,
                            "root_index": p.root_index,
                            "tree_kind": p.merkle_context.tree_type,
                            "low_lt_leaf_lt_high": lo < mid && mid < hi,
                        })
                    })
                    .collect::<Vec<_>>();
                serde_json::json!({
                    "ok": true,
                    "context_slot": resp.context.slot,
                    "proofs": proofs,
                })
            }
        };
        self.trace.push(&serde_json::json!({
            "kind": "check_non_inclusion",
            "tree": hex_bytes(tree.as_ref()),
            "leaves": leaves.iter().map(|l| hex_bytes(l)).collect::<Vec<_>>(),
            "actual": actual,
        }));
    }

    pub async fn finish(self) -> TraceWriter {
        let trace = self.trace;
        self.db.cleanup().await;
        trace
    }
}

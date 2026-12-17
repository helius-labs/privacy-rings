//! Executes trace operations directly against unmodified `photon-indexer`
//! ingestion, persistence, snapshot, and JSON-RPC query functions while
//! maintaining independent synthetic Poseidon reference trees.
//!
//! Review fixes applied here:
//! - Finding #3: Raw wire `raw_pagination_token` strings are preserved verbatim
//!   and passed through Photon's JSON deserializer (`serde_json::from_value`);
//!   Lean independently decides whether the wire token is valid.
//! - Findings #4, #5, #6, #7: Independent `RefStateTree` (H=32, dense history
//!   capacity 500) and `RefNullifierTree` (H=40, capacity 100) are updated ONLY
//!   from committed synthetic source blocks—never reading Photon's DB or
//!   hardcoding root index 42.
//! - Finding #18: `index_block_expect_err` records failed ingestion (`ok: false`)
//!   explicitly in the trace and returns the exact error cause.
//! - Finding #19: Proof & queue errors emit typed `error_kind` variants.
//! - Owned random temporary directories with RAII cleanup + 30s snapshot restore
//!   timeout.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use photon_indexer::api::error::PhotonApiError;
use photon_indexer::api::method::rings::{
    get_encrypted_utxos_by_tags, get_merkle_proofs, get_non_inclusion_proofs,
    get_nullifier_queue_elements, get_shielded_transactions_by_nullifiers,
    get_shielded_transactions_by_signature, get_shielded_transactions_by_tags,
};
use photon_indexer::api::root_index_cache::RootIndexCache;
use photon_indexer::dao::generated::blocks;
use photon_indexer::ingester::index_block_batch;
use photon_indexer::ingester::indexer::index_block_stream;
use photon_indexer::ingester::parser::state_update::StateUpdate;
use photon_indexer::ingester::parser::{parse_transaction, TreeResolver};
use photon_indexer::ingester::persist::persist_state_update;
use photon_indexer::rpc::RpcClient;
use photon_indexer::snapshot::{
    load_block_stream_from_directory_adapter, update_snapshot_helper, DirectoryAdapter,
};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, EntityTrait, QueryTrait, Set, TransactionTrait,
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
use spr_interface::state::NULLIFIER_TREE_INPUT_QUEUE_ZKP_BATCH_SIZE;

use crate::db::{BackendConfig, IsolatedDb};
use crate::ref_trees::{RefNullifierTree, RefStateTree};
use crate::synth::SynthBlock;
use crate::trace::{
    encode_error, encode_sig_lookup_result, encode_tx_page_result, encode_utxo_page_result,
    hex_bytes, NullifiersQueryJson, RingFilterJson, SlotFilterJson, SourceBlockJson, TagsQueryJson,
    TraceWriter, TreeMetaJson, TxPosJson,
};

const SNAPSHOT_RESTORE_TIMEOUT: Duration = Duration::from_secs(30);

struct OwnedTempDir(PathBuf);

impl OwnedTempDir {
    fn create(prefix: &str) -> Result<Self> {
        let nonce: u128 = rand::random();
        let path = std::env::temp_dir().join(format!("{prefix}-{nonce:032x}"));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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
    known_trees: HashMap<Pubkey, (u16, bool)>,
    zkp_batch_size: u64,
    committed_slots: HashSet<u64>,
    ref_state_trees: HashMap<Pubkey, RefStateTree>,
    ref_nullifier_trees: HashMap<Pubkey, RefNullifierTree>,
    pending_blocks: Vec<SynthBlock>,
}

impl TraceSession {
    pub async fn start(
        backend: &BackendConfig,
        scenario: &str,
        trees: &[(Pubkey, u16, bool)],
    ) -> Result<Self> {
        Self::start_with_batch_size(
            backend,
            scenario,
            trees,
            NULLIFIER_TREE_INPUT_QUEUE_ZKP_BATCH_SIZE,
        )
        .await
    }

    pub async fn start_with_batch_size(
        backend: &BackendConfig,
        scenario: &str,
        trees: &[(Pubkey, u16, bool)],
        zkp_batch_size: u64,
    ) -> Result<Self> {
        let db = IsolatedDb::create(backend, scenario).await?;
        let tree_meta = db.seed_trees_with_batch_size(trees, zkp_batch_size).await?;
        let trace = TraceWriter::new(scenario, backend.name(), &tree_meta);
        let rpc = RpcClient::new("http://127.0.0.1:1".to_string());
        let mut known_trees = HashMap::new();
        let mut ref_state_trees = HashMap::new();
        let mut ref_nullifier_trees = HashMap::new();
        for &(pk, id, paused) in trees {
            known_trees.insert(pk, (id, paused));
            ref_state_trees.insert(pk, RefStateTree::new());
            ref_nullifier_trees.insert(pk, RefNullifierTree::new());
        }
        Ok(Self {
            db,
            rpc,
            trace,
            known_trees,
            zkp_batch_size,
            committed_slots: HashSet::new(),
            ref_state_trees,
            ref_nullifier_trees,
            pending_blocks: Vec::new(),
        })
    }

    pub fn ref_nullifier_tree(&self, tree: &Pubkey) -> &RefNullifierTree {
        self.ref_nullifier_trees
            .get(tree)
            .expect("known nullifier tree")
    }

    pub fn ref_state_tree(&self, tree: &Pubkey) -> &RefStateTree {
        self.ref_state_trees.get(tree).expect("known state tree")
    }

    /// Update independent synthetic Poseidon reference trees strictly from a
    /// newly committed `SynthBlock` (skips replays of already-committed slots
    /// and failed transactions).
    fn apply_block_to_ref_trees(&mut self, sb: &SynthBlock) {
        if !self.committed_slots.insert(sb.slot) {
            return;
        }
        let mut outputs_by_tree: HashMap<Pubkey, Vec<(u64, [u8; 32])>> = HashMap::new();
        for tx in &sb.transactions {
            if tx.failed {
                continue;
            }
            for ev in &tx.events {
                if self.known_trees.contains_key(&ev.output_tree) {
                    let entry = outputs_by_tree.entry(ev.output_tree).or_default();
                    for (i, o) in ev.outputs.iter().enumerate() {
                        entry.push((ev.first_output_leaf_index + i as u64, o.utxo_hash));
                    }
                }
                for inp in &ev.inputs {
                    if let Some(nt) = self.ref_nullifier_trees.get_mut(&inp.tree) {
                        nt.record_queued(inp.input_queue_seq, inp.nullifier);
                    }
                }
            }
            for nb in &tx.nullifier_batches {
                if let Some(nt) = self.ref_nullifier_trees.get_mut(&nb.tree) {
                    let appended = u64::from(nb.zkp_batch_size) * u64::from(nb.num_update);
                    let _ = nt.apply_batch(nb.old_next_index, appended, nb.final_sequence_number());
                }
            }
        }
        for (tree, outs) in outputs_by_tree {
            if let Some(st) = self.ref_state_trees.get_mut(&tree) {
                st.apply_block_outputs(sb.slot, &outs);
            }
        }
    }

    pub async fn set_tree_meta(&mut self, trees: &[(Pubkey, u16, bool)]) -> Result<()> {
        let meta: Vec<TreeMetaJson> = self
            .db
            .seed_trees_with_batch_size(trees, self.zkp_batch_size)
            .await?;
        for &(pk, id, paused) in trees {
            self.known_trees.insert(pk, (id, paused));
            self.ref_state_trees
                .entry(pk)
                .or_insert_with(RefStateTree::new);
            self.ref_nullifier_trees
                .entry(pk)
                .or_insert_with(RefNullifierTree::new);
        }
        self.trace.push(&serde_json::json!({
            "kind": "set_tree_meta",
            "trees": meta,
            "ok": true,
        }));
        Ok(())
    }

    pub async fn pause_tree(&mut self, tree: Pubkey, paused: bool) -> Result<()> {
        let Some(&(tree_id, _)) = self.known_trees.get(&tree) else {
            bail!("pause_tree called on unknown tree {tree}");
        };
        self.db
            .pause_tree(tree, tree_id, paused, self.zkp_batch_size)
            .await?;
        self.known_trees.insert(tree, (tree_id, paused));
        self.trace.push(&serde_json::json!({
            "kind": "pause_tree",
            "tree": hex_bytes(tree.as_ref()),
            "paused": paused,
            "ok": true,
        }));
        Ok(())
    }

    pub async fn index_block(&mut self, sb: &SynthBlock) -> Result<()> {
        let (block_info, trace_block) = sb.build();
        let res = index_block_batch(self.db.conn(), &vec![block_info], &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "index_block",
            "block": trace_block,
            "ok": res.is_ok(),
        }));
        res.context("index_block_batch failed")?;
        self.apply_block_to_ref_trees(sb);
        Ok(())
    }

    /// Execute `index_block_batch` expecting an error, explicitly recording the
    /// failed `index_block` (`ok: false`) in the trace (Finding #18) and
    /// returning the error message so callers can assert the exact failure cause.
    pub async fn index_block_expect_err(&mut self, sb: &SynthBlock) -> Result<String> {
        let (block_info, trace_block) = sb.build();
        let res = index_block_batch(self.db.conn(), &vec![block_info], &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "index_block",
            "block": trace_block,
            "ok": res.is_ok(),
        }));
        match res {
            Ok(()) => bail!(
                "expected index_block at slot {} to fail, but it succeeded",
                sb.slot
            ),
            Err(e) => Ok(e.to_string()),
        }
    }

    pub async fn index_batch(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<_>) = sbs.iter().map(SynthBlock::build).unzip();
        let res = index_block_batch(self.db.conn(), &infos, &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "index_batch",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("index_block_batch failed")?;
        for sb in sbs {
            self.apply_block_to_ref_trees(sb);
        }
        Ok(())
    }

    pub async fn retry_batch(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<_>) = sbs.iter().map(SynthBlock::build).unzip();
        let res = index_block_batch(self.db.conn(), &infos, &self.rpc).await;
        self.trace.push(&serde_json::json!({
            "kind": "retry_batch",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("retry index_block_batch failed")?;
        Ok(())
    }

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
                    parse_transaction(self.db.conn(), tx, block.metadata.slot, &mut resolver)
                        .await?,
                );
            }
        }
        let merged = StateUpdate::merge_updates(updates);

        let txn = self.db.conn().begin().await?;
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

        self.pending_blocks = sbs.to_vec();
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
        let committed = std::mem::take(&mut self.pending_blocks);
        for sb in &committed {
            self.apply_block_to_ref_trees(sb);
        }
        Ok(())
    }

    pub async fn abort_uncommitted_batch(&mut self, txn: DatabaseTransaction) -> Result<()> {
        txn.rollback().await.context("rollback uncommitted batch")?;
        self.pending_blocks.clear();
        self.trace.push(&serde_json::json!({
            "kind": "abort_batch",
        }));
        Ok(())
    }

    /// Generate a real Photon `BlockInfo` snapshot on disk via `update_snapshot_helper`
    /// and restore it through `load_block_stream_from_directory_adapter` +
    /// `index_block_stream`, bounded by `SNAPSHOT_RESTORE_TIMEOUT` and using an
    /// owned RAII random temporary directory.
    pub async fn restore_snapshot_via_disk(&mut self, sbs: &[SynthBlock]) -> Result<()> {
        let (infos, trace_blocks): (Vec<_>, Vec<SourceBlockJson>) =
            sbs.iter().map(SynthBlock::build).unzip();
        let snap_dir = OwnedTempDir::create("photon-verify-snap")?;
        let adapter = Arc::new(DirectoryAdapter::from_local_directory(
            snap_dir.0.to_string_lossy().into_owned(),
        ));
        let first_parent = infos.first().map(|b| b.metadata.parent_slot).unwrap_or(0);
        let end_slot = infos.last().map(|b| b.metadata.slot).unwrap_or(0);
        let stream = futures::stream::iter([infos]);
        update_snapshot_helper(adapter.clone(), stream, first_parent, 1, 100_000)
            .await
            .context("write photon snapshot")?;

        let block_stream = load_block_stream_from_directory_adapter(adapter).await;
        let db_arc = Arc::new(self.db.conn().clone());
        let rpc_arc = Arc::new(RpcClient::new("http://127.0.0.1:1".to_string()));
        let res = tokio::time::timeout(
            SNAPSHOT_RESTORE_TIMEOUT,
            index_block_stream(block_stream, db_arc, rpc_arc, first_parent, Some(end_slot)),
        )
        .await
        .context("snapshot restore timed out after 30s")?;

        drop(snap_dir);
        self.trace.push(&serde_json::json!({
            "kind": "restore_snapshot",
            "blocks": trace_blocks,
            "ok": res.is_ok(),
        }));
        res.context("restore snapshot via index_block_stream")?;
        for sb in sbs {
            self.apply_block_to_ref_trees(sb);
        }
        Ok(())
    }

    pub async fn reopen_db(&mut self) -> Result<()> {
        self.db.reopen().await
    }

    /// Build a JSON-RPC wire request for tag queries, preserving any raw wire
    /// pagination token verbatim so Lean decides validity independently
    /// (Finding #3). When `raw_token_str` is set, deserializes through
    /// `serde_json::from_value::<GetRingsByTagsRequest>` to test Photon's real
    /// wire parser.
    fn build_tags_wire(
        &self,
        input: &TagsQueryInput,
    ) -> (
        TagsQueryJson,
        Result<GetRingsByTagsRequest, serde_json::Value>,
    ) {
        let ring_filter = input.ring_program_id.map(|prog| RingFilterJson {
            program_id: hex_bytes(prog.as_ref()),
            derived_config: hex_bytes(pda::ring_auth(&prog).0.as_ref()),
        });
        let req_json = TagsQueryJson {
            tags: input.tags.iter().map(|t| hex_bytes(t)).collect(),
            ring_filter,
            slot_filter: SlotFilterJson::from(input.slot_filter),
            pagination_token: if input.raw_token_str.is_some() {
                None
            } else {
                input.pagination_token.map(TxPosJson::from)
            },
            raw_pagination_token: input.raw_token_str.clone(),
            limit: input.limit,
            min_context_slot: input.min_context_slot,
        };

        let parsed_tok = if let Some(raw) = &input.raw_token_str {
            match serde_json::from_value::<PaginationToken>(serde_json::Value::String(raw.clone()))
            {
                Ok(t) => Some(t),
                Err(_) => {
                    return (
                        req_json,
                        Err(serde_json::json!({
                            "ok": false,
                            "error_kind": "invalid_pagination_token",
                        })),
                    );
                }
            }
        } else {
            input.pagination_token
        };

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
                let res = get_shielded_transactions_by_tags(self.db.conn(), wire).await;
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
        let res = get_shielded_transactions_by_tags(self.db.conn(), wire).await;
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
        let req_json = NullifiersQueryJson {
            nullifiers: input.nullifiers.iter().map(|n| hex_bytes(n)).collect(),
            slot_filter: SlotFilterJson::from(input.slot_filter),
            pagination_token: if input.raw_token_str.is_some() {
                None
            } else {
                input.pagination_token.map(TxPosJson::from)
            },
            raw_pagination_token: input.raw_token_str.clone(),
            limit: input.limit,
            min_context_slot: input.min_context_slot,
        };
        let parsed_tok = if let Some(raw) = &input.raw_token_str {
            match serde_json::from_value::<PaginationToken>(serde_json::Value::String(raw.clone()))
            {
                Ok(t) => Some(t),
                Err(_) => {
                    self.trace.push(&serde_json::json!({
                        "kind": "query_by_nullifiers",
                        "request": req_json,
                        "actual": { "ok": false, "error_kind": "invalid_pagination_token" },
                    }));
                    return None;
                }
            }
        } else {
            input.pagination_token
        };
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
        let res = get_shielded_transactions_by_nullifiers(self.db.conn(), wire).await;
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
            self.db.conn(),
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
                let res = get_encrypted_utxos_by_tags(self.db.conn(), wire).await;
                self.trace.push(&serde_json::json!({
                    "kind": "query_encrypted_utxos",
                    "request": req_json,
                    "actual": encode_utxo_page_result(&res),
                }));
                res.ok()
            }
        }
    }

    /// Query `getNullifierQueueElements` and record exact typed outcome.
    pub async fn check_nullifier_queue(&mut self, tree: Pubkey, start_seq: u64, limit: u64) {
        let actual = match Limit::new(limit) {
            Err(_) => serde_json::json!({
                "ok": false,
                "error_kind": "invalid_limit",
            }),
            Ok(lim) => {
                let res = get_nullifier_queue_elements(
                    self.db.conn(),
                    GetNullifierQueueElementsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        start_seq,
                        limit: lim,
                    },
                )
                .await;
                match res {
                    Err(ref e) => encode_error(e),
                    Ok(resp) => serde_json::json!({
                        "ok": true,
                        "context_slot": resp.context.slot,
                        "elements": resp.elements.iter().map(|e| serde_json::json!({
                            "seq": e.seq,
                            "value": hex_bytes(&e.value.0),
                        })).collect::<Vec<_>>(),
                    }),
                }
            }
        };
        self.trace.push(&serde_json::json!({
            "kind": "check_nullifier_queue",
            "tree": hex_bytes(tree.as_ref()),
            "start_seq": start_seq,
            "limit": limit,
            "actual": actual,
        }));
    }

    /// Query `getMerkleProofs` against a `RootIndexCache` seeded SOLELY from the
    /// independent synthetic `RefStateTree` (NEVER reading Photon's DB and NEVER
    /// hardcoding root index 42), recording the full proof + independent
    /// reference root/index/paths for Lean to verify (Findings #4, #5, #8, #19).
    pub async fn check_merkle_proofs(&mut self, tree: Pubkey, leaves: &[[u8; 32]]) {
        let (cache, ref_root, ref_root_index, ref_paths) =
            if let Some(ref_tree) = self.ref_state_trees.get(&tree) {
                let entries = ref_tree.history_entries();
                let cache = RootIndexCache::with_roots(tree, entries);
                let paths: Option<Vec<Vec<String>>> = leaves
                    .iter()
                    .map(|l| {
                        let idx = ref_tree.unique_leaf_index(l)?;
                        Some(
                            ref_tree
                                .proof_path(idx)
                                .into_iter()
                                .map(|h| hex_bytes(&h))
                                .collect(),
                        )
                    })
                    .collect();
                (
                    cache,
                    Some(hex_bytes(&ref_tree.root())),
                    Some(ref_tree.root_index()),
                    paths.unwrap_or_default(),
                )
            } else {
                (RootIndexCache::new(), None, None, Vec::new())
            };

        let res = get_merkle_proofs(
            self.db.conn(),
            &self.rpc,
            &cache,
            GetMerkleProofsRequest {
                tree_account: SerializablePubkey::from(tree),
                leaves: leaves.iter().copied().map(Hash::from).collect(),
            },
        )
        .await;

        let actual = match res {
            Err(ref e) => encode_error(e),
            Ok(resp) => {
                let proofs = resp
                    .proofs
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "leaf": hex_bytes(&p.leaf.0),
                            "leaf_index": p.leaf_index,
                            "root": hex_bytes(&p.root.0),
                            "root_seq": p.root_seq,
                            "root_index": p.root_index,
                            "path": p.path.iter().map(|h| hex_bytes(&h.0)).collect::<Vec<_>>(),
                            "tree_kind": p.merkle_context.tree_type,
                            "tree": hex_bytes(p.merkle_context.tree.0.as_ref()),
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
            "ref_root": ref_root,
            "ref_root_index": ref_root_index,
            "ref_paths": ref_paths,
            "actual": actual,
        }));
    }

    /// Query `getNonInclusionProofs` and emit full proof metadata + independent
    /// reference root & 40-element Poseidon paths from `RefNullifierTree`
    /// (Findings #5, #6, #7, #19).
    pub async fn check_non_inclusion(&mut self, tree: Pubkey, leaves: &[[u8; 32]]) {
        let (ref_root, ref_paths) = if let Some(ref_nt) = self.ref_nullifier_trees.get(&tree) {
            let paths: Option<Vec<Vec<String>>> = leaves
                .iter()
                .map(|l| {
                    Some(
                        ref_nt
                            .non_inclusion_path(l)?
                            .into_iter()
                            .map(|h| hex_bytes(&h))
                            .collect(),
                    )
                })
                .collect();
            (Some(hex_bytes(&ref_nt.root())), paths.unwrap_or_default())
        } else {
            (None, Vec::new())
        };

        let res = get_non_inclusion_proofs(
            self.db.conn(),
            GetNonInclusionProofsRequest {
                tree_account: SerializablePubkey::from(tree),
                leaves: leaves.iter().copied().map(Hash::from).collect(),
            },
        )
        .await;

        let actual = match res {
            Err(ref e) => encode_error(e),
            Ok(resp) => {
                let proofs = resp
                    .proofs
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "leaf": hex_bytes(&p.leaf.0),
                            "low_element": hex_bytes(&p.low_element.0),
                            "low_element_index": p.low_element_index,
                            "high_element": hex_bytes(&p.high_element.0),
                            "high_element_index": p.high_element_index,
                            "root": hex_bytes(&p.root.0),
                            "root_seq": p.root_seq,
                            "root_index": p.root_index,
                            "path": p.path.iter().map(|h| hex_bytes(&h.0)).collect::<Vec<_>>(),
                            "tree_kind": p.merkle_context.tree_type,
                            "tree": hex_bytes(p.merkle_context.tree.0.as_ref()),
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
            "ref_root": ref_root,
            "ref_paths": ref_paths,
            "actual": actual,
        }));
    }

    pub async fn finish(self) -> TraceWriter {
        let trace = self.trace;
        if let Err(err) = self.db.cleanup().await {
            crate::db::record_cleanup_error(format!("{err:#}"));
        }
        trace
    }
}

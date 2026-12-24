//! Schema-v1 JSONL trace encoder matching `verification/photon/lean/Photon/Trace.lean`.
//!
//! Preserves:
//! - Explicit `schema_version: 1` on `init` (Finding #28).
//! - Raw wire `raw_pagination_token: Option<String>` strings (Finding #3).
//! - Nullable `event_index: Option<u16>` on `ShieldedEventViewJson` and BOTH
//!   wrapper + nested `event_index` on signature lookup (Finding #27).
//! - Typed `error_kind` on every failing query, proof, and queue call (Finding #19).

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::{Context as _, Result};
use photon_indexer::api::error::PhotonApiError;
use serde::Serialize;
use spr_indexer_api::{
    Context, EncryptedUtxoMatch, GetEncryptedUtxosByTagsResponse,
    GetShieldedTransactionsBySignatureResponse, GetShieldedTransactionsByTagsResponse,
    IndexedShieldedTransaction, PaginationToken, RingsMessage, RingsOutputSlot,
    ShieldedTransaction, SlotFilter, TransactionEvents, TransactionOutputs,
};

pub const TRACE_SCHEMA_VERSION: u32 = 1;

pub fn hex_bytes(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[derive(Debug, Clone, Serialize)]
pub struct TreeMetaJson {
    pub pubkey: String,
    pub tree_id: u16,
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputSpecJson {
    pub output_index: u16,
    pub output_tree: String,
    pub leaf_index: u64,
    pub view_tag: String,
    pub utxo_hash: String,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageSpecJson {
    pub message_index: u16,
    pub view_tag: String,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NullifierSpecJson {
    pub input_index: u16,
    pub nullifier_tree: String,
    pub input_queue_seq: u64,
    pub nullifier: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventSpecJson {
    pub event_index: u16,
    pub ring_config: Option<String>,
    pub source_instruction_tag: u8,
    pub output_tree: String,
    pub first_output_leaf_index: u64,
    pub tx_viewing_pk: Option<String>,
    pub salt: Option<String>,
    pub proofless: bool,
    pub outputs: Vec<OutputSpecJson>,
    pub messages: Vec<MessageSpecJson>,
    pub nullifiers: Vec<NullifierSpecJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RingRegSpecJson {
    pub ring_config: String,
    pub program_id: String,
    pub authority: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NullifierBatchSpecJson {
    pub tree: String,
    pub new_root: String,
    pub zkp_batch_size: u64,
    pub num_update: u32,
    pub old_next_index: u64,
    pub sequence_number: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceTxJson {
    pub signature: String,
    pub failed: bool,
    pub events: Vec<EventSpecJson>,
    pub ring_registrations: Vec<RingRegSpecJson>,
    pub nullifier_batches: Vec<NullifierBatchSpecJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceBlockJson {
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: i64,
    pub transactions: Vec<SourceTxJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TxPosJson {
    pub slot: u64,
    pub signature: String,
}

impl From<PaginationToken> for TxPosJson {
    fn from(tok: PaginationToken) -> Self {
        Self {
            slot: tok.slot(),
            signature: hex_bytes(tok.signature().as_ref()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotFilterJson {
    pub gt: Option<u64>,
    pub gte: Option<u64>,
    pub lt: Option<u64>,
    pub lte: Option<u64>,
}

impl From<SlotFilter> for SlotFilterJson {
    fn from(sf: SlotFilter) -> Self {
        Self {
            gt: sf.gt,
            gte: sf.gte,
            lt: sf.lt,
            lte: sf.lte,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RingFilterJson {
    pub program_id: String,
    pub derived_config: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TagsQueryJson {
    pub tags: Vec<String>,
    pub ring_filter: Option<RingFilterJson>,
    pub slot_filter: SlotFilterJson,
    pub pagination_token: Option<TxPosJson>,
    pub raw_pagination_token: Option<String>,
    pub limit: u64,
    pub min_context_slot: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NullifiersQueryJson {
    pub nullifiers: Vec<String>,
    pub slot_filter: SlotFilterJson,
    pub pagination_token: Option<TxPosJson>,
    pub raw_pagination_token: Option<String>,
    pub limit: u64,
    pub min_context_slot: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextJson {
    pub slot: u64,
    pub block_time: i64,
}

impl From<Context> for ContextJson {
    fn from(c: Context) -> Self {
        Self {
            slot: c.slot,
            block_time: c.block_time,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputSlotViewJson {
    pub view_tag: String,
    pub hash: String,
    pub tree: String,
    pub tree_id: u16,
    pub leaf_index: u64,
    pub payload: String,
}

impl From<&RingsOutputSlot> for OutputSlotViewJson {
    fn from(s: &RingsOutputSlot) -> Self {
        Self {
            view_tag: hex_bytes(&s.view_tag.0),
            hash: hex_bytes(&s.output_context.hash.0),
            tree: hex_bytes(s.output_context.tree.0.as_ref()),
            tree_id: s.output_context.tree_id,
            leaf_index: s.output_context.leaf_index,
            payload: hex_bytes(&s.payload.0),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageViewJson {
    pub view_tag: String,
    pub payload: String,
}

impl From<&RingsMessage> for MessageViewJson {
    fn from(m: &RingsMessage) -> Self {
        Self {
            view_tag: hex_bytes(&m.view_tag.0),
            payload: hex_bytes(&m.payload.0),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShieldedEventViewJson {
    pub slot: u64,
    pub signature: String,
    /// Preserves `Option<u16>` verbatim (never collapsed with `unwrap_or(0)`).
    pub event_index: Option<u16>,
    pub tx_viewing_pk: Option<String>,
    pub salt: Option<String>,
    pub output_slots: Vec<OutputSlotViewJson>,
    pub messages: Vec<MessageViewJson>,
    pub nullifiers: Vec<String>,
    pub proofless: bool,
    pub ring_config: Option<String>,
    pub ring_program_id: Option<String>,
}

impl From<&ShieldedTransaction> for ShieldedEventViewJson {
    fn from(tx: &ShieldedTransaction) -> Self {
        Self {
            slot: tx.slot,
            signature: hex_bytes(tx.tx_signature.0.as_ref()),
            event_index: tx.event_index,
            tx_viewing_pk: tx.tx_viewing_pk.as_ref().map(|b| hex_bytes(&b.0)),
            salt: tx.salt.as_ref().map(|b| hex_bytes(&b.0)),
            output_slots: tx
                .output_slots
                .iter()
                .map(OutputSlotViewJson::from)
                .collect(),
            messages: tx.messages.iter().map(MessageViewJson::from).collect(),
            nullifiers: tx.nullifiers.iter().map(|n| hex_bytes(&n.0)).collect(),
            proofless: tx.proofless,
            ring_config: tx.ring_config.map(|p| hex_bytes(p.0.as_ref())),
            ring_program_id: tx.ring_program_id.map(|p| hex_bytes(p.0.as_ref())),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexedEventEntryJson {
    pub event_index: u16,
    pub transaction: ShieldedEventViewJson,
}

impl From<&IndexedShieldedTransaction> for IndexedEventEntryJson {
    fn from(it: &IndexedShieldedTransaction) -> Self {
        Self {
            event_index: it.event_index,
            transaction: ShieldedEventViewJson::from(&it.transaction),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TxEventsViewJson {
    pub slot: u64,
    pub signature: String,
    pub events: Vec<ShieldedEventViewJson>,
}

impl From<&TransactionEvents<ShieldedTransaction>> for TxEventsViewJson {
    fn from(item: &TransactionEvents<ShieldedTransaction>) -> Self {
        Self {
            slot: item.slot,
            signature: hex_bytes(item.signature.0.as_ref()),
            events: item
                .events
                .iter()
                .map(ShieldedEventViewJson::from)
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EncryptedUtxoViewJson {
    pub slot: u64,
    pub signature: String,
    pub output_slot: OutputSlotViewJson,
    pub tx_viewing_pk: Option<String>,
    pub salt: Option<String>,
}

impl From<&EncryptedUtxoMatch> for EncryptedUtxoViewJson {
    fn from(m: &EncryptedUtxoMatch) -> Self {
        Self {
            slot: m.slot,
            signature: hex_bytes(m.tx_signature.0.as_ref()),
            output_slot: OutputSlotViewJson::from(&m.output_slot),
            tx_viewing_pk: m.tx_viewing_pk.as_ref().map(|b| hex_bytes(&b.0)),
            salt: m.salt.as_ref().map(|b| hex_bytes(&b.0)),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TxOutputsViewJson {
    pub slot: u64,
    pub signature: String,
    pub outputs: Vec<EncryptedUtxoViewJson>,
}

impl From<&TransactionOutputs<EncryptedUtxoMatch>> for TxOutputsViewJson {
    fn from(item: &TransactionOutputs<EncryptedUtxoMatch>) -> Self {
        Self {
            slot: item.slot,
            signature: hex_bytes(item.signature.0.as_ref()),
            outputs: item
                .outputs
                .iter()
                .map(EncryptedUtxoViewJson::from)
                .collect(),
        }
    }
}

pub fn encode_error(err: &PhotonApiError) -> serde_json::Value {
    match err {
        PhotonApiError::MinimumContextSlot { context_slot } => serde_json::json!({
            "ok": false,
            "error_kind": "minimum_context_slot",
            "context_slot": context_slot,
        }),
        PhotonApiError::RecordNotFound(msg) if msg.contains("No data has been indexed") => {
            serde_json::json!({
                "ok": false,
                "error_kind": "no_data_indexed",
            })
        }
        PhotonApiError::RecordNotFound(_) => serde_json::json!({
            "ok": false,
            "error_kind": "record_not_found",
        }),
        PhotonApiError::InvalidPubkey { .. } => serde_json::json!({
            "ok": false,
            "error_kind": "invalid_pubkey",
        }),
        PhotonApiError::StaleRoot(_) => serde_json::json!({
            "ok": false,
            "error_kind": "stale_root",
        }),
        PhotonApiError::ValidationError(msg) if msg.contains("precedes the indexed history") => {
            serde_json::json!({
                "ok": false,
                "error_kind": "history_precedes_indexed",
            })
        }
        PhotonApiError::ValidationError(_) => serde_json::json!({
            "ok": false,
            "error_kind": "validation_error",
        }),
        PhotonApiError::UnexpectedError(_) => serde_json::json!({
            "ok": false,
            "error_kind": "unexpected_error",
        }),
        other => serde_json::json!({
            "ok": false,
            "error_kind": format!("unclassified:{other}"),
        }),
    }
}

pub fn encode_tx_page_result(
    res: &Result<GetShieldedTransactionsByTagsResponse, PhotonApiError>,
) -> serde_json::Value {
    match res {
        Err(e) => encode_error(e),
        Ok(page) => serde_json::json!({
            "ok": true,
            "context": ContextJson::from(page.context),
            "output_tree_id": page.output_tree_id,
            "data": page.data.iter().map(TxEventsViewJson::from).collect::<Vec<_>>(),
            "pagination_token": page.pagination_token.map(TxPosJson::from),
        }),
    }
}

pub fn encode_utxo_page_result(
    res: &Result<GetEncryptedUtxosByTagsResponse, PhotonApiError>,
) -> serde_json::Value {
    match res {
        Err(e) => encode_error(e),
        Ok(page) => serde_json::json!({
            "ok": true,
            "context": ContextJson::from(page.context),
            "output_tree_id": page.output_tree_id,
            "data": page.data.iter().map(TxOutputsViewJson::from).collect::<Vec<_>>(),
            "pagination_token": page.pagination_token.map(TxPosJson::from),
        }),
    }
}

pub fn encode_sig_lookup_result(
    res: &Result<GetShieldedTransactionsBySignatureResponse, PhotonApiError>,
) -> serde_json::Value {
    match res {
        Err(e) => encode_error(e),
        Ok(resp) => serde_json::json!({
            "ok": true,
            "context": ContextJson::from(resp.context),
            "output_tree_id": resp.output_tree_id,
            "events": resp
                .transactions
                .iter()
                .map(IndexedEventEntryJson::from)
                .collect::<Vec<_>>(),
        }),
    }
}

pub struct TraceWriter {
    lines: Vec<String>,
}

impl TraceWriter {
    pub fn from_lines(lines: Vec<String>) -> Self {
        Self { lines }
    }

    pub fn new(scenario: &str, backend: &str, known_trees: &[TreeMetaJson]) -> Self {
        let mut w = Self { lines: Vec::new() };
        w.push(&serde_json::json!({
            "schema_version": TRACE_SCHEMA_VERSION,
            "kind": "init",
            "scenario": scenario,
            "backend": backend,
            "known_trees": known_trees,
        }));
        w
    }

    pub fn push(&mut self, value: &serde_json::Value) {
        self.lines
            .push(serde_json::to_string(value).expect("serialize trace event"));
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn write_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create trace dir {}", parent.display()))?;
        }
        let file =
            File::create(path).with_context(|| format!("create trace file {}", path.display()))?;
        let mut out = BufWriter::new(file);
        for line in &self.lines {
            writeln!(out, "{line}")?;
        }
        out.flush()?;
        Ok(())
    }
}

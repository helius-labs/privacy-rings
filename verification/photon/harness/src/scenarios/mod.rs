//! Modular conformance scenario registry organized by PR review group:
//! - `core`: Default-ring tag history, ordering, pagination & wire token vectors
//! - `history` (Group A): Ring selection, live D1, multi-page nullifier & UTXO pagination
//! - `checkpoints` (Group B): Scope-preserving checkpoints, tree rotation, split-scan
//! - `ingestion` (Group C): Replay, batch grouping, abort/restart, concurrency/D2, S18 rollback
//! - `snapshots` (Group D): Clean empty-DB restore & multi-prefix interrupted recovery
//! - `state_proofs` (Group E): Independent Poseidon state Merkle proofs, root history, duplicate hashes
//! - `nullifier_proofs` (Group F): Real nullifier batch updates, cascades, replays, gaps, non-inclusion

pub mod checkpoints;
pub mod core;
pub mod history;
pub mod ingestion;
pub mod nullifier_proofs;
pub mod snapshots;
pub mod state_proofs;

use std::path::Path;

use anyhow::Result;
use solana_pubkey::Pubkey;

use crate::db::BackendConfig;
use crate::manifest::{verify_manifest_coverage, EXPECTED_SCENARIOS};
use crate::trace::TraceWriter;

pub fn tree_a() -> Pubkey {
    Pubkey::new_from_array([0x31; 32])
}
pub fn tree_b() -> Pubkey {
    Pubkey::new_from_array([0x32; 32])
}
pub fn ring_prog_a() -> Pubkey {
    Pubkey::new_from_array([0xA1; 32])
}
pub fn ring_prog_b() -> Pubkey {
    Pubkey::new_from_array([0xA2; 32])
}
pub fn ring_authority() -> Pubkey {
    Pubkey::new_from_array([0xAA; 32])
}
pub fn default_trees() -> [(Pubkey, u16, bool); 2] {
    [(tree_a(), 1, false), (tree_b(), 2, false)]
}

/// Generate every conformance trace listed in `manifest::EXPECTED_SCENARIOS`
/// against `backend`, verifying exact manifest coverage before returning.
pub async fn generate_all_fixtures(
    backend: &BackendConfig,
    out_dir: &Path,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut traces: Vec<(&str, TraceWriter)> = Vec::new();

    // Core
    traces.push(("s01_empty_history", core::s01_empty_history(backend).await?));
    traces.push((
        "s02_empty_blocks_and_skipped_slots",
        core::s02_empty_blocks_and_skipped_slots(backend).await?,
    ));
    traces.push((
        "s03_same_slot_sig_order_and_base58",
        core::s03_same_slot_sig_order_and_base58(backend).await?,
    ));
    traces.push((
        "s04_multi_event_tx_and_siblings",
        core::s04_multi_event_tx_and_siblings(backend).await?,
    ));
    traces.push((
        "s05_repeated_and_multi_tags_and_messages",
        core::s05_repeated_and_multi_tags_and_messages(backend).await?,
    ));
    traces.push((
        "s07_failed_txs_and_noise",
        core::s07_failed_txs_and_noise(backend).await?,
    ));
    traces.push((
        "s12_pagination_edges_and_invalid_tokens",
        core::s12_pagination_edges_and_invalid_tokens(backend).await?,
    ));

    // Group A: History & ring filtering
    traces.push((
        "s06_multi_ring_and_visibility",
        history::s06_multi_ring_and_visibility(backend).await?,
    ));
    traces.push((
        "s15_nullifiers_multi_tree_and_resume",
        history::s15_nullifiers_multi_tree_and_resume(backend).await?,
    ));

    // Group B: Wallet checkpoints
    traces.push((
        "s13_concurrent_ingestion_between_pages",
        checkpoints::s13_concurrent_ingestion_between_pages(backend).await?,
    ));
    traces.push((
        "s14_wallet_sync_checkpoints_and_min_ctx",
        checkpoints::s14_wallet_sync_checkpoints_and_min_ctx(backend).await?,
    ));

    // Group C: Ingestion & concurrency
    traces.push((
        "s08_duplicate_replay_and_retries",
        ingestion::s08_duplicate_replay_and_retries(backend).await?,
    ));
    let (single, grouped) = ingestion::s09_batch_partition_equivalence(backend).await?;
    traces.push(("s09_batch_partition_single", single));
    traces.push(("s09_batch_partition_grouped", grouped));
    traces.push((
        "s10_abort_and_restart_after_commit",
        ingestion::s10_abort_and_restart_after_commit(backend).await?,
    ));
    traces.push((
        "s11_concurrent_reads_during_ingestion",
        ingestion::s11_concurrent_reads_during_ingestion(backend).await?,
    ));
    traces.push((
        "s18_index_block_batch_atomic_rollback",
        ingestion::s18_index_block_batch_atomic_rollback(backend).await?,
    ));

    // Group D: Snapshot recovery
    let snap_traces = snapshots::s17_snapshot_recovery_suite(backend).await?;
    for (id, tw) in snap_traces {
        traces.push((id, tw));
    }

    // Group E: State Merkle proofs
    traces.push((
        "s16_state_merkle_proofs_and_root_history",
        state_proofs::s16_state_merkle_proofs_and_root_history(backend).await?,
    ));

    // Group F: Indexed nullifier tree batches & cascades
    traces.push((
        "s19_nullifier_tree_batches_and_cascades",
        nullifier_proofs::s19_nullifier_tree_batches_and_cascades(backend).await?,
    ));

    let ids: Vec<String> = traces.iter().map(|(id, _)| (*id).to_string()).collect();
    verify_manifest_coverage("scenario", EXPECTED_SCENARIOS, &ids)?;

    let mut paths = Vec::with_capacity(traces.len());
    for (id, tw) in traces {
        let p = out_dir.join(format!("{}_{id}.jsonl", backend.name()));
        tw.write_to(&p)?;
        paths.push(p.to_string_lossy().into_owned());
    }
    Ok((ids, paths))
}

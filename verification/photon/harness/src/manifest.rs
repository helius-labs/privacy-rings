//! Reviewed coverage manifest for conformance scenarios and mutation controls
//! (Finding #22).
//!
//! CI and `verify.sh` verify that EVERY expected scenario ID and EVERY expected
//! mutation ID executed with no omissions, duplicates, or init-only traces.

use std::collections::BTreeSet;

use anyhow::{bail, Result};

/// All conformance scenarios executed on BOTH SQLite WAL and PostgreSQL.
pub const EXPECTED_SCENARIOS: &[&str] = &[
    // Core (tag pagination, ordering, wire tokens)
    "s01_empty_history",
    "s02_empty_blocks_and_skipped_slots",
    "s03_same_slot_sig_order_and_base58",
    "s04_multi_event_tx_and_siblings",
    "s05_repeated_and_multi_tags_and_messages",
    "s07_failed_txs_and_noise",
    "s12_pagination_edges_and_invalid_tokens",
    // Group A (history endpoints, ring selection, multi-page nullifiers & UTXOs, live D1)
    "s06_multi_ring_and_visibility",
    "s15_nullifiers_multi_tree_and_resume",
    // Group B (scope-preserving checkpoints, tree rotation, concurrent split-scan)
    "s13_concurrent_ingestion_between_pages",
    "s14_wallet_sync_checkpoints_and_min_ctx",
    // Group C (ingestion replay, grouping, abort/restart, concurrency + live D2, S18 failed write)
    "s08_duplicate_replay_and_retries",
    "s09_batch_partition_single",
    "s09_batch_partition_grouped",
    "s10_abort_and_restart_after_commit",
    "s11_concurrent_reads_during_ingestion",
    "s18_index_block_batch_atomic_rollback",
    // Group D (clean & multi-point interrupted snapshot recovery)
    "s17_snapshot_live_baseline",
    "s17_snapshot_clean_restore_and_suffix",
    "s17_snapshot_restore_interrupted_p1_and_suffix",
    "s17_snapshot_restore_interrupted_p2_and_suffix",
    // Group E (independent state Merkle proofs, root history, duplicate hash rejection)
    "s16_state_merkle_proofs_and_root_history",
    // Group F (real nullifier tree batch updates, cascades, replays, gaps, non-inclusion proofs)
    "s19_nullifier_tree_batches_and_cascades",
];

/// All isolated mutation negative controls (M01..M12 core/history/checkpoint +
/// M13..M20 Merkle/nullifier/snapshot/concurrency field-corruption controls).
pub const EXPECTED_MUTATIONS: &[&str] = &[
    "M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10", "M11", "M12", "M13",
    "M14", "M15", "M16", "M17", "M18", "M19", "M20",
];

pub fn verify_manifest_coverage(kind: &str, expected: &[&str], actual: &[String]) -> Result<()> {
    if expected.is_empty() {
        bail!("{kind} manifest is empty");
    }
    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for id in actual {
        if !seen.insert(id.as_str()) {
            duplicates.push(id.clone());
        }
    }
    if !duplicates.is_empty() {
        bail!("duplicate {kind} IDs executed: {duplicates:?}");
    }
    let exp_set: BTreeSet<&str> = expected.iter().copied().collect();
    let missing: Vec<&str> = exp_set.difference(&seen).copied().collect();
    let unexpected: Vec<&str> = seen.difference(&exp_set).copied().collect();
    if !missing.is_empty() || !unexpected.is_empty() {
        bail!(
            "{kind} manifest mismatch: missing={missing:?}, unexpected={unexpected:?} (expected {}, got {})",
            expected.len(),
            actual.len()
        );
    }
    Ok(())
}

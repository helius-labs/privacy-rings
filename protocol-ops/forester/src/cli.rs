use clap::{Parser, Subcommand};
use solana_pubkey::Pubkey;

use crate::run::DEFAULT_PROOF_CONCURRENCY;

pub fn default_tree() -> Pubkey {
    spr_interface::pda::tree(0)
}

#[derive(Parser)]
#[clap(author, version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Start the forester worker.
    Start,
    /// Print read-only SPP tree, nullifier-queue, and forester status.
    Info {
        /// Pool tree to inspect (defaults to the SPP devnet tree).
        #[arg(long, default_value_t = default_tree())]
        tree: Pubkey,
        /// Emit a machine-readable JSON object instead of the human-readable
        /// report (for monitoring / gating a forester run, e.g. via `jq`).
        #[arg(long)]
        json: bool,
    },
    /// Prove and submit ready nullifier-tree zkp-batches and close reclaimable
    /// nullifier PDAs. Reads RPC_URL, PHOTON_URL and PAYER from the
    /// environment. FORESTER_KEYS_DIR selects local gnark proving; otherwise
    /// PROVER_URL selects the remote service.
    Run {
        /// Pool tree whose nullifier queue to drain.
        #[arg(long, default_value_t = default_tree())]
        tree: Pubkey,
        /// Forester smart-account settings account. The vault at
        /// `--account-index` is the tree's `forester_authority`; the PAYER key
        /// signs as a member of this smart account. Required unless `--dry-run`.
        #[arg(long)]
        settings: Option<Pubkey>,
        /// Vault index within the forester smart-account settings.
        #[arg(long, default_value_t = 0)]
        account_index: u8,
        /// Stop after submitting at most N zkp-batches (default: all ready).
        #[arg(long)]
        max_batches: Option<u64>,
        /// After draining, keep polling for newly-ready batches instead of
        /// exiting.
        #[arg(long)]
        watch: bool,
        /// Seconds between polls in `--watch` mode.
        #[arg(long, default_value_t = 10)]
        poll_secs: u64,
        /// Preflight only: read the tree, fetch queued values from photon,
        /// reconstruct the reference tree, and verify the root matches on-chain
        /// — without proving or submitting.
        #[arg(long)]
        dry_run: bool,
        /// Serve Prometheus metrics on `host:port`, e.g. 0.0.0.0:9999. Omitted
        /// serves nothing. Names come from protocol-ops/forester/metrics-contract.json.
        #[arg(long)]
        metrics_address: Option<String>,
        /// Zkp-batch proofs to run at once.
        ///
        /// Each proof clears one zkp-batch of nullifiers and takes about a
        /// minute, so this sets how fast spends can be absorbed. Bounded in
        /// practice by the prover fleet's memory (~15GB per batch proof), not by
        /// the forester.
        #[arg(long, default_value_t = DEFAULT_PROOF_CONCURRENCY)]
        proof_concurrency: usize,
        #[arg(long)]
        client_proof_data: bool,
        /// Disable automatic closing of reclaimable nullifier PDAs.
        #[arg(long)]
        no_close_pdas: bool,
    },
    /// One-shot repair command to close nullifier PDAs below the tree's
    /// `close_before_index` and return their rent to the tree. Reads RPC_URL,
    /// PHOTON_URL, and PAYER (smart-account member, fee payer) from the
    /// environment.
    CloseNullifierPdas {
        /// Pool tree whose closable nullifier PDAs to close.
        #[arg(long, default_value_t = default_tree())]
        tree: Pubkey,
        /// Forester smart-account settings account. The vault at
        /// `--account-index` is the tree's `forester_authority`; the PAYER key
        /// signs as a member of this smart account.
        #[arg(long)]
        settings: Pubkey,
        /// Vault index within the forester smart-account settings.
        #[arg(long, default_value_t = 0)]
        account_index: u8,
        /// Explicit first Photon queue sequence to scan (sequences start at 1).
        /// Bypasses the `live_nullifier_pdas` shortcut so trees with older
        /// undercounted PDAs can be repaired.
        #[arg(long)]
        from_seq: Option<u64>,
    },
}

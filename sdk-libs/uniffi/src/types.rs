//! The wallet's records and enums, declared again so they cross the boundary.
//! Each declaration must match `spr-wallet`'s, or this crate does not compile.

use std::collections::HashMap;

pub use spr_wallet::{
    ActivityEntry, ActivityKind, CacheTarget, MintConfig, Operation, Output, OutputOpening,
    ProverTeeNetwork, RegistrationStatus, SpendLimit, SpendableNote, TokenBalance,
    TransactionLookup, TransactionLookupStatus, TransactionOutput, TransportRequest,
    TransportResponse, UnresolvedAssets, WalletConfig, WalletKeys, WalletOverview,
};

/// Where the wallet reads chain state and has its transactions proved.
#[uniffi::remote(Record)]
pub struct WalletConfig {
    pub rpc_url: String,
    pub indexer_url: String,
    /// The prover of every spend and merge, asked through the transport.
    pub prover_url: String,
    /// The network whose signed prover policy applies. Required unless
    /// `prover_url` is loopback.
    #[uniffi(default = None)]
    pub prover_tee_network: Option<ProverTeeNetwork>,
    #[uniffi(default = None)]
    pub prover_sync_only: Option<bool>,
    /// The most UTXOs a spend takes, 1 to 40; 40 when `None`.
    #[uniffi(default = None)]
    pub max_spend_inputs: Option<u32>,
    /// For how long a spend may select from the last read.
    #[uniffi(default = None)]
    pub reuse_notes_ms: Option<u64>,
    /// The SPL mints the wallet holds; `None` holds every registered mint.
    #[uniffi(default = None)]
    pub mints: Option<Vec<MintConfig>>,
    #[uniffi(default = None)]
    pub priority_fee_lamports: Option<u64>,
}

#[uniffi::remote(Record)]
pub struct MintConfig {
    pub mint: String,
    pub token_program: String,
}

#[uniffi::remote(Enum)]
pub enum ProverTeeNetwork {
    Mainnet,
    Devnet,
}

/// The wallet's nullifier and viewing keys. Store them as a secret.
#[uniffi::remote(Record)]
pub struct WalletKeys {
    pub viewing_private_key: Vec<u8>,
    pub viewing_public_key: Vec<u8>,
    pub nullifier_private_key: Vec<u8>,
    pub nullifier_public_key: Vec<u8>,
}

#[uniffi::remote(Enum)]
pub enum RegistrationStatus {
    NotRegistered,
    Registered,
    /// The registry holds other keys for this account.
    Conflict,
}

/// One HTTP request of the wallet.
#[uniffi::remote(Record)]
pub struct TransportRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// The most bytes the response body may hold, when the caller bounds it.
    pub max_response_bytes: Option<u32>,
    /// The bound on the request, in milliseconds.
    pub timeout_ms: Option<u32>,
}

/// The server's response, whatever its status.
#[uniffi::remote(Record)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[uniffi::remote(Record)]
pub struct WalletOverview {
    pub balances: Vec<TokenBalance>,
    pub activity: Vec<ActivityEntry>,
    /// The assets of UTXOs the read could not count.
    pub unresolved_assets: UnresolvedAssets,
}

#[uniffi::remote(Record)]
pub struct UnresolvedAssets {
    pub asset_ids: Vec<u64>,
    pub mints: Vec<String>,
}

#[uniffi::remote(Record)]
pub struct TokenBalance {
    /// `None` for SOL. Amounts are in base units.
    pub mint: Option<String>,
    pub amount: u64,
    pub notes: u64,
    /// The part of `amount` that prepared transactions hold.
    pub reserved: u64,
    pub limits: Vec<SpendLimit>,
}

/// The most one spend with `outputs` outputs can move.
#[uniffi::remote(Record)]
pub struct SpendLimit {
    pub outputs: u64,
    pub amount: u64,
}

#[uniffi::remote(Enum)]
pub enum ActivityKind {
    Deposit,
    Received,
    Sent,
    Withdrawal,
    SelfTransfer,
}

#[uniffi::remote(Record)]
pub struct ActivityEntry {
    pub kind: ActivityKind,
    pub mint: Option<String>,
    pub amount: u64,
    pub signature: String,
    pub slot: u64,
    /// Unix seconds, when the RPC had the block's time.
    pub block_time: Option<i64>,
    pub recipients: Vec<String>,
    /// The pool's asset id: 1 for SOL.
    pub index: u64,
}

#[uniffi::remote(Enum)]
pub enum TransactionLookupStatus {
    Ready,
    PendingIndexing,
    NotFound,
    Incomplete,
}

#[uniffi::remote(Record)]
pub struct TransactionOutput {
    pub recipient: String,
    pub mint: Option<String>,
    pub amount: u64,
    pub is_public: bool,
}

/// What one signature did to the wallet.
#[uniffi::remote(Record)]
pub struct TransactionLookup {
    pub status: TransactionLookupStatus,
    pub entries: Vec<ActivityEntry>,
    pub outputs: Vec<TransactionOutput>,
    pub slot: Option<u64>,
    pub block_time: Option<i64>,
    pub fee: Option<u64>,
    pub indexed_slot: u64,
}

#[uniffi::remote(Record)]
pub struct SpendableNote {
    pub id: String,
    pub mint: Option<String>,
    pub amount: u64,
    pub tree_id: u16,
    pub mergeable: bool,
}

/// What a prepared transaction does.
#[uniffi::remote(Enum)]
pub enum Operation {
    Registration,
    Deposit {
        mint: Option<String>,
        amount: u64,
        creates_spl_interface: bool,
    },
    Spend {
        mint: Option<String>,
        outputs: Vec<Output>,
        created_token_accounts: Vec<String>,
    },
    Merging {
        enabled: bool,
    },
    Merge {
        mint: Option<String>,
        amount: u64,
    },
    Custom {
        programs: Vec<String>,
    },
}

/// One output of a spend: a private UTXO for a registered account, or public
/// funds to a Solana account.
#[uniffi::remote(Enum)]
pub enum Output {
    Private { recipient: String, amount: u64 },
    Public { recipient: String, amount: u64 },
}

/// One output slot of a spend, as its proof committed to it. Do not log it.
#[uniffi::remote(Record)]
pub struct OutputOpening {
    pub owner_signing_key: Option<Vec<u8>>,
    pub nullifier_key: Option<Vec<u8>>,
    pub mint: Option<String>,
    pub amount: u64,
    pub blinding: Vec<u8>,
    pub tree_id: u16,
    pub data_hash: Option<Vec<u8>>,
    pub ring_data_hash: Option<Vec<u8>>,
    pub ring_program_id: Option<String>,
    pub compact: bool,
}

/// The sponsor's cache a merge writes its output to.
#[uniffi::remote(Record)]
pub struct CacheTarget {
    pub sponsor: String,
    pub nonce: u64,
    pub tree_id: u16,
    pub expires_at: i64,
    pub slot: u8,
    pub max_priority_fee_lamports: u64,
    pub compute_unit_limit: u32,
}

/// One signer's signature of a message.
#[derive(Clone, uniffi::Record)]
pub struct TransactionSignature {
    /// The signer's address, base58.
    pub signer: String,
    /// Its Ed25519 signature of the message, 64 bytes.
    pub signature: Vec<u8>,
}

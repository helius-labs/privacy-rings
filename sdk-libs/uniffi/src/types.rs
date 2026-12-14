//! The wallet's records and enums, declared again so they cross the boundary.
//! Each declaration must match `spr-wallet`'s, or this crate does not compile.

use std::collections::HashMap;

pub use spr_wallet::{
    ActivityEntry, ActivityKind, CacheTarget, LookupStatus, MergeInputs, MintConfig, Operation,
    OutputOpening, Payment, ProverTeeNetwork, ProverWire, RegistrationStatus, SpendLimit,
    SpendableUtxo, TokenBalance, TransactionLookup, TransactionPayment, TransactionSignature,
    TransportRequest, TransportResponse, UnresolvedAssets, WalletConfig, WalletKeys,
    WalletOverview,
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
    /// The prover's wire version, `V2` when `None`.
    #[uniffi(default = None)]
    pub prover_wire: Option<ProverWire>,
    /// Refuse queue fallback and status polling for proofs.
    #[uniffi(default = None)]
    pub prover_sync_only: Option<bool>,
    /// The most UTXOs a spend takes, 1 to 40; 40 when `None`.
    #[uniffi(default = None)]
    pub max_spend_inputs: Option<u32>,
    /// For how long a spend may select from the last read.
    #[uniffi(default = None)]
    pub reuse_utxos_ms: Option<u64>,
    /// The SPL mints the wallet holds; `None` holds every registered mint.
    #[uniffi(default = None)]
    pub mints: Option<Vec<MintConfig>>,
    /// Default total priority fee per transaction, in lamports. Each prepare
    /// call can override it, including with zero. `None` adds no priority fee.
    #[uniffi(default = None)]
    pub priority_fee_lamports: Option<u64>,
}

/// An SPL mint the wallet holds, and the token program that owns it: SPL
/// Token or Token-2022. Both base58.
#[uniffi::remote(Record)]
pub struct MintConfig {
    pub mint: String,
    pub token_program: String,
}

/// The network whose signed prover policy, and SDK-pinned signers, apply.
#[uniffi::remote(Enum)]
pub enum ProverTeeNetwork {
    Mainnet,
    Devnet,
}

/// The prover's wire version: a `V2` prover signs each proof, a `V1` prover
/// signs none.
#[uniffi::remote(Enum)]
pub enum ProverWire {
    V1,
    V2,
}

/// The wallet's nullifier and viewing keys. Store them as a secret: they
/// cannot move funds, but they show the wallet's balances and history.
#[uniffi::remote(Record)]
pub struct WalletKeys {
    /// 32 bytes.
    pub viewing_private_key: Vec<u8>,
    /// 33 bytes.
    pub viewing_public_key: Vec<u8>,
    /// 31 bytes.
    pub nullifier_private_key: Vec<u8>,
    /// 32 bytes.
    pub nullifier_public_key: Vec<u8>,
}

/// Whether the user registry publishes this wallet's shielded address.
#[uniffi::remote(Enum)]
pub enum RegistrationStatus {
    /// No record: others cannot pay this account privately yet.
    NotRegistered,
    /// The record holds this wallet's keys.
    Registered,
    /// The registry holds other keys for this account.
    Conflict,
}

/// One HTTP request of the wallet.
#[uniffi::remote(Record)]
pub struct TransportRequest {
    /// `POST` or `GET`.
    pub method: String,
    pub url: String,
    /// The content type of a `POST` and the prover client's own headers on a
    /// proof request; nothing else.
    pub headers: HashMap<String, String>,
    /// Empty for a `GET`.
    pub body: Vec<u8>,
    /// The most bytes the response body may hold, when the caller bounds it.
    /// Stop reading and fail past it.
    pub max_response_bytes: Option<u32>,
    /// The bound on the request, in milliseconds: 599 s for a proof request,
    /// 29 s for any other. The wallet fails the request a second after it,
    /// whatever the transport does; stop it at the bound all the same.
    pub timeout_ms: u32,
}

/// The server's response, whatever its status.
#[uniffi::remote(Record)]
pub struct TransportResponse {
    pub status: u16,
    /// The response's headers as they arrived. A prover inside a TEE says in
    /// them that its body is encrypted; a TEE call fails without them.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// The private balances, one per asset held, and the history, newest first.
/// UTXOs in `unresolved_assets` are excluded from both.
#[uniffi::remote(Record)]
pub struct WalletOverview {
    pub balances: Vec<TokenBalance>,
    pub activity: Vec<ActivityEntry>,
    /// The assets of UTXOs the read could not count.
    pub unresolved_assets: UnresolvedAssets,
}

/// Assets of wallet UTXOs that could not be resolved after refreshing the
/// pool's registrations.
///
/// Their UTXOs are excluded from balances and activity. This also includes
/// mints excluded by `WalletConfig::mints`.
#[uniffi::remote(Record)]
pub struct UnresolvedAssets {
    /// Unresolved asset ids, sorted and deduplicated. These are supplied by
    /// senders and may not correspond to a registered asset.
    pub asset_ids: Vec<u64>,
    /// Base58 mints from deposits or merge outputs with no known asset id.
    pub mints: Vec<String>,
}

/// A spendable private balance. `mint` is `None` for SOL.
///
/// `amount` is what the indexer has confirmed for this wallet, `reserved`
/// included: a payment or change on its way appears once its transaction is
/// confirmed and indexed. Reservations live in this open wallet's memory
/// only.
#[uniffi::remote(Record)]
pub struct TokenBalance {
    /// `None` for SOL. Amounts are in base units.
    pub mint: Option<String>,
    pub amount: u64,
    /// How many spendable UTXOs the amount is in: what a spend of all of it
    /// takes, and what a merge reduces.
    pub utxos: u64,
    /// The part of `amount` that prepared transactions hold.
    pub reserved: u64,
    /// One entry per proof width the pinned shapes offer (2, 4, 8 and 16
    /// outputs), ascending. A spend with `k` private outputs proves with
    /// `k + 1` outputs, its change included, and public outputs take no
    /// slot: a withdrawal, a withdrawal with one private fee, or a send to
    /// one wallet reads the entry with `outputs: 2`, a send to one wallet
    /// with a fee the entry with `outputs: 4`. The limits include any
    /// application fee the spend pays.
    pub limits: Vec<SpendLimit>,
}

/// The most one spend with `outputs` outputs can move.
#[uniffi::remote(Record)]
pub struct SpendLimit {
    pub outputs: u64,
    pub amount: u64,
}

/// What a history entry did, from this wallet's side.
#[uniffi::remote(Enum)]
pub enum ActivityKind {
    /// Public funds moved into the private balance.
    Deposit,
    /// A transfer from another wallet.
    Received,
    /// A transfer to another wallet.
    Sent,
    /// Private funds moved to a public account.
    Withdrawal,
    /// UTXOs moved within this wallet: a merge, or a transfer to itself.
    SelfTransfer,
}

/// What one transaction did to the wallet's balance of one asset.
///
/// Amounts are in base units: lamports for SOL, the mint's smallest unit
/// otherwise. `mint` is `None` for SOL. Sent and withdrawn amounts are what
/// left the private balance, change excluded; a self transfer's is what it
/// spent.
///
/// The optional block time is in Unix seconds. Outgoing recipients are the
/// sorted, unique private addresses the signature's non-own output tags name,
/// the same from every read. See `TransactionLookup::payments` for public
/// destinations and individual amounts.
///
/// The stable `index` is the pool's asset id (1 for SOL); together with
/// `signature` and `slot`, it identifies the same asset row across reads.
#[uniffi::remote(Record)]
pub struct ActivityEntry {
    pub kind: ActivityKind,
    pub mint: Option<String>,
    pub amount: u64,
    pub signature: String,
    pub slot: u64,
    /// Unix seconds, when the RPC had the block's time.
    pub block_time: Option<i64>,
    /// Private recipient addresses from this signature's non-own output
    /// tags, sorted and deduplicated. Empty for incoming and self transfers.
    /// Tags do not identify assets, so a multi-asset signature repeats the
    /// same addresses on each outgoing row, in activity, overview and
    /// transaction lookup alike. Public recipients and per-output amounts
    /// are in `TransactionLookup::payments`.
    pub recipients: Vec<String>,
    /// The pool's asset id: 1 for SOL.
    pub index: u64,
}

/// Whether a signature has a complete wallet result at the indexed slot.
#[uniffi::remote(Enum)]
pub enum LookupStatus {
    /// The complete result for configured assets. `entries` may be empty.
    Ready,
    /// The confirmed transaction's slot is ahead of the indexer. Retry later.
    PendingIndexing,
    /// Neither the indexer nor the confirmed RPC returned the transaction.
    /// This does not prove it never existed: the RPC may prune old history.
    NotFound,
    /// The transaction was found, but this SDK cannot reconstruct every
    /// wallet row from its format, ciphertexts or available RPC metadata.
    /// No history scan is attempted. Entries and payments are returned only
    /// when an output's asset is not in the registry: they cover the other
    /// outputs, as activity reports them.
    Incomplete,
}

/// One payment a transaction made, change and padding excluded.
///
/// Private payments and public withdrawals remain separate, even when they
/// pay the same address. An application's privacy fee is an ordinary private
/// payment to its collector; the SDK does not infer which payment is a fee.
#[uniffi::remote(Record)]
pub struct TransactionPayment {
    /// Destination Solana address. For a public SPL withdrawal this is the
    /// settlement token account, not its owner.
    pub recipient: String,
    /// `None` for SOL. Amounts are in base units.
    pub mint: Option<String>,
    pub amount: u64,
    /// `true` for a public withdrawal, `false` for a private UTXO.
    pub is_public: bool,
}

/// What one signature did to the wallet.
#[uniffi::remote(Record)]
pub struct TransactionLookup {
    pub status: LookupStatus,
    pub entries: Vec<ActivityEntry>,
    /// Each outgoing private payment and public withdrawal, without merging
    /// payments by recipient or asset. Empty for incoming and self transfers.
    /// Private payments precede public withdrawals within each event.
    pub payments: Vec<TransactionPayment>,
    pub slot: Option<u64>,
    /// Estimated block production time, in Unix seconds, from `getTransaction`.
    pub block_time: Option<i64>,
    /// Whole Solana transaction network fee in lamports, from `meta.fee`,
    /// including any priority fee. Not a privacy fee or an asset-row amount.
    pub fee: Option<u64>,
    /// Highest slot the indexer had persisted for this lookup.
    pub indexed_slot: u64,
}

/// An unreserved, nonzero default-ring UTXO from a confirmed indexer scan.
/// This description does not reserve the UTXO or guarantee future availability.
#[uniffi::remote(Record)]
pub struct SpendableUtxo {
    /// The published commitment as 64 lowercase hex characters. Stable across
    /// scans and restarts of the same wallet on the same deployment.
    pub id: String,
    /// `None` for SOL; otherwise the SPL mint's base58 address.
    pub mint: Option<String>,
    /// Integer base units, never a floating-point token amount.
    pub amount: u64,
    pub tree_id: u16,
    /// Merges require plain UTXOs, without attached data or ring bindings.
    pub mergeable: bool,
}

/// What a prepared transaction does.
#[uniffi::remote(Enum)]
pub enum Operation {
    /// Publishes the wallet's shielded address so others can pay it.
    Registration,
    /// Moves public funds into the private balance. Public: sender, asset,
    /// amount. `creates_spl_interface` when it is the mint's first deposit
    /// into the pool: the transaction first creates the mint's registry
    /// entry and vault, and this account pays their rent.
    Deposit {
        mint: Option<String>,
        amount: u64,
        creates_spl_interface: bool,
    },
    /// Spends private funds of one asset on `payments`, in the order given.
    /// Public: this account, the asset, each public payment's recipient and
    /// amount, and the Solana address each private payment's UTXO is tagged
    /// with. Hidden: the private amounts and the change.
    ///
    /// `created_token_accounts` are the public token recipients that had no
    /// associated token account for the mint: the transaction creates each,
    /// and the fee payer pays its rent.
    Spend {
        mint: Option<String>,
        payments: Vec<Payment>,
        created_token_accounts: Vec<String>,
    },
    /// Turns merges of this account's UTXOs on or off. Public: the account
    /// and the setting.
    Merging { enabled: bool },
    /// Combines UTXOs of one asset, `amount` in total, into one for this
    /// account. Public: the account and roughly how many UTXOs; not the asset
    /// or any amount.
    Merge { mint: Option<String>, amount: u64 },
}

/// What a spend pays one recipient, in the spend's asset. `recipient` is a
/// base58 Solana account, `amount` in base units.
#[uniffi::remote(Enum)]
pub enum Payment {
    /// A private UTXO for a registered wallet. The amount is hidden; the
    /// UTXO is tagged with the recipient's Solana address on chain.
    Private { recipient: String, amount: u64 },
    /// Public funds to a Solana account, tokens to its associated token
    /// account, which the transaction creates when it does not exist.
    /// Recipient and amount are public.
    Public { recipient: String, amount: u64 },
}

/// One output slot of a spend, as its proof committed to it. Do not log it.
#[uniffi::remote(Record)]
pub struct OutputOpening {
    /// 34-byte signing key: scheme, 32-byte key, zero padding. Absent for a dummy.
    pub owner_signing_key: Option<Vec<u8>>,
    /// Owner nullifier public key. Absent for a dummy.
    pub nullifier_key: Option<Vec<u8>>,
    /// `None` for SOL.
    pub mint: Option<String>,
    pub amount: u64,
    /// Final 32-byte big-endian output blinding.
    pub blinding: Vec<u8>,
    /// Raw id of the output tree, shared by every slot.
    pub tree_id: u16,
    pub data_hash: Option<Vec<u8>>,
    pub ring_data_hash: Option<Vec<u8>>,
    pub ring_program_id: Option<String>,
    /// Compact padding is not written into the transaction.
    pub compact: bool,
}

/// The sponsor's cache a merge writes its output to.
#[uniffi::remote(Record)]
pub struct CacheTarget {
    /// The sponsor, base58: it pays for the cache and writes to it.
    pub sponsor: String,
    /// With the sponsor, names the cache account.
    pub nonce: u64,
    /// The tree the cache's outputs go into.
    pub tree_id: u16,
    /// When the cache expires, in Unix seconds.
    pub expires_at: i64,
    /// The cache slot the merge output is written to.
    pub slot: u8,
    /// The most priority fee a merge into the cache, or a spend from it, carries.
    pub max_priority_fee_lamports: u64,
    /// The compute unit limit of the merge.
    pub compute_unit_limit: u32,
}

/// Which UTXOs a cached merge takes, all on the cache target's tree.
#[uniffi::remote(Enum)]
pub enum MergeInputs {
    /// The smallest UTXOs of `mint` (SOL for `None`): at most `max` of them,
    /// 24 when `None`, 50 at most.
    Smallest {
        mint: Option<String>,
        max: Option<u32>,
    },
    /// Exactly these UTXOs, in this order, each a `SpendableUtxo::id`: 2 to
    /// 50 of one mint. A missing or reserved one fails; nothing is selected
    /// in its place. Save the ordered ids with the run.
    Exact { ids: Vec<String> },
}

/// One signer's signature of a prepared transaction's message.
#[uniffi::remote(Record)]
pub struct TransactionSignature {
    /// The signer, one of the transaction's `signers`, base58.
    pub signer: String,
    /// Its Ed25519 signature of the transaction's `message`, 64 bytes.
    pub signature: Vec<u8>,
}

//! The records and enums that cross the boundary.

use std::collections::HashMap;

/// Where the wallet reads chain state. Both are passed to the transport as
/// they are, API key included.
#[derive(Clone, uniffi::Record)]
pub struct WalletConfig {
    /// The Solana JSON-RPC endpoint.
    pub rpc_url: String,
    /// The Zolana indexer's endpoint.
    pub indexer_url: String,
}

/// The wallet's derived keys, for the application's secure storage. They open
/// the wallet with `openWithKeys` without a derivation signature. They cannot
/// move funds, but they show the wallet's balances and history and link its
/// spends: store them as a secret and never log them.
///
/// - `viewing_private_key`: 32 bytes, the clamped X25519 secret.
/// - `viewing_public_key`: 33 bytes, `0x04` and the X25519 u-coordinate.
/// - `nullifier_private_key`: 31 bytes.
/// - `nullifier_public_key`: 32 bytes, the Poseidon hash of the private key.
#[derive(Clone, uniffi::Record)]
pub struct WalletKeys {
    pub viewing_private_key: Vec<u8>,
    pub viewing_public_key: Vec<u8>,
    pub nullifier_private_key: Vec<u8>,
    pub nullifier_public_key: Vec<u8>,
}

/// Whether the user registry publishes this wallet's shielded address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RegistrationStatus {
    /// No record: others cannot pay this account privately yet.
    NotRegistered,
    /// The record holds this wallet's keys.
    Registered,
    /// The record holds other keys: registered by another client, rotated, or
    /// derived by a signer whose signatures differ between calls. Payments to
    /// this account go to those keys, not to this wallet.
    Conflict,
}

/// A spendable private balance. `mint` is `None` for SOL. `amount` is in
/// base units: lamports for SOL, the mint's smallest unit otherwise.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TokenBalance {
    pub mint: Option<String>,
    pub amount: u64,
    /// How many unspent notes the amount is in.
    pub notes: u32,
}

/// What a history entry did, from this wallet's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ActivityKind {
    /// Public funds moved into the private balance.
    Deposit,
    /// A transfer from another wallet.
    Received,
    /// A transfer to another wallet.
    Sent,
    /// Private funds moved to a public account.
    Withdrawal,
    /// Notes moved within this wallet: a merge, or a transfer to itself.
    SelfTransfer,
}

/// One asset one transaction moved. Amounts are in base units; `mint` is
/// `None` for SOL. Sent and withdrawn amounts are what left the private
/// balance, change excluded; a self transfer's is what it spent.
///
/// The indexer does not say which spends were withdrawals: a spend whose
/// outputs are all this wallet's own is listed as a withdrawal, one with
/// another wallet's output as sent.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ActivityEntry {
    pub kind: ActivityKind,
    pub mint: Option<String>,
    pub amount: u64,
    /// The Solana transaction's signature, base58.
    pub signature: String,
    pub slot: u64,
    /// Estimated block production time, in Unix seconds. `None` when the RPC
    /// has no timestamp for this slot or the time lookup failed.
    pub block_time: Option<i64>,
    /// The private addresses this signature's outputs to other wallets name,
    /// sorted and deduplicated. Empty for incoming and self transfers. The
    /// tags they come from do not identify assets, so a signature that moved
    /// several assets repeats them on each of its outgoing entries.
    pub recipients: Vec<String>,
    /// The pool's asset id (1 for SOL). With `signature` and `slot` it
    /// identifies the same entry across reads.
    pub asset_id: u64,
}

/// Notes the wallet owns in assets it could not resolve, even after reading
/// the pool's registrations. They are in neither the balances nor the
/// history.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct UnresolvedAssets {
    /// Asset ids, sorted. Senders supply them; they are not verified.
    pub asset_ids: Vec<u64>,
    /// Base58 mints, from deposits or merge outputs, with no known asset id.
    pub mints: Vec<String>,
}

/// The balances, one per asset held, and the history, newest first, from one
/// read of the indexer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct WalletOverview {
    pub balances: Vec<TokenBalance>,
    pub activity: Vec<ActivityEntry>,
    pub unresolved_assets: UnresolvedAssets,
}

/// One HTTP request of the wallet: a `POST` to the Solana RPC or to the
/// indexer. `url` is the configured one, API key included.
#[derive(Clone, uniffi::Record)]
pub struct TransportRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// The most bytes the response body may hold, when the caller bounds it.
    pub max_response_bytes: Option<u32>,
    /// The caller's bound on the request, in milliseconds: an indexer request
    /// has one, a Solana RPC request has none and the transport's own
    /// applies.
    pub timeout_ms: Option<u32>,
}

/// The server's response, whatever its status.
#[derive(Clone, Debug, uniffi::Record)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

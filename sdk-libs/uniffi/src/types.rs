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
    /// The prover, for a wallet that spends. A wallet opened without one
    /// reads, registers and deposits, and fails a transfer or a withdrawal.
    #[uniffi(default = None)]
    pub prover: Option<ProverConfig>,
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
    /// The slot it landed in. The application asks the RPC for its time
    /// (`getBlockTime`) when it shows one: the wallet does not.
    pub slot: u64,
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

/// What the application kept of this wallet from its earlier reads. The
/// wallet keeps nothing of the chain between calls: a read starts from what
/// it is given here.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct ReadFrom {
    /// `WalletOverview.state` of an earlier read of this wallet. The read
    /// then asks the indexer only for what came after it. `None`, or bytes
    /// that are not this wallet's state on the cluster its RPC is of, reads
    /// the whole history, which is always right.
    #[uniffi(default = None)]
    pub state: Option<Vec<u8>>,
    /// The slot a transaction of the application's landed at. The read waits
    /// for the indexer to hold it, so the notes it spent are read as spent.
    #[uniffi(default = None)]
    pub landed_slot: Option<u64>,
}

/// Where a read's time went, in milliseconds: for the application's logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct ReadTiming {
    /// The Solana RPC's answer to what slot it is at. The first read of an
    /// open wallet that takes or returns a state asks beside it which
    /// cluster the RPC is of (`getGenesisHash`).
    pub slot_ms: u32,
    /// The indexer's answers, the wait for it to reach that slot included.
    pub indexer_ms: u32,
    /// How many pages the read asked of the indexer. One that was asked
    /// again while the indexer caught up counts once.
    pub indexer_requests: u32,
    /// The Solana RPC's listing of the pool's registrations (one
    /// `getProgramAccounts`), which only a read that meets an asset its
    /// state does not name makes. Zero otherwise. A state names the assets
    /// of the notes it keeps for good, so a note in an asset new to the
    /// wallet is listed for until it is one of those: about half a minute.
    pub registry_ms: u32,
    /// The rest, all of it on the device: reading the state, decrypting,
    /// checking, and writing the state out.
    pub local_ms: u32,
}

/// The balances, one per asset held, and the history, newest first, from one
/// read of the indexer, with what the application keeps for the next one.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct WalletOverview {
    pub balances: Vec<TokenBalance>,
    pub activity: Vec<ActivityEntry>,
    pub unresolved_assets: UnresolvedAssets,
    /// What this read learned, for `ReadFrom.state` of the next: the
    /// wallet's transactions and the slot they are complete through, on the
    /// cluster the RPC is of. It names the wallet's transactions, which is
    /// what a viewing key reveals: store it as the keys are stored.
    pub state: Vec<u8>,
    /// How many transactions `state` holds. When it differs from the last
    /// read's, there is something new to store.
    pub transactions: u32,
    /// The slot `state` is complete through. Of two reads that ran side by
    /// side, the one further along is the one to keep.
    pub through: u64,
    /// The newest tree the indexer said outputs go to, as the read's last
    /// page named it: what `deposit` and `depositInstruction` take as
    /// `treeId`. `None` from an indexer that names none.
    pub output_tree_id: Option<u16>,
    /// Whether the read started from the state it was given. `false` for a
    /// read given none, or one that was not this wallet's.
    pub resumed: bool,
    pub timing: ReadTiming,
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

/// Where the wallet proves a spend: a prover in a confidential computing
/// environment, reached through the application's transport as every other
/// request is.
#[derive(Clone, uniffi::Record)]
pub struct ProverConfig {
    /// The prover's endpoint, API key included.
    pub url: String,
    /// The network whose signed policy the prover must attest to before the
    /// wallet sends it anything: the prover images released for it, signed
    /// by the release keys built into the SDK.
    pub network: ProverNetwork,
}

/// A network the SDK pins a signed prover policy for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProverNetwork {
    Mainnet,
    Devnet,
}

/// A transaction the wallet built, for its signers to sign. The wallet holds
/// no Solana key: it never signs and never sends.
///
/// Each signer signs `message` as it is, with Ed25519. `signedTransaction`
/// then makes the transaction a sponsor or an RPC takes.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UnsignedTransaction {
    /// The serialized version 1 message.
    pub message: Vec<u8>,
    /// The accounts that sign it, base58, in the message's order: the fee
    /// payer first.
    pub signers: Vec<String>,
}

/// One signer's signature over an [`UnsignedTransaction`]'s message.
#[derive(Clone, uniffi::Record)]
pub struct TransactionSignature {
    /// The signer's address, base58.
    pub signer: String,
    /// Its 64-byte Ed25519 signature.
    pub signature: Vec<u8>,
}

/// What a registration step writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RegistrationStep {
    /// The registry record: the wallet's shielded address under its account.
    Register,
    /// The record's opt-in to merges of the wallet's notes.
    EnableMerging,
}

/// The registration step still missing, as a transaction.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RegistrationTransaction {
    pub step: RegistrationStep,
    pub transaction: UnsignedTransaction,
}

/// One asset of a deposit. `mint` is `None` for SOL, and `token_program`
/// with it; a token names the program its mint belongs to.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DepositRequest {
    pub mint: Option<String>,
    pub token_program: Option<String>,
    /// In base units.
    pub amount: u64,
    /// Whether the pool's entry and token account for this mint are created
    /// first, by the depositor, in the same transaction. For the first
    /// deposit of a mint ever; `assetRegistered` says whether it is.
    pub create_interface: bool,
}

/// An instruction as a caller builds its own transaction around it: the
/// pool's `deposit` for a depositor that cannot sign a transaction itself.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PoolInstruction {
    pub program: String,
    pub accounts: Vec<PoolAccount>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PoolAccount {
    pub address: String,
    pub signer: bool,
    pub writable: bool,
}

/// Who a private transfer pays.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TransferRecipient {
    /// A Solana account, base58: the user registry must publish a shielded
    /// address for it.
    Account { address: String },
    /// A shielded address as its 99 bytes. When its account is registered,
    /// the registry's keys must be these.
    Shielded { address: Vec<u8> },
}

/// The prover the wallet's spends are proved by, as it attested.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ProverAttestation {
    /// The confidential computing platform, as the SDK names it.
    pub platform: String,
    /// The attested image's measurement, hex.
    pub image: String,
}

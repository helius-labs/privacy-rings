//! The records and enums that cross the boundary.

use std::collections::HashMap;

use solana_address::Address;

use crate::error::WalletError;

/// A base58 Solana address, as every call takes one.
pub(crate) fn parse_address(address: &str) -> Result<Address, WalletError> {
    address.parse().map_err(|_| WalletError::InvalidAddress {
        address: address.to_string(),
    })
}

/// Where the wallet reads chain state. Both are passed to the transport as
/// they are, API key included.
#[derive(Clone, uniffi::Record)]
pub struct WalletConfig {
    /// The Solana JSON-RPC endpoint.
    pub rpc_url: String,
    /// The Zolana indexer's endpoint.
    pub indexer_url: String,
    /// The prover, for a wallet that spends. A wallet opened without one
    /// reads and registers, and fails a transfer or a withdrawal.
    #[uniffi(default = None)]
    pub prover: Option<ProverConfig>,
    /// The priority fee of every transfer and withdrawal the wallet builds,
    /// in lamports for the whole transaction: a version 1 message carries
    /// it in its header, which cannot be changed once the spend is proved.
    /// `None` for no priority fee. A registration step carries none.
    #[uniffi(default = None)]
    pub priority_fee_lamports: Option<u64>,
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
    /// How many unspent UTXOs the amount is in.
    pub utxos: u32,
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
    /// UTXOs moved within this wallet: a merge, or a transfer to itself.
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

/// UTXOs the wallet owns in assets it could not resolve, even after reading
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
    /// The wallet's bound on the request, in milliseconds. Its call fails
    /// once that has passed, whatever the transport does.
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
    /// The last block height at which the message's blockhash lets it land
    /// (`getLatestBlockhash`'s `lastValidBlockHeight`). Once the chain is
    /// past it the transaction can no longer land: build another.
    pub last_valid_block_height: u64,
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
    /// The record's opt-in to merges of the wallet's UTXOs.
    EnableMerging,
}

/// The registration step still missing, as a transaction.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RegistrationTransaction {
    pub step: RegistrationStep,
    pub transaction: UnsignedTransaction,
}

/// Who a private transfer pays.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TransferRecipient {
    /// A Solana account, base58: the user registry must publish a shielded
    /// address for it.
    Account { address: String },
    /// A shielded address as its 99 bytes, taken as given: the user registry
    /// is not asked what it publishes for the address's account.
    Shielded { address: Vec<u8> },
}

/// The prover the wallet's spends are proved by, as it attested.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ProverAttestation {
    /// The confidential computing platform, by the tag the prover's
    /// attestation names it with.
    pub platform: String,
    /// The attested image's measurement, hex.
    pub image: String,
}

//! What one signature did to the wallet, read from that signature's events
//! and its confirmed transaction alone: no history scan.
//!
//! Neither server is taken at its word. The RPC's transaction must carry the
//! signature and verify under it, and every event of the indexer must be one
//! that transaction emitted; public payments are read from the instruction
//! its signers signed.

use std::collections::HashSet;

use solana_rpc_client_api::request::RpcRequest;
use solana_signature::Signature;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::{
    fetch_spl_asset_registrations, rpc::solana_rpc::ConfirmedInstructionGroups, ClientError,
    GetShieldedTransactionsBySignatureResponse, Rpc,
};
use spr_transaction::{
    instructions::transact::SppProofOutputUtxo, ShieldedKeys, ShieldedTransaction,
};

use self::{
    instruction::{emitted, emitted_events},
    reader::Reader,
    TransactionLookupStatus as Status,
};
#[cfg(doc)]
use crate::prepared::PreparedTransaction;
use crate::{
    activity::ActivityEntry,
    error::{invalid, WalletError},
    operation::OutputOpening,
    submission::{parse_signature, signed_by},
    wallet::{beside, Wallet},
};

pub(crate) mod instruction;
mod reader;

/// Whether a signature has a complete wallet result at the indexed slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionLookupStatus {
    /// The complete result for configured assets. `entries` may be empty.
    Ready,
    /// The confirmed transaction's slot is ahead of the indexer. Retry later.
    PendingIndexing,
    /// Neither the indexer nor the confirmed RPC returned the transaction.
    /// This does not prove it never existed: the RPC may prune old history.
    NotFound,
    /// The transaction was found, but this SDK cannot reconstruct every
    /// wallet row from its format, ciphertexts or available RPC metadata, or
    /// the RPC's transaction does not show an event the indexer returned.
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
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque))]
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
///
/// A network failure is an error, never an empty result. `Ready` carries
/// entries and payments, and so does `Incomplete` when it leaves out only
/// unregistered assets. Chain metadata may be available in other statuses
/// too.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(non_opaque, dart_metadata = ("freezed")))]
pub struct TransactionLookup {
    pub status: TransactionLookupStatus,
    pub entries: Vec<ActivityEntry>,
    /// Each outgoing private payment and public withdrawal, without merging
    /// payments by recipient or asset. Empty for incoming and self transfers.
    /// Private payments precede public withdrawals within each event.
    pub payments: Vec<TransactionPayment>,
    /// The slot, like `block_time` and `fee`, is what the RPC reports: a
    /// signature says nothing of them.
    pub slot: Option<u64>,
    /// Estimated block production time, in Unix seconds, from `getTransaction`.
    pub block_time: Option<i64>,
    /// Whole Solana transaction network fee in lamports, from `meta.fee`,
    /// including any priority fee. Not a privacy fee or an asset-row amount.
    pub fee: Option<u64>,
    /// Highest slot the indexer had persisted for this lookup.
    pub indexed_slot: u64,
}

type Confirmed = EncodedConfirmedTransactionWithStatusMeta;

impl Wallet {
    /// Fetch only the shielded events of `signature` and their confirmed
    /// Solana transaction, then decrypt this wallet's rows. Does not scan or
    /// warm the wallet's history or spendable-UTXO cache. Asset/recipient
    /// registry reads may be needed, but no history pages are fetched.
    ///
    /// A cold wallet can read its default-ring outgoing transfers and public
    /// withdrawals using its transaction viewing key, without old input UTXOs.
    /// `payments` keeps each private payment and public withdrawal separate,
    /// excluding own change and padding. Block time and network fee come from
    /// the same confirmed RPC read, including when indexing is still pending.
    /// `Incomplete` reports unsupported spends or missing metadata rather than
    /// returning an incorrect empty result. Only `Ready` with no entries means
    /// there are no activity rows for this wallet's configured assets.
    ///
    /// The RPC's transaction must verify under `signature`, or the call
    /// fails. Rows are read only from events that transaction emitted, and
    /// public payments only from an instruction its signers signed; without
    /// the RPC's transaction the events have no evidence and the result is
    /// `Incomplete`.
    ///
    /// `openings` are [`PreparedTransaction::output_openings`] of the spend
    /// sent as `signature`, when the application still has it (also after a
    /// restore); empty otherwise. Recipient-tagged dummy padding, possible on
    /// an exact-balance private send, is `Incomplete` without them: a cold
    /// reader cannot authenticate it as padding. Matching dummy commitments
    /// let such a send be read. Other outputs and public settlements are
    /// verified as usual; saved amounts are not used to infer the result, and
    /// unmatched openings cannot hide unreadable outputs.
    ///
    /// This reads activity details; use [`Self::confirm`] to confirm a payment.
    pub fn transaction(
        &self,
        signature: String,
        openings: Vec<OutputOpening>,
    ) -> Result<TransactionLookup, WalletError> {
        let signature = parse_signature(&signature)?;
        let padding = padding_commitments(&openings)?;
        let (indexed, confirmed) = self.fetch(signature)?;
        let meta = confirmed
            .as_ref()
            .and_then(|tx| tx.transaction.meta.as_ref());
        let seen = Sighting {
            slot: confirmed
                .as_ref()
                .map(|tx| tx.slot)
                .or_else(|| indexed.transactions.first().map(|tx| tx.transaction.slot)),
            block_time: confirmed.as_ref().and_then(|tx| tx.block_time),
            fee: meta.map(|meta| meta.fee),
            indexed_slot: indexed.context.slot,
        };
        let mut event_ids = HashSet::new();
        let mut transactions = Vec::with_capacity(indexed.transactions.len());
        for event in indexed.transactions {
            let tx = event.transaction;
            if tx.tx_signature != signature
                || Some(tx.slot) != seen.slot
                || !event_ids.insert(event.event_index)
            {
                return Err(
                    ClientError::Rpc("inconsistent signature lookup response".into()).into(),
                );
            }
            transactions.push(tx);
        }
        let Some(slot) = seen.slot else {
            return Ok(seen.lookup(Status::NotFound, Rows::default()));
        };
        // Seed the shared cache only with a slot the indexed events agree on.
        if let Some(time) = seen.block_time {
            self.block_times().remember(slot, time);
        }
        if slot > seen.indexed_slot {
            return Ok(seen.lookup(Status::PendingIndexing, Rows::default()));
        }
        if transactions.is_empty() {
            return Ok(seen.lookup(Status::Ready, Rows::default()));
        }
        if meta.is_some_and(|meta| meta.err.is_some()) {
            return Err(ClientError::Rpc(
                "indexer returned shielded events for a failed transaction".into(),
            )
            .into());
        }
        let rows = Lookup::new(self, signature, &transactions, confirmed, padding)
            .and_then(|lookup| lookup.rows(slot));
        match rows {
            Ok(rows) => {
                let status = if rows.unresolved {
                    Status::Incomplete
                } else {
                    Status::Ready
                };
                Ok(seen.lookup(status, rows))
            }
            Err(Stop::Failed(failure)) => Err(failure),
            Err(Stop::Incomplete | Stop::NeedAssets) => {
                Ok(seen.lookup(Status::Incomplete, Rows::default()))
            }
        }
    }

    /// The signature's shielded events and its confirmed transaction, read side
    /// by side. One RPC read, with a real `null` when the RPC has none: the
    /// convenience fetcher polls a missing signature for 30 s. In binary, so
    /// that the signature can be checked over the bytes it signed.
    fn fetch(
        &self,
        signature: Signature,
    ) -> Result<
        (
            GetShieldedTransactionsBySignatureResponse,
            Option<Confirmed>,
        ),
        WalletError,
    > {
        let (indexed, confirmed) = beside(
            || {
                self.client
                    .get_shielded_transactions_by_signature(signature, None)
            },
            || {
                self.client.rpc().client().send::<Option<Confirmed>>(
                    RpcRequest::GetTransaction,
                    serde_json::json!([signature.to_string(), {
                        "encoding": "base64", "commitment": "confirmed", "maxSupportedTransactionVersion": 1
                    }]),
                )
            },
        );
        let confirmed = confirmed.map_err(|error| ClientError::Rpc(error.to_string()))?;
        if confirmed.as_ref().is_some_and(|tx| !signed(tx, signature)) {
            return Err(
                ClientError::Rpc("the RPC's transaction is not the signature's".into()).into(),
            );
        }
        Ok((indexed?, confirmed))
    }
}

/// Whether `confirmed` is the transaction `signature` names: its first
/// signature, valid over its message as each of the others is.
fn signed(confirmed: &Confirmed, signature: Signature) -> bool {
    confirmed
        .transaction
        .transaction
        .decode()
        .is_some_and(|tx| {
            let message = tx.message.serialize();
            tx.signatures.first() == Some(&signature)
                && tx
                    .message
                    .static_account_keys()
                    .iter()
                    .zip(&tx.signatures)
                    .all(|(signer, signature)| signed_by(signer, &message, signature.as_array()))
        })
}

/// What the RPC and the indexer say of a signature, apart from its events.
struct Sighting {
    slot: Option<u64>,
    block_time: Option<i64>,
    fee: Option<u64>,
    indexed_slot: u64,
}

impl Sighting {
    fn lookup(&self, status: Status, rows: Rows) -> TransactionLookup {
        let mut entries = rows.entries;
        for entry in &mut entries {
            entry.block_time = self.block_time;
        }
        TransactionLookup {
            status,
            entries,
            payments: rows.payments,
            slot: self.slot,
            block_time: self.block_time,
            fee: self.fee,
            indexed_slot: self.indexed_slot,
        }
    }
}

/// A signature's events and what a read of them does not change.
struct Lookup<'a> {
    wallet: &'a Wallet,
    signature: Signature,
    transactions: &'a [ShieldedTransaction],
    /// The confirmed transaction's instructions.
    groups: ConfirmedInstructionGroups,
    padding: HashSet<(u16, [u8; 32])>,
    own_tag: [u8; 32],
    own_hash: [u8; 32],
    /// The view tags of the wallet's viewing keys and of its account.
    tags: HashSet<[u8; 32]>,
    /// A wallet of configured mints does not report the assets it leaves out.
    discovers: bool,
}

impl<'a> Lookup<'a> {
    /// Fails as incomplete unless the confirmed transaction emitted every
    /// one of `transactions`: an indexer's word alone is no event.
    fn new(
        wallet: &'a Wallet,
        signature: Signature,
        transactions: &'a [ShieldedTransaction],
        confirmed: Option<Confirmed>,
        padding: HashSet<(u16, [u8; 32])>,
    ) -> Result<Self, Stop> {
        let groups = confirmed
            .and_then(|tx| ConfirmedInstructionGroups::try_from(tx).ok())
            .ok_or(Stop::Incomplete)?;
        let events = emitted_events(&groups);
        if !transactions.iter().all(|tx| emitted(tx, &events)) {
            return Err(Stop::Incomplete);
        }
        let own_tag = wallet.keys.address.signing_pubkey.confidential_view_tag()?;
        let mut tags: HashSet<_> = wallet
            .keys
            .shielded
            .viewing_public_keys()
            .iter()
            .map(|key| key.u())
            .collect();
        tags.insert(own_tag);
        Ok(Self {
            wallet,
            signature,
            transactions,
            groups,
            padding,
            own_tag,
            own_hash: wallet.keys.address.owner_hash()?,
            tags,
            discovers: wallet.assets().discovers(),
        })
    }

    /// The wallet's rows. A discovering wallet that meets an asset its
    /// registry does not list reads again with the pool's registrations as
    /// of `slot`.
    fn rows(&self, slot: u64) -> Result<Rows, Stop> {
        let wallet = self.wallet;
        let mut registry = wallet.assets().registry(&wallet.client)?.clone();
        let mut rows = Reader::new(self, &registry, self.discovers).and_then(Reader::read);
        if self.discovers && matches!(rows, Err(Stop::NeedAssets)) {
            for mint in fetch_spl_asset_registrations(&wallet.client, Some(slot))? {
                if registry.asset_id(&mint.asset).ok() != Some(mint.asset_id) {
                    registry.insert(mint.asset_id, mint.asset)?;
                }
            }
            rows = Reader::new(self, &registry, false).and_then(Reader::read);
        }
        let rows = rows?;
        wallet.assets().remember_registry(registry);
        Ok(rows)
    }
}

/// The commitments of the dummy outputs among a prepared spend's openings,
/// with their trees. Each is recomputed from its blinding, so an opening that
/// does not hash to a published commitment matches nothing.
fn padding_commitments(outputs: &[OutputOpening]) -> Result<HashSet<(u16, [u8; 32])>, WalletError> {
    outputs
        .iter()
        .filter(|output| {
            output.owner_signing_key.is_none()
                && output.nullifier_key.is_none()
                && output.amount == 0
                && !output.compact
        })
        .map(|output| {
            let blinding = output
                .blinding
                .as_slice()
                .try_into()
                .map_err(|_| invalid("invalid output blinding"))?;
            let dummy = SppProofOutputUtxo {
                blinding,
                ..Default::default()
            };
            Ok((output.tree_id, dummy.hash(output.tree_id)?))
        })
        .collect()
}

/// Why a lookup has no rows.
enum Stop {
    /// The transaction's format, ciphertexts or metadata do not let the
    /// wallet's rows be rebuilt.
    Incomplete,
    /// An asset the registry does not list, for a wallet that discovers.
    NeedAssets,
    Failed(WalletError),
}

impl<E: Into<WalletError>> From<E> for Stop {
    fn from(failure: E) -> Self {
        Self::Failed(failure.into())
    }
}

/// The wallet's rows of one signature.
#[derive(Default)]
struct Rows {
    entries: Vec<ActivityEntry>,
    payments: Vec<TransactionPayment>,
    /// Outputs in an asset the registry does not list were left out, as a
    /// scan leaves them out.
    unresolved: bool,
}

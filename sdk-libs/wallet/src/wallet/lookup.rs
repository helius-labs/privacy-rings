//! Signature-scoped activity, using the protocol's existing readers. No
//! transaction or nullifier history queries belong on this path.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    str::FromStr,
};

use solana_pubkey::Pubkey;
use solana_rpc_client_api::request::RpcRequest;
use solana_signature::Signature;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::{
    fetch_spl_asset_registrations,
    rpc::{solana_rpc::ConfirmedInstructionGroups, OutputSlot},
    ClientError, GetShieldedTransactionsBySignatureResponse, Rpc, UserRecord,
};
use spr_interface::{
    event::OutputDataEncoding,
    instruction::{fetch_tag, settlement_accounts, tag, CircuitId, TransactIxData},
    PROGRAM_ID_PUBKEY,
};
use spr_keypair::{PublicKey, ViewingKey};
use spr_transaction::{
    decrypt, instructions::transact::SppProofOutputUtxo, serialization::confidential::Confidential,
    verify_owned, AssetRegistry, EncryptedScheme, HistoryEntry, HistoryKind, ShieldedKeys,
    ShieldedTransaction, TransactionError, SOL_MINT,
};

use super::{
    history,
    prepared::PreparedTransaction,
    types::OutputOpening,
    util::{beside, invalid},
    Wallet,
};
use crate::{
    activity::{
        self, ActivityEntry, TransactionLookup, TransactionLookupStatus as Status,
        TransactionOutput,
    },
    asset::mint_name,
    error::WalletError,
};

type Confirmed = EncodedConfirmedTransactionWithStatusMeta;

pub(super) fn transaction(
    wallet: &Wallet,
    signature: String,
    prepared: Option<&PreparedTransaction>,
) -> Result<TransactionLookup, WalletError> {
    let signature = Signature::from_str(&signature).map_err(|_| WalletError::SignatureInvalid)?;
    let padding = padding_commitments(prepared.map_or(&[], |pending| pending.outputs.as_slice()))?;
    let (indexed, confirmed) = fetch(wallet, signature)?;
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
            return Err(ClientError::Rpc("inconsistent signature lookup response".into()).into());
        }
        transactions.push(tx);
    }
    let Some(slot) = seen.slot else {
        return Ok(seen.lookup(Status::NotFound, Rows::default()));
    };
    // Seed the shared cache only with a slot the indexed events agree on.
    if let Some(time) = seen.block_time {
        wallet
            .block_times()
            .insert(slot, history::BlockTime::Known(time));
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
    let read = Read {
        wallet,
        signature,
        transactions: &transactions,
        confirmed: confirmed.as_ref(),
        padding: &padding,
    };
    match read.rows(slot) {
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
/// convenience fetcher polls a missing signature for 30 s.
fn fetch(
    wallet: &Wallet,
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
            wallet
                .client
                .get_shielded_transactions_by_signature(signature, None)
        },
        || {
            wallet.client.rpc().client().send::<Option<Confirmed>>(
                RpcRequest::GetTransaction,
                serde_json::json!([signature.to_string(), {
                    "encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1
                }]),
            )
        },
    );
    let confirmed = confirmed.map_err(|error| ClientError::Rpc(error.to_string()))?;
    Ok((indexed?, confirmed))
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
            outputs: rows.outputs,
            slot: self.slot,
            block_time: self.block_time,
            fee: self.fee,
            indexed_slot: self.indexed_slot,
        }
    }
}

/// A signature's events and what they are read against.
struct Read<'a> {
    wallet: &'a Wallet,
    signature: Signature,
    transactions: &'a [ShieldedTransaction],
    confirmed: Option<&'a Confirmed>,
    padding: &'a HashSet<(u16, [u8; 32])>,
}

impl Read<'_> {
    /// The wallet's rows. A discovering wallet that meets an asset its
    /// registry does not list reads again with the pool's registrations as
    /// of `slot`.
    fn rows(&self, slot: u64) -> Result<Rows, Stop> {
        let (discover, mut registry) = {
            let mut assets = self.wallet.assets();
            (
                assets.discovers(),
                assets.registry(&self.wallet.client)?.clone(),
            )
        };
        let mut rows = self.rows_with(&registry, discover);
        if discover && matches!(rows, Err(Stop::NeedAssets)) {
            for mint in fetch_spl_asset_registrations(&self.wallet.client, Some(slot))? {
                if registry.asset_id(&mint.asset).ok() != Some(mint.asset_id) {
                    registry.insert(mint.asset_id, mint.asset)?;
                }
            }
            rows = self.rows_with(&registry, false);
        }
        let rows = rows?;
        self.wallet.assets().remember_registry(registry);
        Ok(rows)
    }

    fn rows_with(&self, registry: &AssetRegistry, discover: bool) -> Result<Rows, Stop> {
        Reader::new(
            self.wallet,
            self.transactions,
            registry,
            discover,
            self.confirmed,
            self.padding,
        )?
        .read(self.signature, self.transactions)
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
    outputs: Vec<TransactionOutput>,
    /// Outputs in an asset the registry does not list were left out, as a
    /// scan leaves them out.
    unresolved: bool,
}

#[derive(Default)]
struct Movement {
    received: u128,
    spent: u128,
}

/// One read of a signature's events against a registry.
struct Reader<'a> {
    wallet: &'a Wallet,
    assets: &'a AssetRegistry,
    /// Whether an unlisted asset stops the read, to list the pool's
    /// registrations first.
    discover: bool,
    /// A wallet of configured mints does not report the assets it leaves out.
    reports_unresolved: bool,
    padding: &'a HashSet<(u16, [u8; 32])>,
    groups: Option<ConfirmedInstructionGroups>,
    /// The wallet's notes among the outputs: mint and amount by commitment.
    owned: HashMap<[u8; 32], (Pubkey, u64)>,
    /// Whether an output names a mint the registry does not list.
    unknown_mints: bool,
    own_tag: [u8; 32],
    own_hash: [u8; 32],
    /// The view tags of the wallet's viewing keys and of its account.
    tags: HashSet<[u8; 32]>,
    movements: BTreeMap<Pubkey, Movement>,
    outputs: Vec<TransactionOutput>,
    /// The commitments already counted as received.
    counted: HashSet<[u8; 32]>,
    /// The nullifier sets already counted as spent.
    spends: HashSet<Vec<[u8; 32]>>,
    pays_another: bool,
    unresolved: bool,
}

impl<'a> Reader<'a> {
    fn new(
        wallet: &'a Wallet,
        transactions: &[ShieldedTransaction],
        assets: &'a AssetRegistry,
        discover: bool,
        confirmed: Option<&Confirmed>,
        padding: &'a HashSet<(u16, [u8; 32])>,
    ) -> Result<Self, Stop> {
        let decoded = decrypt(&wallet.keys, transactions, assets)?;
        let unknown = !decoded.unknown_asset_ids.is_empty() || !decoded.unknown_mints.is_empty();
        if discover && unknown {
            return Err(Stop::NeedAssets);
        }
        let reports_unresolved = wallet.assets().discovers();
        let owned = verify_owned(&wallet.keys, &decoded)?;
        let own_tag = wallet.address.signing_pubkey.confidential_view_tag()?;
        let mut tags: HashSet<_> = wallet
            .keys
            .viewing_public_keys()
            .iter()
            .map(|key| key.u())
            .collect();
        tags.insert(own_tag);
        Ok(Self {
            wallet,
            assets,
            discover,
            reports_unresolved,
            padding,
            groups: confirmed
                .cloned()
                .and_then(|tx| ConfirmedInstructionGroups::try_from(tx).ok()),
            owned: owned
                .utxos
                .iter()
                .map(|note| (note.utxo_hash, (note.utxo.asset.asset, note.utxo.amount)))
                .collect(),
            unknown_mints: !decoded.unknown_mints.is_empty(),
            own_tag,
            own_hash: wallet.address.owner_hash()?,
            tags,
            movements: BTreeMap::new(),
            outputs: Vec::new(),
            counted: HashSet::new(),
            spends: HashSet::new(),
            pays_another: false,
            unresolved: unknown && reports_unresolved,
        })
    }

    fn read(
        mut self,
        signature: Signature,
        transactions: &[ShieldedTransaction],
    ) -> Result<Rows, Stop> {
        for tx in transactions {
            let received = self.incoming(tx)?;
            if tx.proofless {
                continue;
            }
            if tx.may_be_merge() && tx.output_slots.iter().any(is_merge_output) {
                self.merge(tx, received)?;
            } else {
                self.spend(tx, &received)?;
            }
        }
        Ok(Rows {
            entries: self.entries(signature, transactions)?,
            outputs: self.outputs,
            unresolved: self.unresolved,
        })
    }

    /// What `tx` pays this wallet, per mint.
    fn incoming(&mut self, tx: &ShieldedTransaction) -> Result<BTreeMap<Pubkey, u128>, Stop> {
        let mut received = BTreeMap::<Pubkey, u128>::new();
        for slot in &tx.output_slots {
            let hash = slot.output_context.hash;
            if let Some(&(mint, amount)) = self.owned.get(&hash) {
                *received.entry(mint).or_default() += u128::from(amount);
                if self.counted.insert(hash) {
                    self.movements.entry(mint).or_default().received += u128::from(amount);
                }
            } else if self.is_own_unread(slot) {
                // An output in an unlisted asset cannot be told from an unreadable one.
                if !self.unresolved {
                    return Err(Stop::Incomplete);
                }
            } else if !self.tags.contains(&slot.view_tag) {
                self.pays_another = true;
            }
        }
        Ok(received)
    }

    /// Whether `slot` is addressed to this wallet and is not among its notes.
    fn is_own_unread(&self, slot: &OutputSlot) -> bool {
        let confidential = activity::confidential_body(slot).is_some_and(|body| {
            Confidential::embedded_viewing_pk(&body).ok()
                == Some(self.wallet.address.viewing_pubkey)
        });
        confidential
            || slot.proofless_output().is_some_and(|output| {
                output.owner == self.own_hash
                    && self
                        .assets
                        .asset_id(&Pubkey::new_from_array(output.asset))
                        .is_ok()
            })
    }

    /// A merge of this wallet's notes spends what it makes. The merge decoder
    /// derives its key from the owner's nullifier secret and accepts only
    /// commitment-matching notes.
    fn merge(
        &mut self,
        tx: &ShieldedTransaction,
        received: BTreeMap<Pubkey, u128>,
    ) -> Result<(), Stop> {
        if received.is_empty() {
            let tagged = tx
                .output_slots
                .iter()
                .any(|slot| self.tags.contains(&slot.view_tag));
            return if tagged && !self.unknown_mints {
                Err(Stop::Incomplete)
            } else {
                Ok(())
            };
        }
        if self.spends.insert(tx.nullifiers.clone()) {
            for (mint, amount) in received {
                self.movements.entry(mint).or_default().spent += amount;
            }
        }
        Ok(())
    }

    /// A default-ring spend this account signed: what left the wallet is
    /// what its other outputs and its public settlements carry. Change
    /// cancels out, so no input-note history is needed; a self transfer
    /// spends exactly what it keeps.
    fn spend(
        &mut self,
        tx: &ShieldedTransaction,
        received: &BTreeMap<Pubkey, u128>,
    ) -> Result<(), Stop> {
        let Some(first) = tx.nullifiers.first() else {
            return Ok(());
        };
        let owner = self.wallet.owner;
        let key = self.wallet.viewing_key.get_transaction_viewing_key(first)?;
        let context = self
            .groups
            .as_ref()
            .and_then(|groups| transact_context(tx, groups));
        if self.groups.is_some() && tx.ring_config.is_none() && context.is_none() {
            return Err(Stop::Incomplete);
        }
        if Some(key.pubkey()) != tx.tx_viewing_pk {
            // A sponsor signing as fee payer owns no inputs merely by
            // paying. An actual owner whose key cannot read the spend
            // needs context this bounded reader does not have.
            return if context.is_some_and(|cx| cx.owners.contains(&owner)) {
                Err(Stop::Incomplete)
            } else {
                Ok(())
            };
        }
        let cx = context.ok_or(Stop::Incomplete)?;
        if !matches!(
            cx.data.circuit.uncached(),
            CircuitId::ConfidentialSigner(..)
        ) || cx.owners != [owner]
        {
            return Err(Stop::Incomplete);
        }
        if !self.spends.insert(tx.nullifiers.clone()) {
            return Ok(());
        }
        let records = self.recipient_records(tx)?;
        let salt = tx.salt.ok_or(Stop::Incomplete)?;
        let mut net = BTreeMap::<Pubkey, i128>::new();
        self.private_outputs(tx, &key, salt, &records, &mut net)?;
        self.settlements(&cx, &mut net)?;
        for mint in received.keys() {
            net.entry(*mint).or_default();
        }
        for (mint, net) in net {
            let kept = received.get(&mint).copied().unwrap_or_default();
            let spent = u128::try_from(kept.cast_signed() + net).map_err(|_| Stop::Incomplete)?;
            self.movements.entry(mint).or_default().spent += spent;
        }
        Ok(())
    }

    /// The user records of the accounts `tx`'s other outputs are tagged with.
    fn recipient_records(
        &self,
        tx: &ShieldedTransaction,
    ) -> Result<HashMap<Pubkey, UserRecord>, Stop> {
        let owners: Vec<_> = tx
            .output_slots
            .iter()
            .filter(|slot| slot.view_tag != self.own_tag)
            .map(|slot| Pubkey::new_from_array(slot.view_tag))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if owners.is_empty() {
            return Ok(HashMap::new());
        }
        let response = self.wallet.client.get_user_records(owners.clone(), None)?;
        if response.records.len() != owners.len() {
            return Err(Stop::Incomplete);
        }
        owners
            .into_iter()
            .zip(response.records)
            .map(|(owner, record)| {
                let record = record
                    .filter(|record| record.owner == owner)
                    .ok_or(Stop::Incomplete)?;
                Ok((owner, record))
            })
            .collect()
    }

    /// The private payments of `tx` to other wallets, each decrypted with the
    /// transaction's viewing key and checked against its commitment.
    fn private_outputs(
        &mut self,
        tx: &ShieldedTransaction,
        key: &ViewingKey,
        salt: [u8; 16],
        records: &HashMap<Pubkey, UserRecord>,
        net: &mut BTreeMap<Pubkey, i128>,
    ) -> Result<(), Stop> {
        for (index, slot) in tx.output_slots.iter().enumerate() {
            let context = &slot.output_context;
            if slot.view_tag == self.own_tag
                || self.padding.contains(&(context.tree_id, context.hash))
            {
                continue;
            }
            let body = activity::confidential_body(slot).ok_or(Stop::Incomplete)?;
            let index = u32::try_from(index).map_err(|_| Stop::Incomplete)?;
            let plaintext = Confidential::decrypt_with_tx_key(key, &body, salt, index)
                .map_err(|_| Stop::Incomplete)?;
            let record = &records[&Pubkey::new_from_array(slot.view_tag)];
            let owner = PublicKey::from_ed25519(record.owner.as_array());
            let note = match plaintext.into_utxo(owner, self.assets) {
                Ok(note) => note,
                Err(TransactionError::UnknownAsset(_)) if self.discover => {
                    return Err(Stop::NeedAssets)
                }
                Err(TransactionError::UnknownAsset(_)) => {
                    self.unresolved |= self.reports_unresolved;
                    continue;
                }
                Err(_) => return Err(Stop::Incomplete),
            };
            if note.ring_program_id.is_some()
                || note.data.utxo_data().is_some()
                || note.data.ring_data().is_some()
                || note.hash(
                    &record.nullifier_pubkey,
                    &[0; 32],
                    &[0; 32],
                    context.tree_id,
                )? != context.hash
            {
                return Err(Stop::Incomplete);
            }
            *net.entry(note.asset.asset).or_default() += i128::from(note.amount);
            self.outputs.push(TransactionOutput {
                recipient: record.owner.to_string(),
                mint: mint_name(&note.asset.asset),
                amount: note.amount,
                is_public: false,
            });
        }
        Ok(())
    }

    /// The public legs of the spend: a withdrawal leaves the wallet, a
    /// deposit in the same instruction comes back.
    fn settlements(
        &mut self,
        cx: &TransactContext,
        net: &mut BTreeMap<Pubkey, i128>,
    ) -> Result<(), Stop> {
        let settlements =
            settlement_accounts(&cx.data.interface_transfers, cx.data.circuit, &cx.accounts)
                .ok_or(Stop::Incomplete)?;
        let mut offset = 0;
        for leg in &cx.data.interface_transfers {
            let mint = leg
                .mint_account_position()
                .map_or(SOL_MINT, |position| settlements[offset + position]);
            // SOL: [interface, recipient]. SPL withdrawal:
            // [cpi_authority, mint, interface, token_account, program].
            let recipient = settlements[offset + if leg.is_spl() { 3 } else { 1 }];
            offset += leg.settlement_account_count();
            if self.assets.asset_id(&mint).is_err() {
                if self.discover {
                    return Err(Stop::NeedAssets);
                }
                self.unresolved |= self.reports_unresolved;
                continue;
            }
            let amount = i128::from(leg.amount());
            if leg.is_deposit() {
                *net.entry(mint).or_default() -= amount;
            } else {
                *net.entry(mint).or_default() += amount;
                self.outputs.push(TransactionOutput {
                    recipient: recipient.to_string(),
                    mint: mint_name(&mint),
                    amount: leg.amount(),
                    is_public: true,
                });
            }
        }
        Ok(())
    }

    /// One row per mint the signature moved, as activity and overview
    /// classify it, so the same row reads equal from every path.
    fn entries(
        &self,
        signature: Signature,
        transactions: &[ShieldedTransaction],
    ) -> Result<Vec<ActivityEntry>, Stop> {
        let recipients: Vec<_> = transactions
            .iter()
            .flat_map(|tx| {
                activity::recipients(tx, |slot| {
                    self.tags.contains(&slot.view_tag)
                        || self.owned.contains_key(&slot.output_context.hash)
                })
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let deposit = transactions.iter().any(|tx| tx.proofless);
        let mut entries = Vec::new();
        for (&mint, movement) in &self.movements {
            let (kind, amount) = movement.classify(deposit, self.pays_another);
            if amount == 0 {
                continue;
            }
            let amount = u64::try_from(amount)
                .map_err(|_| ClientError::Rpc("activity amount exceeds u64".into()))?;
            let mut entry = activity::activity_entry(
                HistoryEntry {
                    kind,
                    mint,
                    amount,
                    tx_signature: signature,
                    slot: transactions[0].slot,
                },
                self.assets,
            )?;
            if matches!(kind, HistoryKind::Sent | HistoryKind::Withdrawal) {
                entry.recipients.clone_from(&recipients);
            }
            entries.push(entry);
        }
        Ok(entries)
    }
}

impl Movement {
    /// What the movement was from this wallet's side, and how much. `deposit`
    /// when the signature holds a proofless deposit, `pays_another` when an
    /// output is tagged for another wallet.
    fn classify(&self, deposit: bool, pays_another: bool) -> (HistoryKind, u128) {
        let Self { received, spent } = *self;
        if spent == 0 {
            let kind = if deposit {
                HistoryKind::Deposit
            } else {
                HistoryKind::Received
            };
            (kind, received)
        } else if spent == received {
            (HistoryKind::SelfTransfer, spent)
        } else if received > spent {
            (HistoryKind::Deposit, received - spent)
        } else if pays_another {
            (HistoryKind::Sent, spent - received)
        } else {
            (HistoryKind::Withdrawal, spent - received)
        }
    }
}

/// Whether `slot` holds a merge's output.
fn is_merge_output(slot: &OutputSlot) -> bool {
    matches!(
        slot.output_data(),
        Some(OutputDataEncoding::VerifiablyEncrypted(blob) | OutputDataEncoding::Encrypted(blob))
            if blob.first() == Some(&EncryptedScheme::Merge.as_byte())
    )
}

struct TransactContext {
    data: TransactIxData,
    accounts: Vec<Pubkey>,
    owners: Vec<Pubkey>,
}

/// Bind the indexer's event to a real SPP invocation, including ciphertexts,
/// commitments and resolved owner tags. A matching byte sequence elsewhere in
/// the transaction is not an instruction or evidence for a settlement.
fn transact_context(
    tx: &ShieldedTransaction,
    groups: &ConfirmedInstructionGroups,
) -> Option<TransactContext> {
    for instruction in groups
        .groups
        .iter()
        .flat_map(|group| std::iter::once(&group.outer).chain(&group.inner))
    {
        if instruction.program_id != PROGRAM_ID_PUBKEY
            || instruction.data.first() != Some(&tag::TRANSACT)
        {
            continue;
        }
        let data = TransactIxData::deserialize(instruction.data.get(1..)?).ok()?;
        if !describes(tx, &data, &instruction.accounts) {
            continue;
        }
        let settlements = settlement_accounts(
            &data.interface_transfers,
            data.circuit,
            &instruction.accounts,
        )?;
        let start = 4 + data.tree_contexts.len() + data.inputs.len();
        let cache_accounts = data.circuit.cache_access().map_or(0, |access| {
            usize::from(access.read_bitmap != 0) + 2 * usize::from(access.writes_cache())
        });
        let end = instruction
            .accounts
            .len()
            .checked_sub(cache_accounts + settlements.len())?;
        let owners = instruction.accounts.get(start..end)?.to_vec();
        return Some(TransactContext {
            data,
            accounts: instruction.accounts.clone(),
            owners,
        });
    }
    None
}

/// Whether the indexer's event is of `data` invoked with `accounts`: the
/// same nullifiers, viewing key and salt, and the same commitment,
/// ciphertext and owner tag in every output.
fn describes(tx: &ShieldedTransaction, data: &TransactIxData, accounts: &[Pubkey]) -> bool {
    let account = |index: u8| accounts.get(usize::from(index)).map(Pubkey::to_bytes);
    data.inputs
        .iter()
        .map(|input| &input.nullifier_hash)
        .eq(&tx.nullifiers)
        && data.outputs.len() == tx.output_slots.len()
        && Some(data.tx_viewing_pk) == tx.tx_viewing_pk.map(|key| *key.as_bytes())
        && Some(data.salt) == tx.salt
        && data
            .outputs
            .iter()
            .zip(&tx.output_slots)
            .all(|(output, slot)| {
                output.utxo_hash == slot.output_context.hash
                    && output.data.as_deref() == Some(slot.payload.as_slice())
                    && fetch_tag(&output.owner_tag, account).ok() == Some(slot.view_tag)
            })
}

impl Wallet {
    /// Fetch only the shielded events of `signature` and their confirmed
    /// Solana transaction, then decrypt this wallet's rows. Does not scan or
    /// warm the wallet's history or spendable-note cache. Asset/recipient
    /// registry reads may be needed, but no history pages are fetched.
    ///
    /// A cold wallet can read its default-ring outgoing transfers and public
    /// withdrawals using its transaction viewing key, without old input notes.
    /// `outputs` keeps each private payment and public withdrawal separate,
    /// excluding own change and padding. Block time and network fee come from
    /// the same confirmed RPC read, including when indexing is still pending.
    /// `Incomplete` reports unsupported spends or missing metadata rather than
    /// returning an incorrect empty result. Recipient-tagged dummy padding
    /// (possible on an exact-balance private send) is also incomplete: a cold
    /// reader cannot authenticate it as padding without an output opening.
    /// Use [`Self::transaction_with_prepared`] when the prepared spend was
    /// saved. Only `Ready` with no entries means there are no activity rows
    /// for this wallet's configured assets.
    pub fn transaction(&self, signature: String) -> Result<TransactionLookup, WalletError> {
        transaction(self, signature, None)
    }

    /// Like [`Self::transaction`], with output openings from a prepared spend
    /// (including one restored after restart). Matching dummy commitments let
    /// an exact-balance send be read without input-note history. Other outputs
    /// and public settlements are verified as usual; saved amounts are not
    /// used to infer the result. Unmatched openings cannot hide unreadable
    /// outputs.
    ///
    /// This reads activity details; use [`Self::confirm`] to confirm a payment.
    pub fn transaction_with_prepared(
        &self,
        signature: String,
        pending: &PreparedTransaction,
    ) -> Result<TransactionLookup, WalletError> {
        transaction(self, signature, Some(pending))
    }
}

#[cfg(test)]
mod tests;

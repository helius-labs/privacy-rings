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
    fetch_spl_asset_registrations, rpc::solana_rpc::ConfirmedInstructionGroups, ClientError, Rpc,
};
use spr_interface::{
    event::OutputDataEncoding,
    instruction::{fetch_tag, settlement_accounts, tag, CircuitId, TransactIxData},
    PROGRAM_ID_PUBKEY,
};
use spr_keypair::PublicKey;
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
    // A single confirmed RPC read, including a real `null` when unavailable.
    // The convenience transaction fetcher polls missing signatures for 30s.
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
    let indexed = indexed?;
    let confirmed = confirmed.map_err(|error| ClientError::Rpc(error.to_string()))?;
    let mut event_ids = HashSet::new();
    let mut transactions = Vec::with_capacity(indexed.transactions.len());
    let slot = confirmed
        .as_ref()
        .map(|tx| tx.slot)
        .or_else(|| indexed.transactions.first().map(|tx| tx.transaction.slot));
    let block_time = confirmed.as_ref().and_then(|tx| tx.block_time);
    let fee = confirmed
        .as_ref()
        .and_then(|tx| tx.transaction.meta.as_ref())
        .map(|meta| meta.fee);
    for event in indexed.transactions {
        let tx = event.transaction;
        if tx.tx_signature != signature
            || Some(tx.slot) != slot
            || !event_ids.insert(event.event_index)
        {
            return Err(ClientError::Rpc("inconsistent signature lookup response".into()).into());
        }
        transactions.push(tx);
    }
    // Seed the shared cache only with a slot the indexed events agree on.
    if let (Some(slot), Some(time)) = (slot, block_time) {
        wallet
            .block_times()
            .insert(slot, history::BlockTime::Known(time));
    }
    let result = |status, mut entries: Vec<ActivityEntry>, outputs: Vec<TransactionOutput>| {
        for entry in &mut entries {
            entry.block_time = block_time;
        }
        TransactionLookup {
            status,
            entries,
            outputs,
            slot,
            block_time,
            fee,
            indexed_slot: indexed.context.slot,
        }
    };
    if slot.is_none() {
        return Ok(result(Status::NotFound, vec![], vec![]));
    }
    if slot.is_some_and(|slot| slot > indexed.context.slot) {
        return Ok(result(Status::PendingIndexing, vec![], vec![]));
    }
    if transactions.is_empty() {
        return Ok(result(Status::Ready, vec![], vec![]));
    }
    if confirmed
        .as_ref()
        .and_then(|tx| tx.transaction.meta.as_ref())
        .is_some_and(|meta| meta.err.is_some())
    {
        return Err(ClientError::Rpc(
            "indexer returned shielded events for a failed transaction".into(),
        )
        .into());
    }
    let (discover, mut registry) = {
        let mut assets = wallet.assets();
        (assets.discovers(), assets.registry(&wallet.client)?.clone())
    };
    let mut details = wallet.lookup_details(
        signature,
        &transactions,
        &registry,
        discover,
        confirmed.as_ref(),
        &padding,
    )?;
    if matches!(details, Details::NeedAssets) && discover {
        for mint in fetch_spl_asset_registrations(&wallet.client, slot)? {
            if registry.asset_id(&mint.asset).ok() != Some(mint.asset_id) {
                registry.insert(mint.asset_id, mint.asset)?;
            }
        }
        details = wallet.lookup_details(
            signature,
            &transactions,
            &registry,
            false,
            confirmed.as_ref(),
            &padding,
        )?;
    }
    let (status, entries, outputs) = match details {
        Details::Complete(entries, outputs) => (Status::Ready, entries, outputs),
        Details::Unresolved(entries, outputs) => (Status::Incomplete, entries, outputs),
        Details::Incomplete | Details::NeedAssets => {
            return Ok(result(Status::Incomplete, vec![], vec![]))
        }
    };
    wallet.assets().remember_registry(registry);
    Ok(result(status, entries, outputs))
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

enum Details {
    Complete(Vec<ActivityEntry>, Vec<TransactionOutput>),
    /// As a scan reads the transaction: outputs in an asset the registry does
    /// not list are left out.
    Unresolved(Vec<ActivityEntry>, Vec<TransactionOutput>),
    NeedAssets,
    Incomplete,
}

#[derive(Default)]
struct Movement {
    received: u128,
    spent: u128,
}

impl Wallet {
    fn lookup_details(
        &self,
        signature: Signature,
        transactions: &[ShieldedTransaction],
        assets: &AssetRegistry,
        discover: bool,
        confirmed: Option<&Confirmed>,
        padding: &HashSet<(u16, [u8; 32])>,
    ) -> Result<Details, WalletError> {
        let decoded = decrypt(&self.keys, transactions, assets)?;
        let unknown = !decoded.unknown_asset_ids.is_empty() || !decoded.unknown_mints.is_empty();
        if discover && unknown {
            return Ok(Details::NeedAssets);
        }
        // A wallet of configured mints does not report the assets it leaves out.
        let discovers = self.assets().discovers();
        let mut unresolved = unknown && discovers;
        let owned = verify_owned(&self.keys, &decoded)?;
        let by_hash: HashMap<_, _> = owned
            .utxos
            .iter()
            .map(|utxo| (utxo.utxo_hash, utxo))
            .collect();
        let mut movements = BTreeMap::<Pubkey, Movement>::new();
        let mut outputs = Vec::new();
        let mut counted = HashSet::new();
        let mut spends = HashSet::new();
        let own_tag = self.address.signing_pubkey.confidential_view_tag()?;
        let own_hash = self.address.owner_hash()?;
        let mut tags: HashSet<_> = self
            .keys
            .viewing_public_keys()
            .iter()
            .map(|key| key.u())
            .collect();
        tags.insert(own_tag);
        let mut pays_another = false;
        let deposit = transactions.iter().any(|tx| tx.proofless);
        let groups = confirmed
            .cloned()
            .and_then(|tx| ConfirmedInstructionGroups::try_from(tx).ok());

        for tx in transactions {
            let mut received = BTreeMap::<Pubkey, u128>::new();
            for slot in &tx.output_slots {
                if let Some(note) = by_hash.get(&slot.output_context.hash) {
                    *received.entry(note.utxo.asset.asset).or_default() +=
                        u128::from(note.utxo.amount);
                    if counted.insert(note.utxo_hash) {
                        movements.entry(note.utxo.asset.asset).or_default().received +=
                            u128::from(note.utxo.amount);
                    }
                } else if matches!(slot.output_data(), Some(OutputDataEncoding::Encrypted(ref blob))
                    if blob.first() == Some(&EncryptedScheme::Confidential.as_byte()) &&
                    Confidential::embedded_viewing_pk(&blob[1..]).ok() == Some(self.address.viewing_pubkey))
                    || slot.proofless_output().is_some_and(|output| {
                        output.owner == own_hash
                            && assets
                                .asset_id(&Pubkey::new_from_array(output.asset))
                                .is_ok()
                    })
                {
                    // An output in an unlisted asset cannot be told from an unreadable one.
                    if !unresolved {
                        return Ok(Details::Incomplete);
                    }
                } else if !tags.contains(&slot.view_tag) {
                    pays_another = true;
                }
            }
            if tx.proofless {
                continue;
            }
            if tx.may_be_merge() && tx.output_slots.iter().any(|slot| {
                matches!(slot.output_data(), Some(OutputDataEncoding::VerifiablyEncrypted(ref blob) | OutputDataEncoding::Encrypted(ref blob))
                    if blob.first() == Some(&EncryptedScheme::Merge.as_byte()))
            }) {
                if received.is_empty() && decoded.unknown_mints.is_empty() &&
                    tx.output_slots.iter().any(|slot| tags.contains(&slot.view_tag)) {
                    return Ok(Details::Incomplete);
                }
                // The existing merge decoder derives the key from the owner's
                // nullifier secret and accepts only commitment-matching notes.
                if !received.is_empty() && spends.insert(tx.nullifiers.clone()) {
                    for (mint, amount) in received {
                        movements.entry(mint).or_default().spent += amount;
                    }
                }
                continue;
            }
            let Some(first) = tx.nullifiers.first() else {
                continue;
            };
            let key = self.viewing_key.get_transaction_viewing_key(first)?;
            let context = groups
                .as_ref()
                .and_then(|groups| transact_context(tx, groups));
            if groups.is_some() && tx.ring_config.is_none() && context.is_none() {
                return Ok(Details::Incomplete);
            }
            if Some(key.pubkey()) != tx.tx_viewing_pk {
                // A sponsor signing as fee payer owns no inputs merely by
                // paying. An actual owner whose key cannot read the spend
                // needs context this bounded reader does not have.
                if context
                    .as_ref()
                    .is_some_and(|cx| cx.owners.contains(&self.owner))
                {
                    return Ok(Details::Incomplete);
                }
                continue;
            }
            let Some(cx) = context else {
                return Ok(Details::Incomplete);
            };
            if !matches!(
                cx.data.circuit.uncached(),
                CircuitId::ConfidentialSigner(..)
            ) || cx.owners != [self.owner]
            {
                return Ok(Details::Incomplete);
            }
            if !spends.insert(tx.nullifiers.clone()) {
                continue;
            }
            let owners: Vec<_> = tx
                .output_slots
                .iter()
                .filter(|slot| slot.view_tag != own_tag)
                .map(|slot| Pubkey::new_from_array(slot.view_tag))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let records = if owners.is_empty() {
                HashMap::new()
            } else {
                let response = self.client.get_user_records(owners.clone(), None)?;
                if response.records.len() != owners.len() {
                    return Ok(Details::Incomplete);
                }
                let mut records = HashMap::new();
                for (owner, record) in owners.into_iter().zip(response.records) {
                    let Some(record) = record else {
                        return Ok(Details::Incomplete);
                    };
                    if record.owner != owner {
                        return Ok(Details::Incomplete);
                    }
                    records.insert(owner, record);
                }
                records
            };
            // Outputs owned by somebody else and public settlement legs are
            // the outflow. Change cancels out, so no input-note history is
            // required. Self-transfers instead spend exactly their kept value.
            let mut net = BTreeMap::<Pubkey, i128>::new();
            let Some(salt) = tx.salt else {
                return Ok(Details::Incomplete);
            };
            for (index, slot) in tx.output_slots.iter().enumerate() {
                if slot.view_tag == own_tag
                    || padding.contains(&(slot.output_context.tree_id, slot.output_context.hash))
                {
                    continue;
                }
                let Some(OutputDataEncoding::Encrypted(blob)) = slot.output_data() else {
                    return Ok(Details::Incomplete);
                };
                let Some((&scheme, body)) = blob.split_first() else {
                    return Ok(Details::Incomplete);
                };
                if scheme != EncryptedScheme::Confidential.as_byte() {
                    return Ok(Details::Incomplete);
                }
                let Ok(plaintext) =
                    Confidential::decrypt_with_tx_key(&key, body, salt, index as u32)
                else {
                    return Ok(Details::Incomplete);
                };
                let record = &records[&Pubkey::new_from_array(slot.view_tag)];
                let owner = PublicKey::from_ed25519(record.owner.as_array());
                let note = match plaintext.into_utxo(owner, assets) {
                    Ok(note) => note,
                    Err(TransactionError::UnknownAsset(_)) if discover => {
                        return Ok(Details::NeedAssets)
                    }
                    Err(TransactionError::UnknownAsset(_)) => {
                        unresolved |= discovers;
                        continue;
                    }
                    Err(_) => return Ok(Details::Incomplete),
                };
                if note.ring_program_id.is_some()
                    || note.data.utxo_data().is_some()
                    || note.data.ring_data().is_some()
                    || note.hash(
                        &record.nullifier_pubkey,
                        &[0; 32],
                        &[0; 32],
                        slot.output_context.tree_id,
                    )? != slot.output_context.hash
                {
                    return Ok(Details::Incomplete);
                }
                *net.entry(note.asset.asset).or_default() += i128::from(note.amount);
                outputs.push(TransactionOutput {
                    recipient: record.owner.to_string(),
                    mint: mint_name(&note.asset.asset),
                    amount: note.amount,
                    is_public: false,
                });
            }
            let Some(settlements) =
                settlement_accounts(&cx.data.interface_transfers, cx.data.circuit, &cx.accounts)
            else {
                return Ok(Details::Incomplete);
            };
            let mut offset = 0;
            for leg in &cx.data.interface_transfers {
                let mint = leg
                    .mint_account_position()
                    .map_or(SOL_MINT, |i| settlements[offset + i]);
                // SOL: [interface, recipient]. SPL withdrawal:
                // [cpi_authority, mint, interface, token_account, program].
                let recipient = settlements[offset + if leg.is_spl() { 3 } else { 1 }];
                offset += leg.settlement_account_count();
                if assets.asset_id(&mint).is_err() {
                    if discover {
                        return Ok(Details::NeedAssets);
                    }
                    unresolved |= discovers;
                    continue;
                }
                *net.entry(mint).or_default() += if leg.is_deposit() {
                    -i128::from(leg.amount())
                } else {
                    i128::from(leg.amount())
                };
                if !leg.is_deposit() {
                    outputs.push(TransactionOutput {
                        recipient: recipient.to_string(),
                        mint: mint_name(&mint),
                        amount: leg.amount(),
                        is_public: true,
                    });
                }
            }
            for mint in received.keys() {
                net.entry(*mint).or_default();
            }
            for (mint, net) in net {
                let kept = received.get(&mint).copied().unwrap_or_default();
                let spent = kept as i128 + net;
                if spent < 0 {
                    return Ok(Details::Incomplete);
                }
                movements.entry(mint).or_default().spent += spent as u128;
            }
        }
        // The same signature-wide rule as activity and overview, so the
        // same row reads equal from every path.
        let recipients: Vec<_> = transactions
            .iter()
            .flat_map(|tx| {
                activity::recipients(tx, |slot| {
                    tags.contains(&slot.view_tag) || by_hash.contains_key(&slot.output_context.hash)
                })
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut entries = Vec::new();
        for (mint, movement) in movements {
            let (received, spent) = (movement.received, movement.spent);
            let (kind, amount) = if spent == 0 {
                (
                    if deposit {
                        HistoryKind::Deposit
                    } else {
                        HistoryKind::Received
                    },
                    received,
                )
            } else if spent == received {
                (HistoryKind::SelfTransfer, spent)
            } else if received > spent {
                (HistoryKind::Deposit, received - spent)
            } else {
                (
                    if pays_another {
                        HistoryKind::Sent
                    } else {
                        HistoryKind::Withdrawal
                    },
                    spent - received,
                )
            };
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
                assets,
            )?;
            if matches!(kind, HistoryKind::Sent | HistoryKind::Withdrawal) {
                entry.recipients = recipients.clone();
            }
            entries.push(entry);
        }
        Ok(if unresolved {
            Details::Unresolved(entries, outputs)
        } else {
            Details::Complete(entries, outputs)
        })
    }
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
        if data
            .inputs
            .iter()
            .map(|input| input.nullifier_hash)
            .collect::<Vec<_>>()
            != tx.nullifiers
            || data.outputs.len() != tx.output_slots.len()
            || Some(data.tx_viewing_pk) != tx.tx_viewing_pk.map(|key| *key.as_bytes())
            || Some(data.salt) != tx.salt
        {
            continue;
        }
        let same_outputs = data
            .outputs
            .iter()
            .zip(&tx.output_slots)
            .all(|(output, slot)| {
                output.utxo_hash == slot.output_context.hash
                    && output.data.as_deref() == Some(slot.payload.as_slice())
                    && fetch_tag(&output.owner_tag, |i| {
                        instruction
                            .accounts
                            .get(usize::from(i))
                            .map(|key| key.to_bytes())
                    })
                    .ok()
                        == Some(slot.view_tag)
            });
        if !same_outputs {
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

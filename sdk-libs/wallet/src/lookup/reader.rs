//! One read of a signature's events against an asset registry.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use solana_pubkey::Pubkey;
use spr_client::{rpc::OutputSlot, ClientError, Rpc, UserRecord};
use spr_interface::{
    event::OutputDataEncoding,
    instruction::{settlement_accounts, CircuitId},
};
use spr_keypair::{PublicKey, ViewingKey};
use spr_transaction::{
    decrypt, serialization::confidential::Confidential, verify_owned, AssetRegistry,
    EncryptedScheme, HistoryEntry, HistoryKind, ShieldedTransaction, TransactionError, SOL_MINT,
};

use super::{
    instruction::{transact_context, TransactContext},
    Lookup, Rows, Stop, TransactionPayment,
};
use crate::{
    activity::{self, ActivityEntry},
    asset::mint_name,
};

#[derive(Default)]
struct Movement {
    received: u128,
    spent: u128,
}

/// One read of a signature's events against a registry.
pub(super) struct Reader<'a> {
    lookup: &'a Lookup<'a>,
    assets: &'a AssetRegistry,
    /// Whether an unlisted asset stops the read, to list the pool's
    /// registrations first.
    discover: bool,
    /// The wallet's UTXOs among the outputs: mint and amount by commitment.
    owned: HashMap<[u8; 32], (Pubkey, u64)>,
    /// Whether an output names a mint the registry does not list.
    unknown_mints: bool,
    movements: BTreeMap<Pubkey, Movement>,
    payments: Vec<TransactionPayment>,
    pays_another: bool,
    unresolved: bool,
}

impl<'a> Reader<'a> {
    pub(super) fn new(
        lookup: &'a Lookup<'a>,
        assets: &'a AssetRegistry,
        discover: bool,
    ) -> Result<Self, Stop> {
        let keys = &lookup.wallet.keys.shielded;
        let decoded = decrypt(keys, lookup.transactions, assets)?;
        let unknown = !decoded.unknown_asset_ids.is_empty() || !decoded.unknown_mints.is_empty();
        if discover && unknown {
            return Err(Stop::NeedAssets);
        }
        Ok(Self {
            lookup,
            assets,
            discover,
            owned: verify_owned(keys, &decoded)?
                .utxos
                .iter()
                .map(|utxo| (utxo.utxo_hash, (utxo.utxo.asset.asset, utxo.utxo.amount)))
                .collect(),
            unknown_mints: !decoded.unknown_mints.is_empty(),
            movements: BTreeMap::new(),
            payments: Vec::new(),
            pays_another: false,
            unresolved: unknown && lookup.discovers,
        })
    }

    pub(super) fn read(mut self) -> Result<Rows, Stop> {
        for tx in self.lookup.transactions {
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
            entries: self.entries()?,
            payments: self.payments,
            unresolved: self.unresolved,
        })
    }

    /// What `tx` pays this wallet, per mint.
    fn incoming(&mut self, tx: &ShieldedTransaction) -> Result<BTreeMap<Pubkey, u128>, Stop> {
        let mut received = BTreeMap::<Pubkey, u128>::new();
        for (position, slot) in tx.output_slots.iter().enumerate() {
            let hash = slot.output_context.hash;
            if let Some(&(mint, amount)) = self.owned.get(&hash) {
                *received.entry(mint).or_default() += u128::from(amount);
                self.movements.entry(mint).or_default().received += u128::from(amount);
            } else if self.is_own_unread(slot) {
                // An output in an unlisted asset is left out, as a scan
                // leaves it out.
                if !self.is_unlisted(tx, position)? {
                    return Err(Stop::Incomplete);
                }
            } else if !self.lookup.tags.contains(&slot.view_tag) {
                self.pays_another = true;
            }
        }
        Ok(received)
    }

    /// Whether `slot` is addressed to this wallet and is not among its UTXOs.
    fn is_own_unread(&self, slot: &OutputSlot) -> bool {
        let confidential = activity::confidential_body(slot).is_some_and(|body| {
            Confidential::embedded_viewing_pk(&body).ok()
                == Some(self.lookup.wallet.keys.address.viewing_pubkey)
        });
        confidential
            || slot.proofless_output().is_some_and(|output| {
                output.owner == self.lookup.own_hash
                    && self
                        .assets
                        .asset_id(&Pubkey::new_from_array(output.asset))
                        .is_ok()
            })
    }

    /// Whether the output of `tx` at `position` is in an asset the registry
    /// does not list: what decoding it alone reports.
    fn is_unlisted(&self, tx: &ShieldedTransaction, position: usize) -> Result<bool, Stop> {
        let mut alone = tx.clone();
        for (other, slot) in alone.output_slots.iter_mut().enumerate() {
            if other != position {
                slot.payload.clear();
            }
        }
        let keys = &self.lookup.wallet.keys.shielded;
        let decoded = decrypt(keys, std::slice::from_ref(&alone), self.assets)?;
        Ok(!decoded.unknown_asset_ids.is_empty() || !decoded.unknown_mints.is_empty())
    }

    /// A merge of this wallet's UTXOs spends what it makes. The merge decoder
    /// derives its key from the owner's nullifier secret and accepts only
    /// commitment-matching UTXOs.
    fn merge(
        &mut self,
        tx: &ShieldedTransaction,
        received: BTreeMap<Pubkey, u128>,
    ) -> Result<(), Stop> {
        if received.is_empty() {
            let tagged = tx
                .output_slots
                .iter()
                .any(|slot| self.lookup.tags.contains(&slot.view_tag));
            return if tagged && !self.unknown_mints {
                Err(Stop::Incomplete)
            } else {
                Ok(())
            };
        }
        for (mint, amount) in received {
            self.movements.entry(mint).or_default().spent += amount;
        }
        Ok(())
    }

    /// A default-ring spend this account signed: what left the wallet is
    /// what its other outputs and its public settlements carry. Change
    /// cancels out, so no input-UTXO history is needed; a self transfer
    /// spends exactly what it keeps.
    fn spend(
        &mut self,
        tx: &ShieldedTransaction,
        received: &BTreeMap<Pubkey, u128>,
    ) -> Result<(), Stop> {
        let Some(first) = tx.nullifiers.first() else {
            return Ok(());
        };
        let owner = self.lookup.wallet.owner;
        let key = self
            .lookup
            .wallet
            .keys
            .viewing
            .get_transaction_viewing_key(first)?;
        let context = transact_context(tx, &self.lookup.groups);
        if tx.ring_config.is_none() && context.is_none() {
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
        if !cx.signed
            || !matches!(
                cx.data.circuit.uncached(),
                CircuitId::ConfidentialSigner(..)
            )
            || cx.owners != [owner]
        {
            return Err(Stop::Incomplete);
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
            .filter(|slot| slot.view_tag != self.lookup.own_tag)
            .map(|slot| Pubkey::new_from_array(slot.view_tag))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if owners.is_empty() {
            return Ok(HashMap::new());
        }
        let response = self
            .lookup
            .wallet
            .client
            .get_user_records(owners.clone(), None)?;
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
            if slot.view_tag == self.lookup.own_tag
                || self
                    .lookup
                    .padding
                    .contains(&(context.tree_id, context.hash))
            {
                continue;
            }
            let body = activity::confidential_body(slot).ok_or(Stop::Incomplete)?;
            let index = u32::try_from(index).map_err(|_| Stop::Incomplete)?;
            let plaintext = Confidential::decrypt_with_tx_key(key, &body, salt, index)
                .map_err(|_| Stop::Incomplete)?;
            let record = &records[&Pubkey::new_from_array(slot.view_tag)];
            let owner = PublicKey::from_ed25519(record.owner.as_array());
            let utxo = match plaintext.into_utxo(owner, self.assets) {
                Ok(utxo) => utxo,
                Err(TransactionError::UnknownAsset(_)) if self.discover => {
                    return Err(Stop::NeedAssets)
                }
                Err(TransactionError::UnknownAsset(_)) => {
                    self.unresolved |= self.lookup.discovers;
                    continue;
                }
                Err(_) => return Err(Stop::Incomplete),
            };
            if utxo.ring_program_id.is_some()
                || utxo.data.utxo_data().is_some()
                || utxo.data.ring_data().is_some()
                || utxo
                    .hash(
                        &record.nullifier_pubkey,
                        &[0; 32],
                        &[0; 32],
                        context.tree_id,
                    )
                    .ok()
                    != Some(context.hash)
            {
                return Err(Stop::Incomplete);
            }
            *net.entry(utxo.asset.asset).or_default() += i128::from(utxo.amount);
            self.payments.push(TransactionPayment {
                recipient: record.owner.to_string(),
                mint: mint_name(&utxo.asset.asset),
                amount: utxo.amount,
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
                self.unresolved |= self.lookup.discovers;
                continue;
            }
            let amount = i128::from(leg.amount());
            if leg.is_deposit() {
                *net.entry(mint).or_default() -= amount;
            } else {
                *net.entry(mint).or_default() += amount;
                self.payments.push(TransactionPayment {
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
    fn entries(&self) -> Result<Vec<ActivityEntry>, Stop> {
        let Lookup {
            signature,
            transactions,
            ..
        } = *self.lookup;
        let recipients = transactions
            .iter()
            .flat_map(|tx| {
                activity::recipients(tx, |slot| {
                    self.lookup.tags.contains(&slot.view_tag)
                        || self.owned.contains_key(&slot.output_context.hash)
                })
            })
            .collect::<BTreeSet<_>>();
        let deposit = transactions.iter().any(|tx| tx.proofless);
        let mut entries = Vec::new();
        for (&mint, movement) in &self.movements {
            let (kind, amount) = movement.classify(deposit, self.pays_another);
            if amount == 0 {
                continue;
            }
            let amount = u64::try_from(amount)
                .map_err(|_| ClientError::Rpc("activity amount exceeds u64".into()))?;
            entries.push(activity::activity_entry(
                HistoryEntry {
                    kind,
                    mint,
                    amount,
                    tx_signature: signature,
                    slot: transactions[0].slot,
                },
                self.assets,
                &recipients,
            )?);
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

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::compiled_instruction::CompiledInstruction;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status_client_types::UiCompiledInstruction;
use spr_client::{
    compile_message,
    rpc::{OutputContext, OutputSlot},
    ComputeBudgetConfig, UtxoScanResult,
};
use spr_interface::{
    event::{EventKind, InputTreeSequence, TransactEvent},
    instruction::{
        fetch_tag, tag, CircuitId, InputUtxo, TransactIxData, TransactProof, TreeContext,
    },
    pda,
    state::SplAssetRegistry,
    verifying_keys::CacheAccess,
    PROGRAM_ID_PUBKEY,
};
use spr_keypair::X25519Pubkey;
use spr_program::instruction::Transact;
use spr_transaction::{
    decrypt, instructions::transact::ConfidentialTransaction, verify_owned, AssetRegistry, History,
    Mint, ShieldedTransaction, Utxo, WalletUtxo, SOL_MINT,
};
use spr_user_registry_interface::{MergeEncryptionScheme, UserRecord};

use super::super::{config, open, rpc_wallet_asked};
use crate::{operation::OutputOpening, TransactionLookup, Wallet};

/// One asset's private payments and public withdrawals in a spend.
pub(crate) type Leg<'a> = (Mint, &'a [(&'a Wallet, u64)], &'a [(&'a Wallet, u64)]);

/// A wallet that is only an identity: nothing is asked of it.
pub(crate) fn identity(signer: &Keypair) -> Wallet {
    open(signer).unwrap()
}

/// A real encrypted default-ring spend as the chain and the indexer hold it.
/// Its source UTXOs are known only here: a lookup gets neither them nor any
/// history page.
#[derive(Clone)]
pub(crate) struct Fixture {
    pub(crate) signature: Signature,
    /// `getTransaction`'s answer.
    pub(crate) chain: Value,
    pub(crate) events: Vec<ShieldedTransaction>,
    pub(crate) registry: AssetRegistry,
    pub(crate) utxos: Vec<WalletUtxo>,
    pub(crate) records: HashMap<Pubkey, UserRecord>,
    /// The spend's outputs, as its prepared transaction keeps them.
    pub(crate) openings: Vec<OutputOpening>,
}

impl Fixture {
    /// `sender` pays `recipient` the two amounts in each of `assets`.
    pub(crate) fn spend(
        sender: &Keypair,
        recipient: &Wallet,
        private: u64,
        withdrawal: u64,
        assets: &[Mint],
    ) -> Self {
        Self::spend_with_cache(sender, recipient, private, withdrawal, assets, false)
    }

    /// [`Self::spend`], reading its inputs from a cache when `cached`.
    pub(crate) fn spend_with_cache(
        sender: &Keypair,
        recipient: &Wallet,
        private: u64,
        withdrawal: u64,
        assets: &[Mint],
        cached: bool,
    ) -> Self {
        let (private, withdrawals) = ([(recipient, private)], [(recipient, withdrawal)]);
        let legs: Vec<Leg> = assets
            .iter()
            .map(|asset| (*asset, &private[..], &withdrawals[..]))
            .collect();
        Self::spend_legs(sender, &legs, cached)
    }

    /// One spend paying each leg's nonzero amounts in that leg's asset.
    pub(crate) fn spend_legs(signer: &Keypair, legs: &[Leg], cached: bool) -> Self {
        Self::spend_altered(signer, legs, cached, |_| {})
    }

    /// [`Self::spend_legs`] with its instruction data as `alter` leaves it,
    /// on the chain and in the indexer alike.
    pub(crate) fn spend_altered(
        signer: &Keypair,
        legs: &[Leg],
        cached: bool,
        alter: impl Fn(&mut TransactIxData),
    ) -> Self {
        let sender = &identity(signer);
        let payer = sender.owner;
        let mut registry = AssetRegistry::default();
        for (mint, _, _) in legs {
            if mint.asset != SOL_MINT {
                registry.insert(mint.asset_id, mint.asset).unwrap();
            }
        }
        let utxos = source_utxos(sender, legs);
        let mut transaction = ConfidentialTransaction::new(utxos.clone(), payer).unwrap();
        let mut settlements = Vec::new();
        for (asset, private, withdrawals) in legs {
            for &(recipient, amount) in private.iter().filter(|(_, amount)| *amount > 0) {
                if asset.asset == SOL_MINT {
                    transaction
                        .transfer_sol(&recipient.keys.address, amount)
                        .unwrap();
                } else {
                    transaction
                        .transfer(&recipient.keys.address, asset.asset, amount)
                        .unwrap();
                }
            }
            for &(recipient, amount) in withdrawals.iter().filter(|(_, amount)| *amount > 0) {
                settlements.push(
                    transaction
                        .withdraw_to(
                            asset.asset,
                            amount,
                            recipient.owner,
                            (asset.asset != SOL_MINT).then(pda::spl_token_program_id),
                        )
                        .unwrap(),
                );
            }
        }
        let inputs = transaction.encrypt(&sender.keys.shielded).unwrap();
        let tree_id = inputs.output_tree_id;
        let (input_count, output_count) = (
            inputs.input_utxos.len() as u8,
            inputs.output_utxos.len() as u8,
        );
        // Only what the wire shows, as the indexer reads it back.
        let mut builder = Transact {
            payer,
            input_trees: vec![pda::tree(0)],
            output_tree: pda::tree(tree_id),
            owner_signers: vec![sender.owner],
            interface_transfer_accounts: settlements,
            data: TransactIxData {
                expiry_unix_ts: u64::MAX,
                attestation: None,
                tx_viewing_pk: inputs.external_data.tx_viewing_pk,
                salt: inputs.external_data.salt,
                interface_transfers: inputs
                    .external_data
                    .interface_transfers
                    .iter()
                    .map(|leg| leg.interface_transfer())
                    .collect(),
                data_hash: None,
                ring_data_hash: None,
                outputs: inputs.external_data.outputs.clone(),
                messages: vec![],
                private_tx_hash: [0; 32],
                circuit: CircuitId::ConfidentialSigner(input_count, output_count, 3),
                proof: TransactProof::zeroed(),
                inputs: inputs
                    .input_utxos
                    .iter()
                    .filter(|input| !input.compact)
                    .map(|input| InputUtxo {
                        nullifier_hash: input.nullifier(),
                        tree_index: 0,
                    })
                    .collect(),
                tree_contexts: vec![TreeContext {
                    utxo_tree_root_index: 0,
                    nullifier_tree_root_index: 0,
                }],
            },
        };
        alter(&mut builder.data);
        let ix = if cached {
            builder.data.circuit = CircuitId::ConfidentialSignerCached(
                input_count,
                output_count,
                3,
                CacheAccess {
                    read_bitmap: 1,
                    write_slots: CacheAccess::NO_WRITES,
                },
            );
            builder.instruction_with_cache_read(pda::cache(&payer, 9).0)
        } else {
            builder.instruction()
        };
        let emitted = TransactEvent {
            input_trees: vec![InputTreeSequence {
                tree: pda::tree(0).to_bytes(),
                first_input_queue_seq: 0,
            }],
            output_tree: pda::tree(tree_id).to_bytes(),
            first_output_leaf_index: 100,
        };
        let (signature, chain) = landed(signer, &ix, EventKind::Transact, &emitted);
        Self {
            signature,
            chain,
            events: vec![event(signature, &ix, &builder.data, tree_id)],
            registry,
            utxos,
            records: records(legs),
            openings: inputs
                .output_utxos
                .iter()
                .map(|output| OutputOpening::from_output(output, tree_id))
                .collect(),
        }
    }

    /// The chain's transaction becomes `ix` alone, which emitted `event`.
    pub(crate) fn land(
        &mut self,
        payer: &Keypair,
        ix: &Instruction,
        kind: EventKind,
        event: &impl borsh::BorshSerialize,
    ) {
        (self.signature, self.chain) = landed(payer, ix, kind, event);
        for event in &mut self.events {
            event.tx_signature = self.signature;
        }
    }

    /// What a history scan by `owner` holds of the spend.
    pub(crate) fn scan(&self, owner: &Wallet) -> UtxoScanResult {
        let decoded = decrypt(&owner.keys.shielded, &self.events, &self.registry).unwrap();
        let mut utxos = self.utxos.clone();
        utxos.extend(verify_owned(&owner.keys.shielded, &decoded).unwrap().utxos);
        let view_tag = owner
            .keys
            .address
            .signing_pubkey
            .confidential_view_tag()
            .unwrap();
        UtxoScanResult {
            asset_registry: self.registry.clone(),
            spendable: Default::default(),
            history: History {
                transactions: self.events.clone(),
                utxos,
                view_tags: [view_tag].into(),
                ..Default::default()
            },
        }
    }

    /// The indexer's answer for the signature, indexed up to `slot`.
    pub(crate) fn indexer(&self, slot: u64) -> Value {
        let transactions: Vec<Value> = self
            .events
            .iter()
            .enumerate()
            .map(|(index, event)| json!({"eventIndex": index, "transaction": indexed(event)}))
            .collect();
        json!({"context": {"slot": slot, "blockTime": 0}, "transactions": transactions})
    }

    /// `signer`'s wallet over the chain and indexer of the spend, knowing its
    /// assets; the methods it was asked. It must not fetch history.
    pub(crate) fn open(self, signer: &Keypair) -> (Wallet, Arc<Mutex<Vec<String>>>) {
        let registry = self.registry.clone();
        let (wallet, asked) = self.open_without_assets(signer);
        wallet.assets.remember_registry(registry);
        (wallet, asked)
    }

    /// [`Self::open`], for a wallet that has read no asset yet.
    pub(crate) fn open_without_assets(self, signer: &Keypair) -> (Wallet, Arc<Mutex<Vec<String>>>) {
        let indexed = self.indexer(10);
        rpc_wallet_asked(signer, config(), move |method, params| {
            let result = match method {
                "getShieldedTransactionsBySignature" => indexed.clone(),
                "getTransaction" => self.chain.clone(),
                "getProgramAccounts" => asset_registry_accounts(&self.utxos),
                "getUserRecords" => user_records(&self.records, params),
                _ => panic!("lookup must not fetch history: {method}"),
            };
            json!({"result": result})
        })
    }

    /// `signer`'s wallet over an indexer whose history holds the spend and
    /// a chain that lists its assets: a read finds its UTXOs.
    pub(crate) fn scanned(self, signer: &Keypair) -> Wallet {
        let page = |data: Value| json!({"context": {"slot": 10, "blockTime": 0}, "data": data, "paginationToken": null});
        let events: Vec<Value> = self.events.iter().map(indexed).collect();
        let signature = self.signature.to_string();
        let history = page(json!([{"slot": 10, "signature": signature, "events": events}]));
        let answer = move |method: &str, _: &Value| {
            let result = match method {
                "getSlot" => json!(10),
                "getBlockHeight" => json!(1),
                "getShieldedTransactionsByTags" => history.clone(),
                "getEncryptedUtxosByTags" | "getShieldedTransactionsByNullifiers" => {
                    page(json!([]))
                }
                "getProgramAccounts" => asset_registry_accounts(&self.utxos),
                _ => panic!("unexpected request: {method}"),
            };
            json!({"result": result})
        };
        rpc_wallet_asked(signer, config(), answer).0
    }

    /// What `signer`'s wallet reads of the spend without its openings.
    pub(crate) fn read(self, signer: &Keypair) -> TransactionLookup {
        self.read_with(signer, Vec::new())
    }

    pub(crate) fn read_with(
        self,
        signer: &Keypair,
        openings: Vec<OutputOpening>,
    ) -> TransactionLookup {
        let signature = self.signature.to_string();
        let (wallet, _) = self.open(signer);
        wallet.transaction(signature, openings).unwrap()
    }
}

/// One UTXO of 100 per leg, in that leg's asset, for `sender` to spend.
fn source_utxos(sender: &Wallet, legs: &[Leg]) -> Vec<WalletUtxo> {
    let address = &sender.keys.address;
    legs.iter()
        .enumerate()
        .map(|(index, (asset, _, _))| {
            let utxo = Utxo {
                owner: address.signing_pubkey,
                asset: *asset,
                amount: 100,
                blinding: [index as u8 + 1; 32],
                ring_program_id: None,
                data: Default::default(),
            };
            let utxo_hash = utxo
                .hash(&address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
                .unwrap();
            WalletUtxo {
                nullifier: utxo.nullifier(&utxo_hash, &sender.keys.nullifier).unwrap(),
                utxo,
                nullifier_pubkey: address.nullifier_pubkey,
                utxo_hash,
                tx_viewing_key: None,
                data_hash: None,
                ring_data_hash: None,
                tree_id: 0,
                leaf_index: index as u64,
                latest_tree_id: None,
                slot: 1,
                tx_signature: Signature::from([1; 64]),
                slot_index: index as u32,
            }
        })
        .collect()
}

/// The registry record of every private recipient.
fn records(legs: &[Leg]) -> HashMap<Pubkey, UserRecord> {
    legs.iter()
        .flat_map(|(_, private, _)| private.iter())
        .map(|(recipient, _)| {
            let record = UserRecord {
                owner: recipient.owner,
                bump: 0,
                nullifier_pubkey: recipient.keys.address.nullifier_pubkey,
                viewing_pubkey: *recipient.keys.address.viewing_pubkey.as_bytes(),
                merge_encryption: MergeEncryptionScheme::Disabled,
            };
            (recipient.owner, record)
        })
        .collect()
}

/// The indexer's event for `ix`, landed in slot 10.
fn event(
    signature: Signature,
    ix: &Instruction,
    data: &TransactIxData,
    tree_id: u16,
) -> ShieldedTransaction {
    let output_slots = data
        .outputs
        .iter()
        .enumerate()
        .map(|(index, output)| OutputSlot {
            view_tag: fetch_tag(&output.owner_tag, |account| {
                ix.accounts
                    .get(usize::from(account))
                    .map(|account| account.pubkey.to_bytes())
            })
            .unwrap(),
            output_context: OutputContext {
                hash: output.utxo_hash,
                tree_id,
                leaf_index: 100 + index as u64,
            },
            payload: output.data.clone().unwrap_or_default(),
        })
        .collect();
    ShieldedTransaction {
        slot: 10,
        tx_signature: signature,
        event_index: Some(0),
        tx_viewing_pk: Some(X25519Pubkey::from_bytes(data.tx_viewing_pk).unwrap()),
        salt: Some(data.salt),
        nullifiers: data
            .inputs
            .iter()
            .map(|input| input.nullifier_hash)
            .collect(),
        output_slots,
        messages: vec![],
        proofless: false,
        ring_config: None,
        ring_program_id: None,
    }
}

/// A shielded-pool instruction of `data`, without accounts.
pub(crate) fn pool_instruction(data: Vec<u8>) -> Instruction {
    Instruction::new_with_bytes(PROGRAM_ID_PUBKEY, &data, Vec::new())
}

/// `getTransaction`'s answer for `ix` alone, signed and paid by `payer` and
/// landed in slot 10 for 5000 lamports, where it emitted `event`.
pub(crate) fn landed(
    payer: &Keypair,
    ix: &Instruction,
    kind: EventKind,
    event: &impl borsh::BorshSerialize,
) -> (Signature, Value) {
    let message = compile_message(
        &payer.pubkey(),
        std::slice::from_ref(ix),
        Default::default(),
        ComputeBudgetConfig::new(1_000_000),
    )
    .unwrap();
    let pool = message
        .static_account_keys()
        .iter()
        .position(|key| *key == PROGRAM_ID_PUBKEY)
        .unwrap();
    let mut data = vec![tag::EMIT_EVENT, kind as u8];
    data.extend(borsh::to_vec(event).unwrap());
    let emit = CompiledInstruction::new_from_raw_parts(pool as u8, data, Vec::new());
    let signature = payer.sign_message(&message.serialize());
    let transaction = VersionedTransaction {
        signatures: vec![signature],
        message,
    };
    let chain = json!({
        "slot": 10,
        "blockTime": 0,
        "version": 1,
        "transaction": [STANDARD.encode(wincode::serialize(&transaction).unwrap()), "base64"],
        "meta": {
            "err": null,
            "status": {"Ok": null},
            "fee": 5000,
            "preBalances": [],
            "postBalances": [],
            "innerInstructions": [{
                "index": 0,
                "instructions": [UiCompiledInstruction::from(&emit, Some(2))]
            }],
            "logMessages": [],
            "preTokenBalances": [],
            "postTokenBalances": [],
            "rewards": []
        }
    });
    (signature, chain)
}

fn base58(hash: [u8; 32]) -> String {
    spr_api::Hash::from(hash).to_base58()
}

/// `event` as the indexer serves it.
fn indexed(event: &ShieldedTransaction) -> Value {
    let output_slots: Vec<Value> = event
        .output_slots
        .iter()
        .map(|slot| {
            let context = &slot.output_context;
            json!({
                "viewTag": base58(slot.view_tag),
                "payload": STANDARD.encode(&slot.payload),
                "outputContext": {
                    "hash": base58(context.hash),
                    "tree": pda::tree(context.tree_id).to_string(),
                    "treeId": context.tree_id,
                    "leafIndex": context.leaf_index
                }
            })
        })
        .collect();
    json!({
        "slot": event.slot,
        "txSignature": event.tx_signature.to_string(),
        "eventIndex": event.event_index,
        "txViewingPk": event.tx_viewing_pk.map(|key| STANDARD.encode(key.as_bytes())),
        "salt": event.salt.map(|salt| STANDARD.encode(salt)),
        "proofless": event.proofless,
        "nullifiers": event.nullifiers.iter().copied().map(base58).collect::<Vec<_>>(),
        "messages": [],
        "outputSlots": output_slots
    })
}

/// `getProgramAccounts`' answer: the registry entry of each token in `utxos`.
fn asset_registry_accounts(utxos: &[WalletUtxo]) -> Value {
    utxos
        .iter()
        .map(|utxo| utxo.utxo.asset)
        .filter(|mint| mint.asset != SOL_MINT)
        .map(|mint| {
            let data = SplAssetRegistry::account_bytes(mint.asset, mint.asset_id);
            json!({
                "pubkey": pda::spl_asset_registry(&mint.asset).to_string(),
                "account": {
                    "owner": PROGRAM_ID_PUBKEY.to_string(),
                    "lamports": 1000000,
                    "executable": false,
                    "rentEpoch": 0,
                    "data": [STANDARD.encode(data), "base64"]
                }
            })
        })
        .collect()
}

/// `getUserRecords`' answer: the record of each owner asked for, or `null`.
pub(crate) fn user_records(records: &HashMap<Pubkey, UserRecord>, params: &Value) -> Value {
    let records: Vec<Value> = params["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|owner| Pubkey::from_str(owner.as_str().unwrap()).unwrap())
        .map(|owner| match records.get(&owner) {
            Some(record) => json!({
                "owner": record.owner.to_string(),
                "nullifierPubkey": base58(record.nullifier_pubkey),
                "viewingPubkey": STANDARD.encode(record.viewing_pubkey),
                "mergeEncryption": 0
            }),
            None => Value::Null,
        })
        .collect();
    json!({"context": {"slot": 10, "blockTime": 0}, "records": records})
}

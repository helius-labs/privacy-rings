use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{
    compile_message,
    rpc::{OutputContext, OutputSlot},
    ComputeBudgetConfig, UtxoScanResult,
};
use spr_interface::{
    instruction::{fetch_tag, CircuitId, InputUtxo, TransactIxData, TransactProof, TreeContext},
    pda, PROGRAM_ID_PUBKEY,
};
use spr_program::instruction::Transact;
use spr_transaction::{
    decrypt, instructions::transact::ConfidentialTransaction, verify_owned, AssetRegistry, History,
    Mint, ShieldedTransaction, Utxo, WalletUtxo, SOL_MINT,
};
use spr_user_registry_interface::MergeEncryptionScheme;

use super::super::{config, open, rpc_wallet_asked};
use crate::{operation::OutputOpening, prepared::PreparedTransaction, Wallet};

/// One asset's private payments and public withdrawals in a spend.
pub(crate) type Leg<'a> = (Mint, &'a [(&'a Wallet, u64)], &'a [(&'a Wallet, u64)]);

/// A wallet that is only an identity: nothing is asked of it.
pub(crate) fn identity(signer: &Keypair) -> Wallet {
    open(signer).unwrap()
}

pub(crate) struct Fixture {
    pub(crate) signature: Signature,
    pub(crate) chain: Value,
    pub(crate) events: Vec<ShieldedTransaction>,
    pub(crate) registry: AssetRegistry,
    pub(crate) utxos: Vec<WalletUtxo>,
    pub(crate) records: HashMap<Pubkey, spr_user_registry_interface::UserRecord>,
    /// The spend's outputs, as its prepared transaction keeps them.
    pub(crate) openings: Vec<OutputOpening>,
}

impl Fixture {
    /// Real encrypted default-ring spend, with known source UTXOs only in the
    /// fixture. The lookup receives neither those UTXOs nor any history page.
    pub(crate) fn spend(
        sender: &Wallet,
        recipient: &Wallet,
        private: u64,
        withdrawal: u64,
        assets: &[Mint],
    ) -> Self {
        Self::spend_with_cache(sender, recipient, private, withdrawal, assets, false)
    }

    pub(crate) fn spend_with_cache(
        sender: &Wallet,
        recipient: &Wallet,
        private: u64,
        withdrawal: u64,
        assets: &[Mint],
        cached: bool,
    ) -> Self {
        Self::spend_to_outputs(
            sender,
            &[(recipient, private)],
            &[(recipient, withdrawal)],
            assets,
            cached,
        )
    }

    pub(crate) fn spend_to_outputs(
        sender: &Wallet,
        private: &[(&Wallet, u64)],
        withdrawals: &[(&Wallet, u64)],
        assets: &[Mint],
        cached: bool,
    ) -> Self {
        let legs: Vec<Leg> = assets
            .iter()
            .map(|asset| (*asset, private, withdrawals))
            .collect();
        Self::spend_legs(sender, &legs, cached)
    }

    /// One spend paying each leg's outputs in that leg's asset.
    pub(crate) fn spend_legs(sender: &Wallet, legs: &[Leg], cached: bool) -> Self {
        let payer = sender.owner;
        let mut registry = AssetRegistry::default();
        for (mint, _, _) in legs {
            if mint.asset != SOL_MINT {
                registry.insert(mint.asset_id, mint.asset).unwrap();
            }
        }
        let mut utxos = Vec::new();
        for (index, (asset, _, _)) in legs.iter().enumerate() {
            let utxo = Utxo {
                owner: sender.keys.address.signing_pubkey,
                asset: *asset,
                amount: 100,
                blinding: [index as u8 + 1; 32],
                ring_program_id: None,
                data: Default::default(),
            };
            let hash = utxo
                .hash(&sender.keys.address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
                .unwrap();
            let nullifier = utxo.nullifier(&hash, &sender.keys.nullifier).unwrap();
            utxos.push(WalletUtxo {
                utxo,
                nullifier_pubkey: sender.keys.address.nullifier_pubkey,
                utxo_hash: hash,
                nullifier,
                tx_viewing_key: None,
                data_hash: None,
                ring_data_hash: None,
                tree_id: 0,
                leaf_index: index as u64,
                latest_tree_id: None,
                slot: 1,
                tx_signature: Signature::from([1; 64]),
                slot_index: index as u32,
            });
        }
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
        let openings = inputs
            .output_utxos
            .iter()
            .map(|output| OutputOpening::from_output(output, tree_id))
            .collect();
        // Read back only wire-visible data, just as the indexer does.
        let data = TransactIxData {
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
            circuit: CircuitId::ConfidentialSigner(
                inputs.input_utxos.len() as u8,
                inputs.output_utxos.len() as u8,
                3,
            ),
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
        };
        let mut builder = Transact {
            payer,
            input_trees: vec![pda::tree(0)],
            output_tree: pda::tree(tree_id),
            owner_signers: vec![sender.owner],
            interface_transfer_accounts: settlements,
            data,
        };
        let ix = if cached {
            builder.data.circuit = CircuitId::ConfidentialSignerCached(
                inputs.input_utxos.len() as u8,
                inputs.output_utxos.len() as u8,
                3,
                spr_interface::verifying_keys::CacheAccess {
                    read_bitmap: 1,
                    write_slots: spr_interface::verifying_keys::CacheAccess::NO_WRITES,
                },
            );
            builder.instruction_with_cache_read(pda::cache(&payer, 9).0)
        } else {
            builder.instruction()
        };
        let signature = Signature::from([12; 64]);
        let message = compile_message(
            &payer,
            std::slice::from_ref(&ix),
            Default::default(),
            ComputeBudgetConfig::new(1_000_000),
        )
        .unwrap();
        let signed = VersionedTransaction {
            signatures: vec![signature],
            message,
        };
        let chain = json!({"slot": 10, "blockTime": 0, "version": 1,
            "transaction": {"signatures": [signature.to_string()], "message": {
                "header": signed.message.header(),
                "accountKeys": signed.message.static_account_keys().iter().map(ToString::to_string).collect::<Vec<_>>(),
                "recentBlockhash": signed.message.recent_blockhash().to_string(),
                "instructions": signed.message.instructions().iter().map(|ix| solana_transaction_status_client_types::UiCompiledInstruction::from(ix, None)).collect::<Vec<_>>(),
                "addressTableLookups": []
            }},
            "meta": {"err": null, "status": {"Ok": null}, "fee": 5000,
                "preBalances": [], "postBalances": [], "innerInstructions": [], "logMessages": [],
                "preTokenBalances": [], "postTokenBalances": [], "rewards": []}
        });
        let event = ShieldedTransaction {
            slot: 10,
            tx_signature: signature,
            event_index: Some(0),
            tx_viewing_pk: Some(
                spr_keypair::X25519Pubkey::from_bytes(builder.data.tx_viewing_pk).unwrap(),
            ),
            salt: Some(builder.data.salt),
            nullifiers: builder
                .data
                .inputs
                .iter()
                .map(|input| input.nullifier_hash)
                .collect(),
            output_slots: builder
                .data
                .outputs
                .iter()
                .enumerate()
                .map(|(index, output)| OutputSlot {
                    view_tag: fetch_tag(&output.owner_tag, |i| {
                        ix.accounts
                            .get(usize::from(i))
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
                .collect(),
            messages: vec![],
            proofless: false,
            ring_config: None,
            ring_program_id: None,
        };
        let records = legs
            .iter()
            .flat_map(|(_, private, _)| private.iter())
            .map(|(recipient, _)| {
                let record = spr_user_registry_interface::UserRecord {
                    owner: recipient.owner,
                    bump: 0,
                    nullifier_pubkey: recipient.keys.address.nullifier_pubkey,
                    viewing_pubkey: *recipient.keys.address.viewing_pubkey.as_bytes(),
                    merge_encryption: MergeEncryptionScheme::Disabled,
                };
                (recipient.owner, record)
            })
            .collect();
        Self {
            signature,
            chain,
            events: vec![event],
            registry,
            utxos,
            records,
            openings,
        }
    }

    /// A prepared spend holding this fixture's output openings.
    pub(crate) fn prepared(&self, signer: &Keypair) -> PreparedTransaction {
        let mut pending = super::super::unsigned(signer);
        pending.openings = self.openings.clone();
        pending
    }

    pub(crate) fn scan(&self, owner: &Wallet) -> UtxoScanResult {
        let decoded = decrypt(&owner.keys.shielded, &self.events, &self.registry).unwrap();
        let mut utxos = self.utxos.clone();
        utxos.extend(verify_owned(&owner.keys.shielded, &decoded).unwrap().utxos);
        UtxoScanResult {
            asset_registry: self.registry.clone(),
            spendable: Default::default(),
            history: History {
                transactions: self.events.clone(),
                utxos,
                view_tags: [owner
                    .keys
                    .address
                    .signing_pubkey
                    .confidential_view_tag()
                    .unwrap()]
                .into(),
                ..Default::default()
            },
        }
    }

    pub(crate) fn indexer(&self, slot: u64) -> Value {
        json!({"context": {"slot": slot, "blockTime": 0}, "transactions": self.events.iter().enumerate().map(|(index, tx)| json!({
            "eventIndex": index, "transaction": {
                "slot": tx.slot, "txSignature": tx.tx_signature.to_string(), "eventIndex": tx.event_index,
                "txViewingPk": tx.tx_viewing_pk.map(|key| STANDARD.encode(key.as_bytes())),
                "salt": tx.salt.map(|salt| STANDARD.encode(salt)), "proofless": tx.proofless,
                "nullifiers": tx.nullifiers.iter().map(|hash| spr_api::Hash::from(*hash).to_base58()).collect::<Vec<_>>(),
                "messages": [], "outputSlots": tx.output_slots.iter().map(|slot| json!({
                    "viewTag": spr_api::Hash::from(slot.view_tag).to_base58(), "payload": STANDARD.encode(&slot.payload),
                    "outputContext": {"hash": spr_api::Hash::from(slot.output_context.hash).to_base58(),
                        "tree": pda::tree(slot.output_context.tree_id).to_string(), "treeId": slot.output_context.tree_id,
                        "leafIndex": slot.output_context.leaf_index}
                })).collect::<Vec<_>>()
            }
        })).collect::<Vec<_>>()})
    }

    pub(crate) fn open(self, signer: &Keypair) -> (Wallet, Arc<Mutex<Vec<String>>>) {
        self.open_with_registry(signer, true)
    }

    pub(crate) fn open_with_registry(
        self,
        signer: &Keypair,
        preload: bool,
    ) -> (Wallet, Arc<Mutex<Vec<String>>>) {
        let registry = self.registry.clone();
        let indexed = self.indexer(10);
        let (wallet, calls) = rpc_wallet_asked(
            signer,
            config(),
            move |method, params| match method {
                "getShieldedTransactionsBySignature" => json!({"result": indexed}),
                "getTransaction" => json!({"result": self.chain}),
                "getProgramAccounts" => {
                    json!({"result": self.utxos.iter().filter(|utxo| utxo.utxo.asset.asset != SOL_MINT).map(|utxo| {
                let mint = utxo.utxo.asset;
                json!({"pubkey": pda::spl_asset_registry(&mint.asset).to_string(), "account": {
                    "owner": PROGRAM_ID_PUBKEY.to_string(), "lamports": 1000000, "executable": false, "rentEpoch": 0,
                    "data": [STANDARD.encode(spr_interface::state::SplAssetRegistry::account_bytes(mint.asset, mint.asset_id)), "base64"]
                }})
            }).collect::<Vec<_>>()})
                }
                "getUserRecords" => {
                    let records = params["owners"].as_array().unwrap().iter().map(|owner| {
                    let owner = Pubkey::from_str(owner.as_str().unwrap()).unwrap();
                    self.records.get(&owner).map(|record| json!({"owner": record.owner.to_string(),
                        "nullifierPubkey": spr_api::Hash::from(record.nullifier_pubkey).to_base58(),
                        "viewingPubkey": STANDARD.encode(record.viewing_pubkey), "mergeEncryption": 0}))
                }).collect::<Vec<_>>();
                    json!({"result": {"context": {"slot": 10, "blockTime": 0}, "records": records}})
                }
                _ => panic!("lookup must not fetch history: {method}"),
            },
        );
        if preload {
            wallet.assets().remember_registry(registry);
        }
        (wallet, calls)
    }
}

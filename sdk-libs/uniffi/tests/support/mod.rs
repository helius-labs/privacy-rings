//! What the bindings' tests share: an application's transport, and the
//! chain and indexer answers it serves.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex},
    thread::ThreadId,
};

use solana_address::Address;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{NULLIFIER_TREE_HEIGHT, STATE_TREE_HEIGHT};
use spr_indexer_api::{
    Context, EncryptedUtxoMatch, Hash, Page, RingsOutputContext, RingsOutputSlot,
    SerializableSignature, TransactionOutputs,
};
use spr_keypair::{PublicKey, ShieldedAddress, X25519Pubkey};
use spr_transaction::{
    serialization::proofless::{Proofless, ProoflessEncode},
    AssetRegistry, Data, Mint, OwnerCx, Utxo, UtxoSerialization,
};
use spr_uniffi::{
    derivation_message, SprTransport, TransportError, TransportRequest, TransportResponse,
    WalletConfig, WalletKeys,
};
use spr_user_registry_interface::{user_record_pda, user_registry_program_id, UserRecord};

pub const RPC_URL: &str = "https://rpc.example/?api-key=rpc-secret";
pub const INDEXER_URL: &str = "https://indexer.example/v1/spr?api-key=indexer-secret";
/// The indexer is asked at `<base>/<method>?api-key=...`.
pub const INDEXER_BASE: &str = "https://indexer.example/v1/spr/";
/// The slot the RPC is at.
pub const RPC_SLOT: u64 = 5;
pub const TREE: u16 = 2;
/// The height the RPC says its blockhash is good until.
pub const LAST_VALID_BLOCK_HEIGHT: u64 = 100;
/// The time the RPC gives every block.
pub const BLOCK_TIME: i64 = 1_700_000_000;
/// A loopback prover, which needs no signed policy. No test reaches it.
pub const PROVER_URL: &str = "http://127.0.0.1:3001";

pub fn config() -> WalletConfig {
    config_at(RPC_URL)
}

pub fn config_at(rpc_url: &str) -> WalletConfig {
    WalletConfig {
        rpc_url: rpc_url.to_string(),
        indexer_url: INDEXER_URL.to_string(),
        prover_url: PROVER_URL.to_string(),
        prover_tee_network: None,
        prover_sync_only: None,
        max_spend_inputs: None,
        reuse_notes_ms: None,
        mints: None,
        priority_fee_lamports: None,
    }
}

/// What the application would implement over its HTTP client: a Solana RPC
/// at [`RPC_SLOT`] with no account at any address, and an indexer with no
/// transactions that has persisted `indexer_slot`. Or one that fails every
/// request.
pub struct Transport {
    indexer_slot: Option<u64>,
    /// The pool's registrations the RPC lists, as `(mint, asset id)`.
    pub registrations: Mutex<Vec<(Address, u64)>>,
    /// The slot every indexer request required of the indexer, in order.
    pub required: Mutex<Vec<Option<u64>>>,
    /// The bound every request carried, in order.
    pub timeouts: Mutex<Vec<Option<u32>>>,
    /// The page the indexer lists the wallet's deposits with, when it has any.
    pub deposits: Mutex<Option<serde_json::Value>>,
    /// The account the RPC has at every address it has no other for, when
    /// it has one.
    pub account: Mutex<Option<serde_json::Value>>,
    /// The accounts the RPC has at these addresses, base58.
    pub accounts: Mutex<HashMap<String, serde_json::Value>>,
    /// Whether the indexer was asked, the method, and the thread asked on.
    pub seen: Mutex<Vec<(bool, String, ThreadId)>>,
    /// The status and headers the RPC answers with, when not a result.
    pub rpc_refusal: Mutex<Option<(u16, HashMap<String, String>)>>,
    /// The transactions the RPC was sent, as their bytes.
    pub sent: Mutex<Vec<Vec<u8>>>,
    /// How many requests, from the first, wait here before they are answered.
    held: (Mutex<usize>, Condvar),
}

impl Transport {
    fn new(indexer_slot: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            indexer_slot,
            registrations: Mutex::default(),
            required: Mutex::default(),
            timeouts: Mutex::default(),
            deposits: Mutex::default(),
            account: Mutex::default(),
            accounts: Mutex::default(),
            seen: Mutex::default(),
            rpc_refusal: Mutex::default(),
            sent: Mutex::default(),
            held: (Mutex::new(0), Condvar::new()),
        })
    }

    pub fn at(indexer_slot: u64) -> Arc<Self> {
        Self::new(Some(indexer_slot))
    }

    pub fn empty() -> Arc<Self> {
        Self::at(RPC_SLOT)
    }

    pub fn failing() -> Arc<Self> {
        Self::new(None)
    }

    /// Answers nothing until [`Self::release`].
    pub fn holding() -> Arc<Self> {
        let transport = Self::empty();
        *transport.held.0.lock().unwrap() = usize::MAX;
        transport
    }

    /// Answers its first request only after [`Self::release`], and the ones
    /// after it at once.
    pub fn holding_the_first() -> Arc<Self> {
        let transport = Self::empty();
        *transport.held.0.lock().unwrap() = 1;
        transport
    }

    pub fn release(&self) {
        *self.held.0.lock().unwrap() = 0;
        self.held.1.notify_all();
    }

    /// Blocks until `count` requests have arrived.
    pub fn wait_for_requests(&self, count: usize) {
        for _ in 0..500 {
            if self.seen.lock().unwrap().len() >= count {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the wallet never asked the transport");
    }

    /// How many times the RPC was asked `method`.
    pub fn asked_of_rpc(&self, method: &str) -> usize {
        let asked = self.methods(false);
        asked.iter().filter(|asked| *asked == method).count()
    }

    /// The methods asked of the indexer, or of the Solana RPC, in order.
    pub fn methods(&self, of_indexer: bool) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(indexer, _, _)| *indexer == of_indexer)
            .map(|(_, method, _)| method.clone())
            .collect()
    }

    /// The account the RPC has at `address`.
    fn account_at(&self, address: Option<&str>) -> serde_json::Value {
        let known = address.and_then(|address| self.accounts.lock().unwrap().get(address).cloned());
        let account = known.or_else(|| self.account.lock().unwrap().clone());
        serde_json::json!(account)
    }
}

/// The indexer's proof that each of `leaves` is, or is not, in the tree of
/// `call`: a path of zeros, which only a prover would look into.
fn witnesses(call: &serde_json::Value, in_tree: bool) -> serde_json::Value {
    let zero = Hash([0; 32]);
    let proofs: Vec<_> = call["params"]["leaves"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|leaf| {
            let context = serde_json::json!({
                "treeType": u8::from(!in_tree),
                "tree": call["params"]["treeAccount"],
            });
            if in_tree {
                serde_json::json!({
                    "leaf": leaf,
                    "merkleContext": context,
                    "path": vec![zero.clone(); STATE_TREE_HEIGHT],
                    "leafIndex": 0,
                    "root": Hash([3; 32]),
                    "rootSeq": 1,
                    "rootIndex": 0,
                })
            } else {
                serde_json::json!({
                    "leaf": leaf,
                    "merkleContext": context,
                    "path": vec![zero.clone(); NULLIFIER_TREE_HEIGHT],
                    "lowElement": zero,
                    "lowElementIndex": 0,
                    "highElement": Hash([u8::MAX; 32]),
                    "highElementIndex": 1,
                    "root": Hash([4; 32]),
                    "rootSeq": 1,
                    "rootIndex": 0,
                })
            }
        })
        .collect();
    serde_json::json!({ "context": { "blockTime": 0, "slot": RPC_SLOT }, "proofs": proofs })
}

#[async_trait::async_trait]
impl SprTransport for Transport {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError> {
        let call: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let method = call["method"].as_str().unwrap_or_default().to_string();
        let indexer = request.url.starts_with(INDEXER_BASE);
        self.timeouts.lock().unwrap().push(request.timeout_ms);
        let arrived = {
            let mut seen = self.seen.lock().unwrap();
            seen.push((indexer, method.clone(), std::thread::current().id()));
            seen.len() - 1
        };
        drop(
            self.held
                .1
                .wait_while(self.held.0.lock().unwrap(), |held| arrived < *held)
                .unwrap(),
        );
        if let Some((status, headers)) = self.rpc_refusal.lock().unwrap().clone() {
            if !indexer {
                return Ok(TransportResponse {
                    status,
                    headers,
                    body: b"refused".to_vec(),
                });
            }
        }
        let Some(indexer_slot) = self.indexer_slot else {
            return Err(TransportError::Failed {
                reason: format!("could not connect to {}", request.url),
                status: None,
            });
        };
        if indexer {
            self.required
                .lock()
                .unwrap()
                .push(call["params"]["minContextSlot"].as_u64());
        }
        let result = if indexer && indexer_slot < RPC_SLOT {
            // As an indexer that has not reached the slot asked for answers.
            let error = serde_json::json!({
                "code": -32016,
                "message": "Minimum context slot has not been reached",
                "data": { "contextSlot": indexer_slot },
            });
            let body = serde_json::json!({ "jsonrpc": "2.0", "id": call["id"], "error": error });
            return Ok(TransportResponse {
                status: 200,
                headers: HashMap::new(),
                body: serde_json::to_vec(&body).unwrap(),
            });
        } else if indexer {
            match method.as_str() {
                "getMerkleProofs" => witnesses(&call, true),
                "getNonInclusionProofs" => witnesses(&call, false),
                _ => {
                    let deposits = self.deposits.lock().unwrap().clone();
                    deposits
                        .filter(|_| method == "getEncryptedUtxosByTags")
                        .unwrap_or_else(|| {
                            serde_json::json!({
                                "context": { "blockTime": 0, "slot": indexer_slot },
                                "outputTreeId": TREE,
                                "data": [],
                                "paginationToken": null,
                            })
                        })
                }
            }
        } else {
            match method.as_str() {
                "getSlot" => serde_json::json!(RPC_SLOT),
                "getBlockHeight" => serde_json::json!(1),
                "getBlockTime" => serde_json::json!(BLOCK_TIME),
                "sendTransaction" => {
                    use base64::Engine;
                    let wire = base64::engine::general_purpose::STANDARD
                        .decode(call["params"][0].as_str().unwrap_or_default())
                        .unwrap();
                    let transaction: VersionedTransaction = wincode::deserialize(&wire).unwrap();
                    self.sent.lock().unwrap().push(wire);
                    serde_json::json!(transaction.signatures[0].to_string())
                }
                "getSignatureStatuses" => {
                    let landed = serde_json::json!({
                        "slot": RPC_SLOT,
                        "confirmations": null,
                        "err": null,
                        "status": { "Ok": null },
                        "confirmationStatus": "confirmed",
                    });
                    let asked = call["params"][0].as_array().map_or(0, Vec::len);
                    serde_json::json!({
                        "context": { "slot": RPC_SLOT },
                        "value": vec![landed; asked],
                    })
                }
                "getLatestBlockhash" => serde_json::json!({
                    "context": { "slot": RPC_SLOT },
                    "value": {
                        "blockhash": Address::new_from_array([7; 32]).to_string(),
                        "lastValidBlockHeight": LAST_VALID_BLOCK_HEIGHT,
                    },
                }),
                "getProgramAccounts" => {
                    let listed = self.registrations.lock().unwrap();
                    listed
                        .iter()
                        .map(|(mint, asset_id)| registration(mint, *asset_id))
                        .collect()
                }
                "getMultipleAccounts" => {
                    let accounts: Vec<_> = call["params"][0]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|address| self.account_at(address.as_str()))
                        .collect();
                    serde_json::json!({ "context": { "slot": RPC_SLOT }, "value": accounts })
                }
                _ => {
                    let account = self.account_at(call["params"][0].as_str());
                    serde_json::json!({ "context": { "slot": RPC_SLOT }, "value": account })
                }
            }
        };
        let body = serde_json::json!({ "jsonrpc": "2.0", "id": call["id"], "result": result });
        Ok(TransportResponse {
            status: 200,
            headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

/// An account as `getAccountInfo` returns it.
pub fn account(owner: &Address, data: &[u8]) -> serde_json::Value {
    use base64::Engine;
    serde_json::json!({
        "lamports": 1_000_000,
        "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"],
        "owner": owner.to_string(),
        "executable": false,
        "rentEpoch": 0,
        "space": data.len(),
    })
}

/// The pool's registration of `mint` under `asset_id`, as
/// `getProgramAccounts` lists it.
pub fn registration(mint: &Address, asset_id: u64) -> serde_json::Value {
    let mut data = vec![spr_interface::state::discriminator::SPL_ASSET_REGISTRY];
    data.extend_from_slice(&[0; 7]);
    data.extend_from_slice(&mint.to_bytes());
    data.extend_from_slice(&asset_id.to_le_bytes());
    assert_eq!(data.len(), spr_interface::state::SplAssetRegistry::SIZE);
    serde_json::json!({
        "pubkey": spr_interface::pda::spl_asset_registry(mint).to_string(),
        "account": account(&spr_interface::PROGRAM_ID_PUBKEY, &data),
    })
}

/// The account's Ed25519 signature over its derivation message.
pub fn signature(signer: &Keypair) -> Vec<u8> {
    let message = derivation_message(signer.pubkey().to_string()).unwrap();
    signer.sign_message(&message).as_ref().to_vec()
}

/// The user registry's record of `owner` with these keys, as `getAccountInfo`
/// returns it.
pub fn user_record(
    owner: &Keypair,
    nullifier_pubkey: &[u8],
    viewing_pubkey: &[u8],
    merging: bool,
) -> serde_json::Value {
    let owner = owner.pubkey();
    let (_, bump) = user_record_pda(&owner);
    let mut data = vec![UserRecord::DISCRIMINATOR];
    data.extend_from_slice(&owner.to_bytes());
    data.push(bump);
    data.extend_from_slice(nullifier_pubkey);
    data.extend_from_slice(viewing_pubkey);
    data.push(merging.into());
    assert_eq!(data.len(), UserRecord::SIZE);
    account(&user_registry_program_id(), &data)
}

/// A proofless deposit of `amount` lamports to the wallet of `owner`, as the
/// indexer lists it: one plaintext output in `slot`, under the tag of the
/// wallet's viewing key.
pub fn deposit_page(
    owner: &Keypair,
    keys: &WalletKeys,
    amount: u64,
    slot: u64,
) -> serde_json::Value {
    deposit_page_of(owner, keys, Mint::SOL, amount, slot)
}

/// [`deposit_page`] of `asset`: SOL, or a mint the pool registered.
pub fn deposit_page_of(
    owner: &Keypair,
    keys: &WalletKeys,
    asset: Mint,
    amount: u64,
    slot: u64,
) -> serde_json::Value {
    let registered = (asset != Mint::SOL).then_some((asset.asset_id, asset.asset));
    let assets = AssetRegistry::new(registered).unwrap();
    let address = ShieldedAddress {
        signing_pubkey: PublicKey::from_ed25519(&owner.pubkey().to_bytes()),
        nullifier_pubkey: keys.nullifier_public_key.clone().try_into().unwrap(),
        viewing_pubkey: X25519Pubkey::from_bytes(
            keys.viewing_public_key.clone().try_into().unwrap(),
        )
        .unwrap(),
    };
    let mut blinding = [0; 32];
    blinding[31] = 1;
    let utxo = Utxo {
        owner: address.signing_pubkey,
        asset,
        amount,
        blinding,
        ring_program_id: None,
        data: Data::default(),
    };
    let hash = utxo
        .hash(&address.nullifier_pubkey, &[0; 32], &[0; 32], TREE)
        .unwrap();
    let message = Proofless::encode(
        std::slice::from_ref(&utxo),
        &OwnerCx {
            owner: address.signing_pubkey,
            assets: &assets,
            ring_program_id: None,
            first_nullifier: None,
        },
        [0; 32],
        &ProoflessEncode {
            owner_hash: address.owner_hash().unwrap(),
            data_hash: None,
            ring_data_hash: None,
        },
    )
    .unwrap();
    let signature = Signature::from([9; 64]);
    let page = Page {
        context: Context {
            block_time: 0,
            slot: RPC_SLOT,
        },
        output_tree_id: Some(TREE),
        data: vec![TransactionOutputs {
            slot,
            signature: SerializableSignature(signature),
            outputs: vec![EncryptedUtxoMatch {
                slot,
                tx_signature: SerializableSignature(signature),
                output_slot: RingsOutputSlot {
                    view_tag: Hash(address.viewing_pubkey.u()),
                    output_context: RingsOutputContext {
                        hash: Hash(hash),
                        tree: spr_interface::pda::tree(TREE).into(),
                        tree_id: TREE,
                        leaf_index: 0,
                    },
                    payload: message.data.into(),
                },
                tx_viewing_pk: None,
                salt: None,
            }],
        }],
        pagination_token: None,
    };
    serde_json::to_value(page).unwrap()
}

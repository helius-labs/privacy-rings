//! The bindings' own behaviour, driven from Rust as Swift and Kotlin drive
//! them: a transport the application implements, calls that run on the
//! library's threads, failures as data. What a scan decrypts is the SDK
//! crates' to test.

use std::{
    collections::HashMap,
    sync::{Arc, Condvar, Mutex},
    thread::ThreadId,
};

use futures::executor::block_on;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;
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
    derivation_message, ActivityEntry, ActivityKind, RegistrationStatus, SprTransport, SprWallet,
    TokenBalance, TransportError, TransportRequest, TransportResponse, WalletConfig, WalletError,
    WalletKeys,
};
use spr_user_registry_interface::{user_record_pda, user_registry_program_id, UserRecord};

const RPC_URL: &str = "https://rpc.example/?api-key=rpc-secret";
const INDEXER_URL: &str = "https://indexer.example/v1/spr?api-key=indexer-secret";
/// The indexer is asked at `<base>/<method>?api-key=...`.
const INDEXER_BASE: &str = "https://indexer.example/v1/spr/";
/// The slot the RPC is at.
const RPC_SLOT: u64 = 5;
/// The time the RPC has for every slot.
const BLOCK_TIME: i64 = 1_700_000_000;
const TREE: u16 = 2;

fn config() -> WalletConfig {
    config_at(RPC_URL)
}

fn config_at(rpc_url: &str) -> WalletConfig {
    WalletConfig {
        rpc_url: rpc_url.to_string(),
        indexer_url: INDEXER_URL.to_string(),
    }
}

/// What the application would implement over its HTTP client: a Solana RPC
/// at [`RPC_SLOT`] with no account at any address, and an indexer with no
/// transactions that has persisted `indexer_slot`. Or one that fails every
/// request.
struct Transport {
    indexer_slot: Option<u64>,
    /// The page the indexer lists the wallet's deposits with, when it has any.
    deposits: Mutex<Option<serde_json::Value>>,
    /// The account the RPC has at every address, when it has one.
    account: Mutex<Option<serde_json::Value>>,
    /// Whether the indexer was asked, the method, and the thread asked on.
    seen: Mutex<Vec<(bool, String, ThreadId)>>,
    /// While closed, every request waits here before it is answered.
    /// The status and headers the RPC answers with, when not a result.
    rpc_refusal: Mutex<Option<(u16, HashMap<String, String>)>>,
    /// How many requests, from the first, wait here before they are answered.
    held: (Mutex<usize>, Condvar),
}

impl Transport {
    fn at(indexer_slot: u64) -> Arc<Self> {
        Arc::new(Self {
            indexer_slot: Some(indexer_slot),
            deposits: Mutex::default(),
            account: Mutex::default(),
            seen: Mutex::default(),
            rpc_refusal: Mutex::default(),
            held: (Mutex::new(0), Condvar::new()),
        })
    }

    fn empty() -> Arc<Self> {
        Self::at(RPC_SLOT)
    }

    fn failing() -> Arc<Self> {
        Arc::new(Self {
            indexer_slot: None,
            deposits: Mutex::default(),
            account: Mutex::default(),
            seen: Mutex::default(),
            rpc_refusal: Mutex::default(),
            held: (Mutex::new(0), Condvar::new()),
        })
    }

    /// Answers nothing until [`Self::release`].
    fn holding() -> Arc<Self> {
        let transport = Self::empty();
        *transport.held.0.lock().unwrap() = usize::MAX;
        transport
    }

    /// Answers its first request only after [`Self::release`], and the ones
    /// after it at once.
    fn holding_the_first() -> Arc<Self> {
        let transport = Self::empty();
        *transport.held.0.lock().unwrap() = 1;
        transport
    }

    fn release(&self) {
        *self.held.0.lock().unwrap() = 0;
        self.held.1.notify_all();
    }

    /// Blocks until `count` requests have arrived.
    fn wait_for_requests(&self, count: usize) {
        for _ in 0..500 {
            if self.seen.lock().unwrap().len() >= count {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the wallet never asked the transport");
    }

    /// The methods asked of the indexer, or of the Solana RPC, in order.
    fn methods(&self, of_indexer: bool) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(indexer, _, _)| *indexer == of_indexer)
            .map(|(_, method, _)| method.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl SprTransport for Transport {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError> {
        let call: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let method = call["method"].as_str().unwrap_or_default().to_string();
        let indexer = request.url.starts_with(INDEXER_BASE);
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
            let deposits = self.deposits.lock().unwrap().clone();
            deposits
                .filter(|_| method == "getEncryptedUtxosByTags")
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "context": { "blockTime": 0, "slot": indexer_slot },
                        "data": [],
                        "paginationToken": null,
                    })
                })
        } else {
            match method.as_str() {
                "getSlot" => serde_json::json!(RPC_SLOT),
                "getBlockTime" => serde_json::json!(BLOCK_TIME),
                _ => {
                    let account = self.account.lock().unwrap().clone();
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

fn signature(signer: &Keypair) -> Vec<u8> {
    let message = derivation_message(signer.pubkey().to_string()).unwrap();
    signer.sign_message(&message).as_ref().to_vec()
}

fn open(signer: &Keypair, transport: Arc<Transport>) -> Result<Arc<SprWallet>, WalletError> {
    block_on(SprWallet::open(
        config(),
        signer.pubkey().to_string(),
        signature(signer),
        transport,
    ))
}

#[test]
fn a_call_reaches_the_chain_through_the_applications_transport() {
    let transport = Transport::empty();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();
    assert!(
        transport.seen.lock().unwrap().is_empty(),
        "opening asks nothing"
    );

    let status = block_on(wallet.registration_status()).unwrap();

    assert_eq!(status, RegistrationStatus::NotRegistered);
    assert!(!block_on(wallet.merging_enabled()).unwrap());
    assert_eq!(
        transport.methods(false),
        ["getAccountInfo", "getAccountInfo"]
    );
    assert!(transport.methods(true).is_empty());
    let caller = std::thread::current().id();
    let seen = transport.seen.lock().unwrap();
    assert!(seen.iter().all(|(_, _, thread)| *thread != caller));
}

#[test]
fn an_overview_reads_the_indexer_at_the_rpcs_slot() {
    let transport = Transport::empty();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let overview = block_on(wallet.overview()).unwrap();

    assert!(overview.balances.is_empty(), "{:?}", overview.balances);
    assert!(overview.activity.is_empty());
    assert!(overview.unresolved_assets.asset_ids.is_empty());
    assert_eq!(transport.methods(false), ["getSlot"]);
    let asked = transport.methods(true);
    assert!(
        asked.contains(&"getShieldedTransactionsByTags".to_string()),
        "{asked:?}"
    );
    assert!(block_on(wallet.balances()).unwrap().is_empty());
    assert!(block_on(wallet.activity()).unwrap().is_empty());
}

/// The user registry's record of `owner` with these keys, as `getAccountInfo`
/// returns it.
fn user_record(
    owner: &Keypair,
    nullifier_pubkey: &[u8],
    viewing_pubkey: &[u8],
    merging: bool,
) -> serde_json::Value {
    use base64::Engine;
    let owner = owner.pubkey();
    let (_, bump) = user_record_pda(&owner);
    let mut data = vec![UserRecord::DISCRIMINATOR];
    data.extend_from_slice(&owner.to_bytes());
    data.push(bump);
    data.extend_from_slice(nullifier_pubkey);
    data.extend_from_slice(viewing_pubkey);
    data.push(merging.into());
    assert_eq!(data.len(), UserRecord::SIZE);
    serde_json::json!({
        "lamports": 1_000_000,
        "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"],
        "owner": user_registry_program_id().to_string(),
        "executable": false,
        "rentEpoch": 0,
        "space": data.len(),
    })
}

#[test]
fn the_registrys_record_says_whether_the_wallet_is_registered() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    let publish = |nullifier_pubkey: &[u8], merging| {
        let record = user_record(&signer, nullifier_pubkey, &keys.viewing_public_key, merging);
        *transport.account.lock().unwrap() = Some(record);
    };

    publish(&keys.nullifier_public_key, true);
    assert_eq!(
        block_on(wallet.registration_status()),
        Ok(RegistrationStatus::Registered)
    );
    assert_eq!(block_on(wallet.merging_enabled()), Ok(true));

    publish(&keys.nullifier_public_key, false);
    assert_eq!(block_on(wallet.merging_enabled()), Ok(false));

    // Another client's keys for the same account.
    let anothers = block_on(
        open(&Keypair::new(), Transport::empty())
            .unwrap()
            .export_keys(),
    );
    publish(&anothers.unwrap().nullifier_public_key, false);
    assert_eq!(
        block_on(wallet.registration_status()),
        Ok(RegistrationStatus::Conflict)
    );
}

/// A proofless deposit of `amount` lamports to the wallet of `owner`, as the
/// indexer lists it: one plaintext output in `slot`, under the tag of the
/// wallet's viewing key.
fn deposit_page(owner: &Keypair, keys: &WalletKeys, amount: u64, slot: u64) -> serde_json::Value {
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
        asset: Mint::SOL,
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
            assets: &AssetRegistry::default(),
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

#[test]
fn a_deposit_reads_as_a_balance_and_a_history_entry_with_its_time() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    *transport.deposits.lock().unwrap() = Some(deposit_page(&signer, &keys, 1_500, 3));

    let overview = block_on(wallet.overview()).unwrap();

    assert_eq!(
        overview.balances,
        [TokenBalance {
            mint: None,
            amount: 1_500,
            notes: 1
        }]
    );
    let deposited = ActivityEntry {
        kind: ActivityKind::Deposit,
        mint: None,
        amount: 1_500,
        signature: Signature::from([9; 64]).to_string(),
        slot: 3,
        block_time: Some(BLOCK_TIME),
        recipients: vec![],
        asset_id: 1,
    };
    assert_eq!(overview.activity, std::slice::from_ref(&deposited));
    assert!(overview.unresolved_assets.asset_ids.is_empty());
    // The note's nullifier was looked for among the spends.
    let asked = transport.methods(true);
    assert!(
        asked.contains(&"getShieldedTransactionsByNullifiers".to_string()),
        "{asked:?}"
    );

    // The slot's time is asked for once.
    assert_eq!(block_on(wallet.activity()).unwrap(), [deposited]);
    assert_eq!(block_on(wallet.balances()).unwrap(), overview.balances);
    let block_time_reads = transport
        .methods(false)
        .iter()
        .filter(|method| *method == "getBlockTime")
        .count();
    assert_eq!(block_time_reads, 1);
}

#[test]
fn an_indexer_behind_the_rpc_fails_the_read() {
    let transport = Transport::at(RPC_SLOT - 2);
    let wallet = open(&Keypair::new(), transport).unwrap();

    assert_eq!(
        block_on(wallet.overview()),
        Err(WalletError::IndexerBehind {
            indexer_slot: RPC_SLOT - 2,
            rpc_slot: RPC_SLOT,
        })
    );
}

#[test]
fn a_failed_request_is_a_failure_without_the_api_key() {
    let wallet = open(&Keypair::new(), Transport::failing()).unwrap();

    for failure in [
        block_on(wallet.registration_status()).unwrap_err(),
        block_on(wallet.overview()).unwrap_err(),
    ] {
        let WalletError::Client { reason } = &failure else {
            panic!("{failure:?}");
        };
        assert!(reason.contains("could not connect"), "{reason}");
        assert!(!reason.contains("secret"), "{reason}");
    }
}

#[test]
fn only_the_accounts_own_signature_opens_its_wallet() {
    let signer = Keypair::new();
    let pubkey = signer.pubkey().to_string();

    let anothers = signature(&Keypair::new());
    for wrong in [anothers, vec![7; 64], vec![7; 63]] {
        let outcome = block_on(SprWallet::open(
            config(),
            pubkey.clone(),
            wrong,
            Transport::empty(),
        ));
        assert_eq!(outcome.err(), Some(WalletError::InvalidDerivationSignature));
    }
    let outcome = block_on(SprWallet::open(
        config(),
        "not an address".to_string(),
        signature(&signer),
        Transport::empty(),
    ));
    assert_eq!(
        outcome.err(),
        Some(WalletError::InvalidAddress {
            address: "not an address".to_string()
        })
    );
    assert!(derivation_message("not an address".to_string()).is_err());
}

#[test]
fn exported_keys_open_the_same_wallet_and_tampered_ones_none() {
    let signer = Keypair::new();
    let pubkey = signer.pubkey().to_string();
    let wallet = open(&signer, Transport::empty()).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();

    let again = block_on(SprWallet::open_with_keys(
        config(),
        pubkey.clone(),
        keys.clone(),
        Transport::empty(),
    ))
    .unwrap();
    assert_eq!(again.shielded_address(), wallet.shielded_address());

    let mut tampered = keys;
    tampered.nullifier_public_key[0] ^= 1;
    let outcome = block_on(SprWallet::open_with_keys(
        config(),
        pubkey,
        tampered,
        Transport::empty(),
    ));
    assert_eq!(outcome.err(), Some(WalletError::InvalidWalletKeys));
}

#[test]
fn reads_run_side_by_side() {
    let transport = Transport::holding();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let readers: Vec<_> = (0..2)
        .map(|_| {
            let wallet = Arc::clone(&wallet);
            std::thread::spawn(move || block_on(wallet.registration_status()))
        })
        .collect();
    // Both are asking while neither has an answer.
    transport.wait_for_requests(2);
    transport.release();

    for reader in readers {
        assert_eq!(
            reader.join().unwrap(),
            Ok(RegistrationStatus::NotRegistered)
        );
    }
}

#[test]
fn discard_refuses_new_calls_at_once_and_waits_for_the_running_one() {
    let transport = Transport::holding_the_first();
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let running = {
        let wallet = Arc::clone(&wallet);
        std::thread::spawn(move || block_on(wallet.registration_status()))
    };
    transport.wait_for_requests(1);
    let discarding = {
        let wallet = Arc::clone(&wallet);
        std::thread::spawn(move || block_on(wallet.discard()))
    };
    // `discard` has been called once a new call is refused. A call made
    // before that is answered: only the first request is held.
    let mut refused = false;
    for _ in 0..500 {
        match block_on(wallet.merging_enabled()) {
            Err(WalletError::WalletClosed) => {
                refused = true;
                break;
            }
            answer => assert_eq!(answer, Ok(false)),
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(refused, "a call after discard is refused");
    assert!(
        !discarding.is_finished(),
        "the running call still has the wallet"
    );

    transport.release();

    assert_eq!(
        running.join().unwrap(),
        Ok(RegistrationStatus::NotRegistered)
    );
    discarding.join().unwrap();
    assert_eq!(
        block_on(wallet.export_keys()).err(),
        Some(WalletError::WalletClosed)
    );
    // Public, and no call into the wallet.
    assert!(!wallet.shielded_address().is_empty());
    // Discarding again is nothing.
    block_on(wallet.discard());
}

#[test]
fn an_rpc_that_refuses_fails_the_call_without_naming_its_url() {
    // A key in the path and one spelled another way: neither is `api-key=`.
    let rpc_url = "https://rpc.example/v2/path-secret?API-KEY=query-secret";
    let transport = Transport::empty();
    *transport.rpc_refusal.lock().unwrap() = Some((500, HashMap::new()));
    let signer = Keypair::new();
    let wallet = block_on(SprWallet::open(
        config_at(rpc_url),
        signer.pubkey().to_string(),
        signature(&signer),
        Arc::clone(&transport) as Arc<dyn SprTransport>,
    ))
    .unwrap();

    let failure = block_on(wallet.registration_status()).unwrap_err();

    let WalletError::Client { reason } = &failure else {
        panic!("{failure:?}");
    };
    assert!(reason.contains("500"), "{reason}");
    assert!(!reason.contains("secret"), "{reason}");
}

#[test]
fn a_rate_limited_rpc_fails_the_call_within_seconds() {
    let transport = Transport::empty();
    let wait = HashMap::from([("retry-after".to_string(), "100".to_string())]);
    *transport.rpc_refusal.lock().unwrap() = Some((429, wait));
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();

    let started = std::time::Instant::now();
    let failure = block_on(wallet.registration_status()).unwrap_err();

    assert!(matches!(failure, WalletError::Client { .. }), "{failure:?}");
    // Asked again a few times, half a second apart, not after 100 seconds.
    assert!(transport.methods(false).len() > 1);
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

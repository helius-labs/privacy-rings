//! The bindings' own behaviour, driven from Rust as Swift and Kotlin drive
//! them: a transport the application implements, calls that run on the
//! library's threads, failures as data. What a scan decrypts is the SDK
//! crates' to test.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc, Condvar, Mutex,
    },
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
    asset_registry_address, derivation_message, signed_transaction, ActivityEntry, ActivityKind,
    DepositRequest, ReadFrom, RegistrationStatus, RegistrationStep, SprTransport, SprWallet,
    TokenBalance, TransactionSignature, TransferRecipient, TransportError, TransportRequest,
    TransportResponse, WalletConfig, WalletError, WalletKeys, WalletOverview,
};
use spr_user_registry_interface::{user_record_pda, user_registry_program_id, UserRecord};

const RPC_URL: &str = "https://rpc.example/?api-key=rpc-secret";
const INDEXER_URL: &str = "https://indexer.example/v1/spr?api-key=indexer-secret";
/// The indexer is asked at `<base>/<method>?api-key=...`.
const INDEXER_BASE: &str = "https://indexer.example/v1/spr/";
/// The slot the RPC is at.
const RPC_SLOT: u64 = 5;
const TREE: u16 = 2;

fn config() -> WalletConfig {
    config_at(RPC_URL)
}

fn config_at(rpc_url: &str) -> WalletConfig {
    WalletConfig {
        rpc_url: rpc_url.to_string(),
        indexer_url: INDEXER_URL.to_string(),
        prover: None,
    }
}

/// What the application would implement over its HTTP client: a Solana RPC
/// at [`RPC_SLOT`] with no account at any address, and an indexer with no
/// transactions that has persisted `indexer_slot`. Or one that fails every
/// request.
struct Transport {
    indexer_slot: Option<u64>,
    /// Which cluster the RPC is of: every byte of its genesis hash.
    cluster: AtomicU8,
    /// The pool's registrations the RPC lists, as `(mint, asset id)`.
    registrations: Mutex<Vec<(solana_pubkey::Pubkey, u64)>>,
    /// The slot the RPC and the indexer are at, when not [`RPC_SLOT`].
    slot: AtomicU64,
    /// The slot of the deposit in `deposits`: an indexer asked for what is
    /// above it lists nothing.
    deposit_slot: AtomicU64,
    /// The `filters` of every indexer request, in order.
    filters: Mutex<Vec<serde_json::Value>>,
    /// The slot every indexer request required of the indexer, in order.
    required: Mutex<Vec<Option<u64>>>,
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
            cluster: AtomicU8::new(1),
            registrations: Mutex::default(),
            slot: AtomicU64::new(RPC_SLOT),
            deposit_slot: AtomicU64::new(u64::MAX),
            filters: Mutex::default(),
            required: Mutex::default(),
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
            cluster: AtomicU8::new(1),
            registrations: Mutex::default(),
            slot: AtomicU64::new(RPC_SLOT),
            deposit_slot: AtomicU64::new(u64::MAX),
            filters: Mutex::default(),
            required: Mutex::default(),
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

    /// An RPC of another cluster, with an indexer that has nothing.
    fn of_another_cluster() -> Arc<Self> {
        let transport = Self::empty();
        transport.cluster.store(2, Ordering::Relaxed);
        transport
    }

    /// How many times the RPC was asked `method`.
    fn asked_of_rpc(&self, method: &str) -> usize {
        let asked = self.methods(false);
        asked.iter().filter(|asked| *asked == method).count()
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
        let slot = self.slot.load(Ordering::Relaxed);
        // A test that moved the chain on moved the indexer with it.
        let indexer_slot = if slot == RPC_SLOT { indexer_slot } else { slot };
        if indexer {
            self.filters
                .lock()
                .unwrap()
                .push(call["params"]["filters"].clone());
            self.required
                .lock()
                .unwrap()
                .push(call["params"]["minContextSlot"].as_u64());
        }
        // What the request leaves out: a deposit at or below its slot floor.
        let above = call["params"]["filters"]["slot"]["gt"].as_u64();
        let listed = above.is_none_or(|floor| self.deposit_slot.load(Ordering::Relaxed) > floor);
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
                .filter(|_| method == "getEncryptedUtxosByTags" && listed)
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "context": { "blockTime": 0, "slot": indexer_slot },
                        "outputTreeId": TREE,
                        "data": [],
                        "paginationToken": null,
                    })
                })
        } else {
            match method.as_str() {
                "getSlot" => serde_json::json!(slot),
                "getGenesisHash" => {
                    let cluster = [self.cluster.load(Ordering::Relaxed); 32];
                    serde_json::json!(solana_pubkey::Pubkey::new_from_array(cluster).to_string())
                }
                "getProgramAccounts" => {
                    let listed = self.registrations.lock().unwrap();
                    listed
                        .iter()
                        .map(|(mint, asset_id)| registration(mint, *asset_id))
                        .collect()
                }
                "getLatestBlockhash" => serde_json::json!({
                    "context": { "slot": slot },
                    "value": {
                        "blockhash": solana_pubkey::Pubkey::new_from_array([7; 32]).to_string(),
                        "lastValidBlockHeight": 100,
                    },
                }),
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

/// The pool's registration of `mint` under `asset_id`, as
/// `getProgramAccounts` lists it.
fn registration(mint: &solana_pubkey::Pubkey, asset_id: u64) -> serde_json::Value {
    use base64::Engine;
    let mut data = vec![spr_interface::state::discriminator::SPL_ASSET_REGISTRY];
    data.extend_from_slice(&[0; 7]);
    data.extend_from_slice(&mint.to_bytes());
    data.extend_from_slice(&asset_id.to_le_bytes());
    assert_eq!(data.len(), spr_interface::state::SplAssetRegistry::SIZE);
    serde_json::json!({
        "pubkey": spr_interface::pda::spl_asset_registry(mint).to_string(),
        "account": {
            "lamports": 1_000_000,
            "data": [base64::engine::general_purpose::STANDARD.encode(&data), "base64"],
            "owner": spr_interface::PROGRAM_ID_PUBKEY.to_string(),
            "executable": false,
            "rentEpoch": 0,
            "space": data.len(),
        },
    })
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

/// A read of the whole history: of a wallet the application kept nothing of.
fn read(wallet: &SprWallet) -> Result<WalletOverview, WalletError> {
    block_on(wallet.overview(ReadFrom::default()))
}

/// A read that starts from `state`, as the application gives back what an
/// earlier read returned.
fn read_from(wallet: &SprWallet, state: &[u8]) -> Result<WalletOverview, WalletError> {
    block_on(wallet.overview(ReadFrom {
        state: Some(state.to_vec()),
        landed_slot: None,
    }))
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

    let overview = read(&wallet).unwrap();

    assert!(overview.balances.is_empty(), "{:?}", overview.balances);
    assert!(overview.activity.is_empty());
    assert!(overview.unresolved_assets.asset_ids.is_empty());
    // The slot, and the cluster the state it returns is of.
    let mut asked_of_rpc = transport.methods(false);
    asked_of_rpc.sort();
    assert_eq!(asked_of_rpc, ["getGenesisHash", "getSlot"]);
    let asked = transport.methods(true);
    assert!(
        asked.contains(&"getShieldedTransactionsByTags".to_string()),
        "{asked:?}"
    );
    assert!(block_on(wallet.balances()).unwrap().is_empty());
    assert!(block_on(wallet.activity()).unwrap().is_empty());
    // The cluster is asked for once while the wallet is open, and never by
    // a read that neither takes nor returns a state.
    read(&wallet).unwrap();
    assert_eq!(transport.asked_of_rpc("getGenesisHash"), 1);
    assert_eq!(transport.asked_of_rpc("getSlot"), 4);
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
    deposit_page_of(owner, keys, Mint::SOL, amount, slot)
}

/// [`deposit_page`] of `asset`: SOL, or a mint the pool registered.
fn deposit_page_of(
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

#[test]
fn a_deposit_reads_as_a_balance_and_a_history_entry() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    *transport.deposits.lock().unwrap() = Some(deposit_page(&signer, &keys, 1_500, 3));

    let overview = read(&wallet).unwrap();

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

    // What the application stores, and where the read's time went.
    assert_eq!((overview.transactions, overview.resumed), (1, false));
    assert!(!overview.state.is_empty());
    let asked_of_indexer = u32::try_from(asked.len()).unwrap();
    assert_eq!(overview.timing.indexer_requests, asked_of_indexer);
    // A SOL note needs no listing of the pool's registrations.
    assert_eq!(overview.timing.registry_ms, 0);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 0);
    // The tree the indexer said outputs go to, for a deposit to name.
    assert_eq!(overview.output_tree_id, Some(TREE));

    assert_eq!(block_on(wallet.activity()).unwrap(), [deposited]);
    assert_eq!(block_on(wallet.balances()).unwrap(), overview.balances);
    // The RPC is asked what slot it is at and, once, which cluster it is
    // of, and nothing else: an entry's time is the application's to ask for.
    let asked_of_rpc = transport.methods(false);
    assert!(
        asked_of_rpc
            .iter()
            .all(|method| method == "getSlot" || method == "getGenesisHash"),
        "{asked_of_rpc:?}"
    );
    assert_eq!(transport.asked_of_rpc("getGenesisHash"), 1);
}

#[test]
fn an_indexer_behind_the_rpc_fails_the_read() {
    let transport = Transport::at(RPC_SLOT - 2);
    let wallet = open(&Keypair::new(), transport).unwrap();

    assert_eq!(
        read(&wallet),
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
        read(&wallet).unwrap_err(),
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

/// A deposit the indexer lists at `slot`, for a wallet whose RPC is at `now`.
fn deposited_at(transport: &Transport, signer: &Keypair, keys: &WalletKeys, slot: u64, now: u64) {
    transport.slot.store(now, Ordering::Relaxed);
    transport.deposit_slot.store(slot, Ordering::Relaxed);
    let mut page = deposit_page(signer, keys, 1_500, slot);
    page["context"]["slot"] = serde_json::json!(now);
    *transport.deposits.lock().unwrap() = Some(page);
}

/// The slot floors the indexer was asked with, one per request.
fn floors(transport: &Transport) -> Vec<Option<u64>> {
    transport
        .filters
        .lock()
        .unwrap()
        .drain(..)
        .map(|filters| filters["slot"]["gt"].as_u64())
        .collect()
}

#[test]
fn a_read_given_the_last_ones_state_asks_only_for_what_came_after() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    deposited_at(&transport, &signer, &keys, 3, 1_000);

    let first = read(&wallet).unwrap();
    assert_eq!(first.balances[0].amount, 1_500);
    // Complete through 64 slots below the slot it read at.
    assert_eq!(
        (first.transactions, first.through, first.resumed),
        (1, 936, false)
    );
    // Nothing was read before: every request is for the whole history.
    assert!(floors(&transport).iter().all(Option::is_none));

    // Given the first one's state, the second asks above what that is
    // complete through, and still has the deposit from below it.
    let second = read_from(&wallet, &first.state).unwrap();
    let asked = floors(&transport);
    assert!(!asked.is_empty());
    assert!(asked.iter().all(|floor| *floor == Some(936)), "{asked:?}");
    assert!(second.resumed);
    assert_eq!(second.balances, first.balances);
    assert_eq!(second.activity, first.activity);
    // It learned nothing new: there is nothing new to store.
    assert_eq!(second.state, first.state);

    // The wallet kept none of it: a read given no state is of the whole
    // history again.
    let third = read(&wallet).unwrap();
    assert_eq!((third.balances, third.resumed), (first.balances, false));
    assert!(floors(&transport).iter().all(Option::is_none));
}

#[test]
fn a_transaction_above_what_the_state_is_complete_through_is_read_again() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    // Inside the slots the next read asks for again.
    deposited_at(&transport, &signer, &keys, 990, 1_000);
    let first = read(&wallet).unwrap();
    assert_eq!(first.balances[0].amount, 1_500);

    // The block it was in is gone: the indexer no longer lists it.
    *transport.deposits.lock().unwrap() = None;
    let after = read_from(&wallet, &first.state).unwrap();
    assert!(after.balances.is_empty(), "{:?}", after.balances);
    assert_eq!((after.transactions, after.resumed), (0, true));
}

#[test]
fn a_state_resumes_the_wallet_it_was_read_for_and_no_other() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    deposited_at(&transport, &signer, &keys, 3, 1_000);
    let first = read(&wallet).unwrap();
    floors(&transport);

    // A new run of the application: the same account, the stored state.
    let again = open(&signer, Arc::clone(&transport)).unwrap();
    let resumed = read_from(&again, &first.state).unwrap();
    assert!(resumed.resumed);
    assert_eq!(resumed.balances, first.balances);
    assert_eq!(resumed.activity, first.activity);
    assert!(floors(&transport).iter().all(|floor| *floor == Some(936)));

    // Another account's wallet does not start from it.
    let another = open(&Keypair::new(), Arc::clone(&transport)).unwrap();
    let theirs = read_from(&another, &first.state).unwrap();
    assert!(!theirs.resumed);
    assert!(theirs.balances.is_empty(), "{:?}", theirs.balances);
    assert!(floors(&transport).iter().all(Option::is_none));

    // Nor does this one from a damaged copy, another version or nothing:
    // each reads the whole history, and reads it right.
    let mut versioned = first.state.clone();
    versioned[0] = 0;
    for state in [
        &first.state[..first.state.len() - 1],
        versioned.as_slice(),
        &[],
    ] {
        let whole = read_from(&again, state).unwrap();
        assert_eq!((whole.resumed, &whole.balances), (false, &first.balances));
        assert_eq!(whole.state, first.state);
        assert!(floors(&transport).iter().all(Option::is_none));
    }
}

#[test]
fn a_state_resumes_on_the_cluster_it_was_read_on_and_no_other() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    deposited_at(&transport, &signer, &keys, 3, 1_000);
    let first = read(&wallet).unwrap();
    assert_eq!(first.balances[0].amount, 1_500);

    // The same account, opened on a cluster where it has nothing: its
    // shielded address is the same there, and its history is not.
    let elsewhere = Transport::of_another_cluster();
    let there = open(&signer, Arc::clone(&elsewhere)).unwrap();
    let theirs = read_from(&there, &first.state).unwrap();
    assert!(!theirs.resumed);
    assert!(theirs.balances.is_empty(), "{:?}", theirs.balances);
    assert!(theirs.activity.is_empty());
    assert!(floors(&elsewhere).iter().all(Option::is_none));
    // What that read returns is of that cluster, and resumes there only.
    assert!(read_from(&there, &theirs.state).unwrap().resumed);
    assert!(!read_from(&wallet, &theirs.state).unwrap().resumed);
    assert!(read_from(&wallet, &first.state).unwrap().resumed);
}

/// A deposit of `asset` the indexer lists at `slot`, for a wallet whose RPC
/// is at `now` and lists `asset` among the pool's registrations.
fn token_deposited_at(
    transport: &Transport,
    signer: &Keypair,
    keys: &WalletKeys,
    asset: Mint,
    slot: u64,
    now: u64,
) {
    transport.slot.store(now, Ordering::Relaxed);
    transport.deposit_slot.store(slot, Ordering::Relaxed);
    let mut page = deposit_page_of(signer, keys, asset, 1_500, slot);
    page["context"]["slot"] = serde_json::json!(now);
    *transport.deposits.lock().unwrap() = Some(page);
    *transport.registrations.lock().unwrap() = vec![(asset.asset, asset.asset_id)];
}

#[test]
fn a_state_names_the_assets_of_the_notes_it_keeps_for_good() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    let token = Mint::new(Keypair::new().pubkey(), 2);
    let held = |overview: &WalletOverview| {
        let balances = overview.balances.iter();
        balances
            .map(|balance| (balance.mint.clone(), balance.amount))
            .collect::<Vec<_>>()
    };
    let of_token = [(Some(token.asset.to_string()), 1_500)];

    // A note below what the read keeps for good, in an asset no state named:
    // the pool's registrations are listed for it, once.
    token_deposited_at(&transport, &signer, &keys, token, 3, 1_000);
    let first = read(&wallet).unwrap();
    assert_eq!(held(&first), of_token);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 1);

    // The state names that asset from then on: nothing is listed again, by
    // this wallet or by the next run's.
    let second = read_from(&wallet, &first.state).unwrap();
    assert_eq!((held(&second), second.resumed), (of_token.to_vec(), true));
    assert_eq!(second.state, first.state);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 1);
}

#[test]
fn a_registration_a_dropped_block_made_is_read_as_the_chain_has_it() {
    let signer = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();
    let held = |overview: &WalletOverview| {
        let balances = overview.balances.iter();
        balances
            .map(|balance| balance.mint.clone())
            .collect::<Vec<_>>()
    };

    // A mint registered and deposited inside the slots the next read asks
    // for again.
    let dropped = Mint::new(Keypair::new().pubkey(), 2);
    token_deposited_at(&transport, &signer, &keys, dropped, 990, 1_000);
    let first = read(&wallet).unwrap();
    assert_eq!(held(&first), [Some(dropped.asset.to_string())]);

    // Their block is gone, and the id went to another mint, which the
    // wallet holds a note of instead.
    let kept = Mint::new(Keypair::new().pubkey(), 2);
    token_deposited_at(&transport, &signer, &keys, kept, 995, 1_000);
    let after = read_from(&wallet, &first.state).unwrap();
    assert!(after.resumed);
    assert_eq!(held(&after), [Some(kept.asset.to_string())]);
    assert!(after.unresolved_assets.mints.is_empty());

    // Neither note was below what a read keeps for good, so neither state
    // names its asset: each read listed the registrations itself.
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 2);
}

/// The slots the indexer was required to hold, one per request.
fn required(transport: &Transport) -> Vec<Option<u64>> {
    transport.required.lock().unwrap().drain(..).collect()
}

#[test]
fn a_read_waits_for_the_slot_the_application_landed_a_transaction_at() {
    // The RPC is at its slot and the indexer two past it.
    let transport = Transport::at(RPC_SLOT + 2);
    let wallet = open(&Keypair::new(), Arc::clone(&transport)).unwrap();
    let landed_at = |slot| {
        block_on(wallet.overview(ReadFrom {
            state: None,
            landed_slot: slot,
        }))
        .unwrap();
        let asked = required(&transport);
        assert!(!asked.is_empty());
        asked
    };

    // Told of nothing, a read requires the RPC's slot.
    assert!(landed_at(None).iter().all(|slot| *slot == Some(RPC_SLOT)));
    // A transaction that landed above it is waited for.
    let above = landed_at(Some(RPC_SLOT + 2));
    assert!(above.iter().all(|slot| *slot == Some(RPC_SLOT + 2)));
    // One below it adds nothing, and one further out than a read can wait
    // for is not believed.
    for slot in [RPC_SLOT - 1, RPC_SLOT + 10_000] {
        let asked = landed_at(Some(slot));
        assert!(
            asked.iter().all(|slot| *slot == Some(RPC_SLOT)),
            "{asked:?}"
        );
    }
}

/// The message of an unsigned transaction, parsed.
fn parsed(message: &[u8]) -> solana_message::VersionedMessage {
    wincode::deserialize(message).unwrap()
}

#[test]
fn registration_is_built_for_a_fee_payer_and_signed_by_the_account() {
    let signer = Keypair::new();
    let sponsor = Keypair::new();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let keys = block_on(wallet.export_keys()).unwrap();

    // No record yet: the record is the step, and the fee payer its payer.
    let step = block_on(wallet.registration_step(sponsor.pubkey().to_string()))
        .unwrap()
        .unwrap();
    assert_eq!(step.step, RegistrationStep::Register);
    assert_eq!(
        step.transaction.signers,
        [sponsor.pubkey().to_string(), signer.pubkey().to_string()]
    );
    let message = parsed(&step.transaction.message);
    assert!(matches!(message, solana_message::VersionedMessage::V1(_)));
    assert_eq!(message.header().num_required_signatures, 2);
    // The account signs and is charged nothing.
    assert_eq!(message.header().num_readonly_signed_accounts, 1);
    assert_eq!(message.instructions().len(), 1);
    assert_eq!(
        message.static_account_keys()[usize::from(message.instructions()[0].program_id_index)],
        user_registry_program_id()
    );

    // The record without its merge opt-in: the opt-in is the step.
    let record = |merging| {
        user_record(
            &signer,
            &keys.nullifier_public_key,
            &keys.viewing_public_key,
            merging,
        )
    };
    *transport.account.lock().unwrap() = Some(record(false));
    let step = block_on(wallet.registration_step(sponsor.pubkey().to_string()))
        .unwrap()
        .unwrap();
    assert_eq!(step.step, RegistrationStep::EnableMerging);
    assert_eq!(step.transaction.signers.len(), 2);

    // Both on chain: nothing is left.
    *transport.account.lock().unwrap() = Some(record(true));
    assert_eq!(
        block_on(wallet.registration_step(sponsor.pubkey().to_string())),
        Ok(None)
    );
}

#[test]
fn a_signed_transaction_keeps_the_fee_payers_slot_for_the_fee_payer() {
    let signer = Keypair::new();
    let sponsor = Keypair::new();
    let wallet = open(&signer, Transport::empty()).unwrap();
    let built = block_on(wallet.deposit(
        sponsor.pubkey().to_string(),
        None,
        vec![DepositRequest {
            mint: None,
            token_program: None,
            amount: 2_000,
            create_interface: false,
        }],
        None,
    ))
    .unwrap();
    assert_eq!(
        built.signers,
        [sponsor.pubkey().to_string(), signer.pubkey().to_string()]
    );
    let message = parsed(&built.message);
    // The depositor is debited: a writable signer. The fee payer takes no
    // part in the deposit itself.
    assert_eq!(message.header().num_readonly_signed_accounts, 0);
    assert_eq!(message.instructions().len(), 1);
    assert!(!message.instructions()[0].accounts.contains(&0));
    assert_eq!(message.instructions()[0].accounts[1], 1);

    let signed = |signer: &Keypair, message: &[u8]| TransactionSignature {
        signer: signer.pubkey().to_string(),
        signature: signer.sign_message(message).as_ref().to_vec(),
    };
    let wire =
        signed_transaction(built.message.clone(), vec![signed(&signer, &built.message)]).unwrap();
    let transaction: solana_transaction::versioned::VersionedTransaction =
        wincode::deserialize(&wire).unwrap();
    assert_eq!(transaction.signatures.len(), 2);
    assert_eq!(transaction.signatures[0], Signature::default());
    assert_eq!(transaction.message.serialize(), built.message);
    assert!(transaction.signatures[1].verify(signer.pubkey().as_ref(), &built.message));

    // A signature over other bytes, one of an account that does not sign,
    // and a message that is not one are refused.
    let other = signer.sign_message(b"another message").as_ref().to_vec();
    let forged = TransactionSignature {
        signer: signer.pubkey().to_string(),
        signature: other,
    };
    assert!(matches!(
        signed_transaction(built.message.clone(), vec![forged]),
        Err(WalletError::InvalidRequest { .. })
    ));
    let stranger = Keypair::new();
    assert!(matches!(
        signed_transaction(
            built.message.clone(),
            vec![signed(&stranger, &built.message)]
        ),
        Err(WalletError::InvalidRequest { .. })
    ));
    assert!(matches!(
        signed_transaction(vec![1, 2, 3], Vec::new()),
        Err(WalletError::InvalidRequest { .. })
    ));
}

#[test]
fn a_deposit_of_a_token_names_the_depositors_token_account() {
    let signer = Keypair::new();
    let pocket = Keypair::new();
    let sponsor = Keypair::new();
    let wallet = open(&signer, Transport::empty()).unwrap();
    let mint = Keypair::new().pubkey();
    let token_program = spr_interface::pda::spl_token_program_id();
    let request = |create_interface| DepositRequest {
        mint: Some(mint.to_string()),
        token_program: Some(token_program.to_string()),
        amount: 5,
        create_interface,
    };

    // From another key: that key signs, not the wallet's account.
    let built = block_on(wallet.deposit(
        sponsor.pubkey().to_string(),
        Some(pocket.pubkey().to_string()),
        vec![request(false)],
        None,
    ))
    .unwrap();
    assert_eq!(
        built.signers,
        [sponsor.pubkey().to_string(), pocket.pubkey().to_string()]
    );
    let source = spr_interface::pda::associated_token_address_with_program(
        &pocket.pubkey(),
        &mint,
        &token_program,
    );
    assert!(parsed(&built.message)
        .static_account_keys()
        .contains(&source));

    // With the pool's entry to create first, that comes first.
    let built = block_on(wallet.deposit(
        sponsor.pubkey().to_string(),
        None,
        vec![request(true)],
        None,
    ))
    .unwrap();
    assert_eq!(parsed(&built.message).instructions().len(), 2);

    // The same deposit as one instruction, for a depositor that cannot sign.
    let instruction =
        block_on(wallet.deposit_instruction(pocket.pubkey().to_string(), request(false), None))
            .unwrap();
    assert_eq!(
        instruction.program,
        spr_interface::PROGRAM_ID_PUBKEY.to_string()
    );
    assert_eq!(instruction.accounts[1].address, pocket.pubkey().to_string());
    assert!(instruction.accounts[1].signer);
    assert!(
        block_on(wallet.deposit_instruction(pocket.pubkey().to_string(), request(true), None))
            .is_err()
    );

    // A token without its program, SOL with one, and nothing at all.
    for (mint, token_program, amount) in [
        (Some(mint.to_string()), None, 5),
        (None, Some(token_program.to_string()), 5),
        (None, None, 0),
    ] {
        let refused = block_on(wallet.deposit(
            sponsor.pubkey().to_string(),
            None,
            vec![DepositRequest {
                mint,
                token_program,
                amount,
                create_interface: false,
            }],
            None,
        ));
        assert!(
            matches!(refused, Err(WalletError::InvalidRequest { .. })),
            "{refused:?}"
        );
    }
    assert_eq!(
        asset_registry_address(mint.to_string()),
        Ok(spr_interface::pda::spl_asset_registry(&mint).to_string())
    );
}

/// What a version 1 message may compute.
fn compute_limit(message: &[u8]) -> Option<u32> {
    match parsed(message) {
        solana_message::VersionedMessage::V1(message) => message.config.compute_unit_limit,
        _ => None,
    }
}

#[test]
fn a_deposit_goes_to_the_tree_it_is_told_and_is_given_what_its_notes_compute() {
    let signer = Keypair::new();
    let sponsor = Keypair::new().pubkey().to_string();
    let wallet = open(&signer, Transport::empty()).unwrap();
    let sol = || DepositRequest {
        mint: None,
        token_program: None,
        amount: 1_000,
        create_interface: false,
    };
    let built = |notes: usize, tree_id| {
        block_on(wallet.deposit(sponsor.clone(), None, vec![sol(); notes], tree_id)).unwrap()
    };
    // The tree is the deposit's first account.
    let tree = |message: &[u8]| {
        let message = parsed(message);
        let deposit = message.instructions().last().unwrap();
        message.static_account_keys()[usize::from(deposit.accounts[0])]
    };

    // Told nothing, the pool's first tree; told one, that one: the pool
    // refuses a deposit to a tree it has paused.
    let first = built(1, None);
    assert_eq!(tree(&first.message), spr_interface::pda::tree(0));
    let rotated = built(1, Some(TREE));
    assert_eq!(tree(&rotated.message), spr_interface::pda::tree(TREE));
    let instruction =
        block_on(wallet.deposit_instruction(signer.pubkey().to_string(), sol(), Some(TREE)))
            .unwrap();
    assert_eq!(
        instruction.accounts[0].address,
        spr_interface::pda::tree(TREE).to_string()
    );

    // One note computes within what one instruction is given by default.
    // Fifty take two hashes each, and more than that default.
    assert_eq!(compute_limit(&first.message), Some(200_000));
    assert_eq!(compute_limit(&built(50, None).message), Some(500_000));
}

#[test]
fn a_spend_is_refused_before_it_is_built_when_it_cannot_go_through() {
    let signer = Keypair::new();
    let sponsor = Keypair::new().pubkey().to_string();
    let transport = Transport::empty();
    let wallet = open(&signer, Arc::clone(&transport)).unwrap();
    let transfer = |recipient| {
        block_on(wallet.transfer(ReadFrom::default(), sponsor.clone(), recipient, None, 10))
    };

    // An account nobody registered cannot be paid privately.
    let unregistered = TransferRecipient::Account {
        address: Keypair::new().pubkey().to_string(),
    };
    assert_eq!(
        transfer(unregistered),
        Err(WalletError::RecipientNotRegistered)
    );

    // Not a shielded address.
    let short = TransferRecipient::Shielded {
        address: vec![1; 40],
    };
    assert_eq!(transfer(short), Err(WalletError::InvalidShieldedAddress));

    // A shielded address whose account registered other keys.
    let recipient = Keypair::new();
    let theirs = open(&recipient, Transport::empty()).unwrap();
    let their_keys = block_on(theirs.export_keys()).unwrap();
    let their_address = bs58::decode(theirs.shielded_address()).into_vec().unwrap();
    let stale = block_on(
        open(&Keypair::new(), Transport::empty())
            .unwrap()
            .export_keys(),
    )
    .unwrap();
    *transport.account.lock().unwrap() = Some(user_record(
        &recipient,
        &stale.nullifier_public_key,
        &their_keys.viewing_public_key,
        true,
    ));
    let pasted = || TransferRecipient::Shielded {
        address: their_address.clone(),
    };
    assert_eq!(transfer(pasted()), Err(WalletError::RecipientKeysMismatch));

    // The right keys, and no prover to prove the spend with: refused before
    // the wallet is read.
    *transport.account.lock().unwrap() = Some(user_record(
        &recipient,
        &their_keys.nullifier_public_key,
        &their_keys.viewing_public_key,
        true,
    ));
    let asked = transport.methods(true).len();
    assert_eq!(transfer(pasted()), Err(WalletError::NoProver));
    assert_eq!(transport.methods(true).len(), asked);
    assert_eq!(
        block_on(wallet.withdraw(
            ReadFrom::default(),
            sponsor.clone(),
            recipient.pubkey().to_string(),
            None,
            None,
            10
        )),
        Err(WalletError::NoProver)
    );
    assert_eq!(block_on(wallet.attest_prover()), Err(WalletError::NoProver));
}

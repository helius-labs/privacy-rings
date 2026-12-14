//! A chain, its RPC and its indexer in memory: the network of the stress
//! tests' wallets.

use std::{
    collections::{HashMap, HashSet},
    sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError},
    thread::{self, sleep},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use futures::channel::oneshot;
use serde_json::{json, Value};
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_interface::{pda, state::SplAssetRegistry, PROGRAM_ID_PUBKEY};
use spr_transaction::{
    serialization::{OwnerCx, Proofless, ProoflessEncode, UtxoSerialization},
    AssetRegistry, Mint, Utxo,
};

use super::Rng;
use crate::{
    tests::{account, nullifier_queued, ok, refused},
    transport::{Transport, TransportFailure, TransportRequest, TransportResponse},
    wallet::Wallet,
};

/// The program of a test spend's one instruction: its data names the
/// nullifiers the spend takes, after [`NONCE`] bytes that make it unique.
pub(crate) const SPENDER: Pubkey = Pubkey::new_from_array([9; 32]);
pub(crate) const NONCE: usize = 8;

/// The error of a send refused in simulation for its fee payer.
pub(crate) const UNFUNDED: &str = "InsufficientFundsForFee";

/// The blocks a blockhash stays valid for.
const BLOCKHASH_LIFETIME: u64 = 150;

/// What the network does besides answering. A zero rate never happens.
#[derive(Clone, Copy, Default)]
pub(crate) struct Faults {
    /// The longest a request waits, before its answer and again after it.
    pub latency: Duration,
    /// One request in this many fails in the transport.
    pub fails: u64,
    /// One request in this many is answered from another thread.
    pub late: u64,
    /// One send in this many lands and loses its response.
    pub lost: u64,
    /// One send in this many never reaches the chain.
    pub dropped: u64,
    /// One send in this many is refused in simulation.
    pub refused: u64,
    /// One landed transaction in this many leaves the indexer behind for its
    /// next two requests.
    pub lags: u64,
}

/// What becomes of a send.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    Lands,
    /// It lands and the response is lost.
    Lost,
    /// It never reaches the chain and the response is lost.
    Dropped,
    /// Simulation refuses it, as its fee payer cannot pay: it never goes out.
    Refused,
}

pub(crate) struct Chain {
    faults: Faults,
    state: Mutex<State>,
}

struct State {
    rng: Rng,
    /// The RPC's slot: each event lands in a slot of its own.
    slot: u64,
    /// The slot the indexer has.
    indexed: u64,
    /// Indexer requests still answered from `indexed`.
    stale: u32,
    height: u64,
    events: Vec<Event>,
    /// The event that spent each nullifier.
    spent: HashMap<[u8; 32], usize>,
    landed: HashMap<Signature, usize>,
    /// The last valid block height of each blockhash served.
    blockhashes: HashMap<[u8; 32], u64>,
    /// The fates of the next sends, before the rates of `faults` apply.
    fates: Vec<Fate>,
    mints: Vec<Mint>,
    deposits: u64,
    /// What each change left unspent, in all assets together.
    totals: Vec<u64>,
    /// The amount and the listed id of each deposited UTXO, by nullifier.
    utxos: HashMap<[u8; 32], (u64, String)>,
    spent_ids: HashSet<String>,
    asked: HashMap<String, usize>,
    /// The most transactions the indexer serves in a page.
    page: usize,
    hold: Option<Hold>,
}

/// One indexed event, in the stream the indexer lists it in.
struct Event {
    slot: u64,
    signature: Signature,
    stream: Stream,
    nullifiers: Vec<[u8; 32]>,
    /// As the indexer serves it.
    json: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// A proofless output under the wallet's tag.
    Deposit,
    /// A transaction found by its nullifiers alone.
    Spend,
}

/// An answer kept back until the test lets it go.
struct Hold {
    method: &'static str,
    reached: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

/// The test's end of a [`Hold`].
pub(crate) struct Held {
    reached: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
}

impl Held {
    /// Wait until the answer is made, with the chain as it was then.
    pub(crate) fn reached(&self) {
        self.reached
            .recv_timeout(Duration::from_secs(30))
            .expect("the request was made");
    }

    pub(crate) fn release(self) {
        let _ = self.release.send(());
    }
}

impl Chain {
    pub(crate) fn new(seed: u64, faults: Faults) -> Arc<Self> {
        Arc::new(Self {
            faults,
            state: Mutex::new(State {
                rng: Rng::new(seed),
                slot: 1,
                indexed: 1,
                stale: 0,
                height: 1,
                events: Vec::new(),
                spent: HashMap::new(),
                landed: HashMap::new(),
                blockhashes: HashMap::new(),
                fates: Vec::new(),
                mints: Vec::new(),
                deposits: 0,
                totals: vec![0],
                utxos: HashMap::new(),
                spent_ids: HashSet::new(),
                asked: HashMap::new(),
                page: 1_000,
                hold: None,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The application's transport over this chain.
    pub(crate) fn transport(self: &Arc<Self>) -> Transport {
        let chain = Arc::clone(self);
        Transport::new(move |request| {
            let chain = Arc::clone(&chain);
            let (before, after, late) = chain.state().delays(&chain.faults);
            let answer = move || {
                sleep(before);
                let answer = chain.answer(&request);
                sleep(after);
                answer
            };
            if !late {
                return Box::pin(async move { answer() });
            }
            let (answered, answers) = oneshot::channel();
            thread::spawn(move || answered.send(answer()));
            Box::pin(async move { answers.await.unwrap_or_else(|_| refused("stopped".into())) })
        })
    }

    /// Register `mint` with the pool under `asset_id`.
    pub(crate) fn register(&self, mint: Pubkey, asset_id: u64) -> Mint {
        let mint = Mint::new(mint, asset_id);
        self.state().mints.push(mint);
        mint
    }

    /// Deposit `amount` of `asset` to `wallet`, in a UTXO of its own. Returns
    /// its nullifier.
    pub(crate) fn deposit(&self, wallet: &Wallet, asset: Mint, amount: u64) -> [u8; 32] {
        let address = &wallet.keys.address;
        let mut state = self.state();
        state.deposits += 1;
        let mut blinding = [0; 32];
        blinding[24..].copy_from_slice(&state.deposits.to_be_bytes());
        let utxo = Utxo {
            owner: address.signing_pubkey,
            asset,
            amount,
            blinding,
            ring_program_id: None,
            data: Default::default(),
        };
        let hash = utxo
            .hash(&address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
            .unwrap();
        let nullifier = utxo.nullifier(&hash, &wallet.keys.nullifier).unwrap();
        let tag = address.confidential_view_tag().unwrap();
        let payload = Proofless::encode(
            &[utxo],
            &OwnerCx {
                owner: address.signing_pubkey,
                assets: &state.registry(),
                ring_program_id: None,
                first_nullifier: None,
            },
            tag,
            &ProoflessEncode {
                owner_hash: address.owner_hash().unwrap(),
                data_hash: None,
                ring_data_hash: None,
            },
        )
        .unwrap();
        let (slot, signature) = state.next_event();
        let json = json!({
            "slot": slot,
            "txSignature": signature.to_string(),
            "outputSlot": {
                "viewTag": base58(tag),
                "payload": STANDARD.encode(payload.data),
                "outputContext": {
                    "hash": base58(hash),
                    "tree": pda::tree(0).to_string(),
                    "treeId": 0,
                    "leafIndex": state.deposits,
                },
            },
            "txViewingPk": null,
            "salt": null,
        });
        state.utxos.insert(nullifier, (amount, hex::encode(hash)));
        let total = state.total() + amount;
        state.totals.push(total);
        state.push(Event {
            slot,
            signature,
            stream: Stream::Deposit,
            nullifiers: Vec::new(),
            json: json.to_string(),
        });
        state.indexed = state.slot;
        nullifier
    }

    /// Another client spends the UTXOs of `nullifiers`.
    pub(crate) fn spend(&self, nullifiers: &[[u8; 32]]) {
        let mut state = self.state();
        let (_, signature) = state.next_event();
        let unspent = nullifiers
            .iter()
            .filter(|nullifier| !state.spent.contains_key(*nullifier))
            .copied()
            .collect();
        state.land(signature, unspent);
        state.indexed = state.slot;
    }

    /// The application sends `transaction` itself. Returns whether the chain
    /// took it.
    pub(crate) fn send(&self, transaction: &VersionedTransaction) -> bool {
        let mut state = self.state();
        let taken = state.take(transaction).is_ok();
        state.indexed = state.slot;
        taken
    }

    /// The indexer serves at most `page` transactions in a page.
    pub(crate) fn serve_pages_of(&self, page: usize) {
        self.state().page = page;
    }

    /// The fates of the next sends, in order.
    pub(crate) fn script(&self, fates: &[Fate]) {
        self.state().fates.extend(fates.iter().rev());
    }

    /// Blocks pass without a transaction.
    pub(crate) fn advance(&self, blocks: u64) {
        self.state().height += blocks;
    }

    /// Past every blockhash served so far.
    pub(crate) fn expire_blockhashes(&self) {
        self.advance(BLOCKHASH_LIFETIME + 1);
    }

    pub(crate) fn height(&self) -> u64 {
        self.state().height
    }

    /// Whether the chain has the transaction.
    pub(crate) fn landed(&self, signature: &Signature) -> bool {
        self.state().landed.contains_key(signature)
    }

    /// Whether the chain has spent the UTXO.
    pub(crate) fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.state().spent.contains_key(nullifier)
    }

    /// The listed ids of the UTXOs the chain has spent.
    pub(crate) fn spent_ids(&self) -> HashSet<String> {
        self.state().spent_ids.clone()
    }

    /// How many changes the chain has seen: an index into its totals.
    pub(crate) fn version(&self) -> usize {
        self.state().totals.len() - 1
    }

    /// What was unspent, in all assets together, after each change from
    /// `version` on.
    pub(crate) fn totals_since(&self, version: usize) -> Vec<u64> {
        self.state().totals[version..].to_vec()
    }

    /// How many requests of `method` were made; of every method for `None`.
    pub(crate) fn asked(&self, method: Option<&str>) -> usize {
        let state = self.state();
        match method {
            Some(method) => state.asked.get(method).copied().unwrap_or(0),
            None => state.asked.values().sum(),
        }
    }

    /// Keep the next answer to `method` back, once made, until released.
    pub(crate) fn hold(&self, method: &'static str) -> Held {
        let (reached, at) = mpsc::channel();
        let (release, released) = mpsc::channel();
        self.state().hold = Some(Hold {
            method,
            reached,
            release: released,
        });
        Held {
            reached: at,
            release,
        }
    }

    fn answer(&self, request: &TransportRequest) -> Result<TransportResponse, TransportFailure> {
        let body: Value = serde_json::from_slice(&request.body).expect("a JSON-RPC request");
        let method = body["method"].as_str().unwrap_or_default();
        let mut state = self.state();
        *state.asked.entry(method.to_string()).or_default() += 1;
        if state.rng.one_in(self.faults.fails) {
            return refused(format!("connection reset ({method})"));
        }
        let reply = state.reply(&self.faults, method, &body["params"]);
        let hold = state.hold.take_if(|hold| hold.method == method);
        drop(state);
        if let Some(hold) = hold {
            let _ = hold.reached.send(());
            let _ = hold.release.recv_timeout(Duration::from_secs(30));
        }
        ok(&format!(
            r#"{{"jsonrpc":"2.0","id":{},{reply}}}"#,
            body["id"]
        ))
    }
}

impl State {
    /// A request's wait before and after its answer, and whether another
    /// thread answers it.
    fn delays(&mut self, faults: &Faults) -> (Duration, Duration, bool) {
        let micros = u64::try_from(faults.latency.as_micros()).unwrap_or(u64::MAX);
        let mut wait = || Duration::from_micros(self.rng.below(micros + 1));
        (wait(), wait(), self.rng.one_in(faults.late))
    }

    fn registry(&self) -> AssetRegistry {
        AssetRegistry::new(self.mints.iter().map(|mint| (mint.asset_id, mint.asset))).unwrap()
    }

    fn total(&self) -> u64 {
        *self.totals.last().unwrap()
    }

    /// The slot and signature of the next event.
    fn next_event(&mut self) -> (u64, Signature) {
        let mut signature = [0xee; 64];
        signature[..8].copy_from_slice(&(self.slot + 1).to_le_bytes());
        (self.slot + 1, Signature::from(signature))
    }

    fn push(&mut self, event: Event) {
        self.slot = event.slot;
        self.height += 1;
        for nullifier in &event.nullifiers {
            self.spent.insert(*nullifier, self.events.len());
        }
        self.landed.insert(event.signature, self.events.len());
        self.events.push(event);
    }

    /// The transaction `signature` spends `nullifiers`, in the next slot.
    fn land(&mut self, signature: Signature, nullifiers: Vec<[u8; 32]>) {
        let slot = self.slot + 1;
        let json = json!({
            "slot": slot,
            "txSignature": signature.to_string(),
            "eventIndex": 0,
            "txViewingPk": null,
            "salt": null,
            "outputSlots": [],
            "messages": [],
            "nullifiers": nullifiers.iter().copied().map(base58).collect::<Vec<_>>(),
            "proofless": false,
        });
        let mut total = self.total();
        for (amount, id) in nullifiers.iter().filter_map(|utxo| self.utxos.get(utxo)) {
            total -= amount;
            self.spent_ids.insert(id.clone());
        }
        self.totals.push(total);
        self.push(Event {
            slot,
            signature,
            stream: Stream::Spend,
            nullifiers,
            json: json.to_string(),
        });
    }

    /// The JSON-RPC member that answers `method`: a result or an error.
    fn reply(&mut self, faults: &Faults, method: &str, params: &Value) -> String {
        let value = |value: Value| result(json!({"context": {"slot": self.slot}, "value": value}));
        match method {
            "getSlot" => result(self.slot.into()),
            "getBlockHeight" => result(self.height.into()),
            "getVersion" => result(json!({"solana-core": "3.0.0", "feature-set": 0})),
            "getBlockTime" => result((1_800_000_000 + params[0].as_u64().unwrap()).into()),
            "getTransaction" => result(Value::Null),
            "getLatestBlockhash" => {
                let mut blockhash = [7; 32];
                blockhash[..8].copy_from_slice(&self.height.to_le_bytes());
                let until = self.height + BLOCKHASH_LIFETIME;
                self.blockhashes.insert(blockhash, until);
                value(json!({"blockhash": base58(blockhash), "lastValidBlockHeight": until}))
            }
            "getSignatureStatuses" => {
                let statuses: Vec<Value> = params[0]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|signature| {
                        let signature: Signature = signature.as_str().unwrap().parse().unwrap();
                        let event = &self.events[*self.landed.get(&signature)?];
                        Some(json!({
                            "slot": event.slot, "confirmations": null, "err": null,
                            "status": {"Ok": null}, "confirmationStatus": "confirmed",
                        }))
                    })
                    .map(|status| status.unwrap_or(Value::Null))
                    .collect();
                value(statuses.into())
            }
            "sendTransaction" => self.send(faults, params),
            "getAccountInfo" => value(self.account(params[0].as_str().unwrap())),
            "getProgramAccounts" => {
                let accounts: Vec<Value> = self
                    .mints
                    .iter()
                    .map(|mint| {
                        json!({
                            "pubkey": pda::spl_asset_registry(&mint.asset).to_string(),
                            "account": registration(mint),
                        })
                    })
                    .collect();
                result(accounts.into())
            }
            _ => self.indexer(method, params),
        }
    }

    /// The account at `address`: a registered mint, or its registration.
    fn account(&self, address: &str) -> Value {
        self.mints
            .iter()
            .find_map(|mint| {
                if address == mint.asset.to_string() {
                    Some(account(pda::spl_token_program_id(), &[]))
                } else if address == pda::spl_asset_registry(&mint.asset).to_string() {
                    Some(registration(mint))
                } else {
                    None
                }
            })
            .unwrap_or(Value::Null)
    }

    /// `sendTransaction`, as its fate has it.
    fn send(&mut self, faults: &Faults, params: &Value) -> String {
        let wire = STANDARD.decode(params[0].as_str().unwrap()).unwrap();
        let transaction: VersionedTransaction = wincode::deserialize(&wire).unwrap();
        let fate = self.fates.pop().unwrap_or_else(|| {
            if self.rng.one_in(faults.refused) {
                Fate::Refused
            } else if self.rng.one_in(faults.dropped) {
                Fate::Dropped
            } else if self.rng.one_in(faults.lost) {
                Fate::Lost
            } else {
                Fate::Lands
            }
        });
        let lost = || error(json!({"code": -32603, "message": "Internal error"}));
        if fate == Fate::Refused {
            return preflight(UNFUNDED);
        }
        if fate == Fate::Dropped {
            return lost();
        }
        if let Err(refusal) = self.take(&transaction) {
            return refusal;
        }
        if self.rng.one_in(faults.lags) {
            self.stale = 2;
        } else if self.stale == 0 {
            self.indexed = self.slot;
        }
        match fate {
            Fate::Lost => lost(),
            _ => result(transaction.signatures[0].to_string().into()),
        }
    }

    /// The chain takes `transaction` unless it has it, its blockhash is too
    /// old or a UTXO it spends is spent: then the error of the refusal.
    fn take(&mut self, transaction: &VersionedTransaction) -> Result<(), String> {
        let signature = transaction.signatures[0];
        if self.landed.contains_key(&signature) {
            return Err(preflight("AlreadyProcessed"));
        }
        let blockhash = transaction.message.recent_blockhash().to_bytes();
        if self
            .blockhashes
            .get(&blockhash)
            .is_none_or(|until| *until < self.height)
        {
            return Err(preflight("BlockhashNotFound"));
        }
        let nullifiers = spends(&transaction.message);
        if nullifiers
            .iter()
            .any(|nullifier| self.spent.contains_key(nullifier))
        {
            return Err(error(nullifier_queued()["error"].take()));
        }
        self.land(signature, nullifiers);
        Ok(())
    }

    /// An indexer read, of what the indexer has.
    fn indexer(&mut self, method: &str, params: &Value) -> String {
        let indexed = self.indexed;
        if self.stale > 0 {
            self.stale -= 1;
            if self.stale == 0 {
                self.indexed = self.slot;
            }
        }
        if params["minContextSlot"]
            .as_u64()
            .is_some_and(|slot| slot > indexed)
        {
            return error(json!({
                "code": -32016,
                "message": "Minimum context slot has not been reached",
                "data": {"contextSlot": indexed},
            }));
        }
        let context = format!(r#""context":{{"slot":{indexed},"blockTime":0}}"#);
        let seen = |event: &&Event| event.slot <= indexed;
        // A token is `1:<slot>:<signature>`; every event has its own slot.
        let after = params["paginationToken"]
            .as_str()
            .and_then(|token| token.split(':').nth(1)?.parse::<u64>().ok())
            .unwrap_or(0);
        let limit = (params["limit"].as_u64().unwrap_or(1_000) as usize).min(self.page);
        match method {
            "getShieldedTransactionsBySignature" => {
                let signature: Signature = params["txSignature"].as_str().unwrap().parse().unwrap();
                let transactions: Vec<String> = self
                    .landed
                    .get(&signature)
                    .map(|index| &self.events[*index])
                    .filter(|event| seen(event) && event.stream != Stream::Deposit)
                    .map(|event| format!(r#"{{"eventIndex":0,"transaction":{}}}"#, event.json))
                    .into_iter()
                    .collect();
                format!(
                    r#""result":{{{context},"transactions":[{}]}}"#,
                    transactions.join(",")
                )
            }
            "getShieldedTransactionsByNullifiers" => {
                let mut events: Vec<usize> = params["nullifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|nullifier| spr_api::Hash::try_from(nullifier.as_str().unwrap()).unwrap())
                    .filter_map(|nullifier| self.spent.get(&nullifier.0).copied())
                    .filter(|index| {
                        let event = &self.events[*index];
                        seen(&event) && event.slot > after
                    })
                    .collect();
                events.sort_unstable();
                events.dedup();
                let events = events.into_iter().map(|index| &self.events[index]);
                page(&context, events, limit, "events")
            }
            // No transaction carries the wallet's tag: its UTXOs are deposits.
            "getShieldedTransactionsByTags" => page(&context, [].iter(), limit, "events"),
            "getEncryptedUtxosByTags" => {
                let first = self.events.partition_point(|event| event.slot <= after);
                let deposits = self.events[first..]
                    .iter()
                    .filter(|event| seen(event) && event.stream == Stream::Deposit);
                page(&context, deposits, limit, "outputs")
            }
            _ => panic!("unexpected request: {method}"),
        }
    }
}

/// A page of at most `limit` of `events`, each with its `items`, and the
/// token of the next page when there is one.
fn page<'a>(
    context: &str,
    events: impl Iterator<Item = &'a Event>,
    limit: usize,
    items: &str,
) -> String {
    let mut events = events.peekable();
    let mut data = Vec::new();
    let mut last = None;
    while data.len() < limit {
        let Some(event) = events.next() else { break };
        data.push(format!(
            r#"{{"slot":{},"signature":"{}","{items}":[{}]}}"#,
            event.slot, event.signature, event.json
        ));
        last = Some(event);
    }
    let token = match (events.peek(), last) {
        (Some(_), Some(last)) => format!(r#""1:{}:{}""#, last.slot, last.signature),
        _ => "null".to_string(),
    };
    format!(
        r#""result":{{{context},"data":[{}],"paginationToken":{token}}}"#,
        data.join(",")
    )
}

/// The nullifiers a test spend names in its [`SPENDER`] instruction.
fn spends(message: &VersionedMessage) -> Vec<[u8; 32]> {
    let VersionedMessage::V1(message) = message else {
        panic!("not a v1 message");
    };
    message
        .instructions
        .iter()
        .filter(|ix| message.account_keys[usize::from(ix.program_id_index)] == SPENDER)
        .flat_map(|ix| ix.data[NONCE..].as_chunks::<32>().0)
        .copied()
        .collect()
}

fn result(value: Value) -> String {
    format!(r#""result":{value}"#)
}

fn error(value: Value) -> String {
    format!(r#""error":{value}"#)
}

/// A send refused in simulation with `err`.
fn preflight(err: &str) -> String {
    error(json!({
        "code": -32002,
        "message": format!("Transaction simulation failed: {err}"),
        "data": {
            "err": err, "logs": [], "accounts": null, "unitsConsumed": 0,
            "returnData": null, "innerInstructions": null,
        },
    }))
}

/// The pool's registration account of `mint`.
fn registration(mint: &Mint) -> Value {
    account(
        PROGRAM_ID_PUBKEY,
        &SplAssetRegistry::account_bytes(mint.asset, mint.asset_id),
    )
}

fn base58(hash: [u8; 32]) -> String {
    spr_api::Hash::from(hash).to_base58()
}

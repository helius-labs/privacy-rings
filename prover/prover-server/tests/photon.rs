//! Indexed resolution against a local Photon that serves proofs from
//! reference trees.

use std::{convert::Infallible, sync::Arc};

use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use num_bigint::BigUint;
use serde_json::{json, Value};
use spr_hasher::{hash_chain::create_hash_chain_4_from_slice, Poseidon};
use spr_indexer_api::{
    Context, GetMerkleProofsRequest, GetMerkleProofsResponse, GetNonInclusionProofsRequest,
    GetNonInclusionProofsResponse, Hash, MerkleContext, MerkleProof, NonInclusionProof,
    SerializablePubkey, GET_MERKLE_PROOFS, GET_NON_INCLUSION_PROOFS,
};
use spr_interface::{
    instruction::instruction_data::merge_transact::MAX_MERGE_INPUTS,
    tree_slot::{tree_slots_hash_chain, TreeSlot},
};
use spr_merkle_tree::{indexed::IndexedMerkleTree, MerkleTree};
use spr_prover_server::{
    egress::Egress,
    photon::{IndexedRequest, Photon, Resolved},
};
use tokio::net::TcpListener;

const STATE_TREE_HEIGHT: usize = 32;
const NULLIFIER_TREE_HEIGHT: usize = 40;
const STATE_ROOT_INDEX: u16 = 5;
const NULLIFIER_ROOT_INDEX: u16 = 9;
const MIN_CONTEXT_SLOT: u64 = 100;
/// `BN254_MODULUS - 1`, the high element of the nullifier tree's last range.
const NULLIFIER_UPPER_BOUND: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495616";

/// One input tree as Photon indexes it.
struct ReferenceTree {
    account: String,
    id: u16,
    state: MerkleTree<Poseidon>,
    nullifiers: IndexedMerkleTree<Poseidon, usize>,
}

/// Changes the answer to a call of the method it is given.
type Tamper = fn(&str, &mut Value);
/// Changes an indexed request body.
type Edit = fn(&mut Value);

/// The local Photon: answers both calls from the reference trees at `slot`,
/// then lets `tamper` change the answer of `method`.
struct LocalPhoton {
    trees: Vec<ReferenceTree>,
    slot: u64,
    tamper: Tamper,
    /// Answers every non-inclusion call with the real proof for this value
    /// instead, under the requested leaf: a valid path to the real root whose
    /// range is another one.
    exclude_instead: Option<u64>,
}

fn value(number: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if let Some(tail) = bytes.get_mut(24..) {
        tail.copy_from_slice(&number.to_be_bytes());
    }
    bytes
}

fn base58(bytes: &[u8; 32]) -> String {
    bs58::encode(bytes).into_string()
}

fn to_hex(bytes: &[u8; 32]) -> String {
    match hex::encode(bytes).trim_start_matches('0') {
        "" => "0x0".to_string(),
        digits => format!("0x{digits}"),
    }
}

fn reference_tree(id: u16, leaves: &[u64], nullifiers: &[u64]) -> ReferenceTree {
    let mut state = MerkleTree::<Poseidon>::new(STATE_TREE_HEIGHT, 0);
    for leaf in leaves {
        state.append(&value(*leaf)).expect("append a leaf");
    }
    let upper_bound = BigUint::parse_bytes(NULLIFIER_UPPER_BOUND.as_bytes(), 10).expect("bound");
    let mut tree = IndexedMerkleTree::<Poseidon, usize>::new_with_next_value(
        NULLIFIER_TREE_HEIGHT,
        0,
        upper_bound,
    )
    .expect("nullifier tree");
    for nullifier in nullifiers {
        tree.append(&BigUint::from(*nullifier))
            .expect("append a nullifier");
    }
    ReferenceTree {
        account: base58(&[u8::try_from(id).expect("small id"); 32]),
        id,
        state,
        nullifiers: tree,
    }
}

/// Tree 0 (id 3) holds the commitment of input 0 at leaf 1, tree 1 (id 7)
/// the commitment of input 1 at leaf 0. Input 2 is compact padding in tree 0:
/// it publishes nullifier 0 and proves the non-inclusion of 5003.
fn reference_trees() -> Vec<ReferenceTree> {
    vec![
        reference_tree(3, &[1001, 1002, 1003], &[4000, 6000]),
        reference_tree(7, &[2001], &[4500]),
    ]
}

fn prepared_input(tree_slot: &str, nullifier: &str) -> Value {
    json!({
        "utxo": {"domain": "0x3", "amount": "0x64"},
        "isDummy": "0x0",
        "treeSlot": tree_slot,
        "nullifier": nullifier,
        "ownerPkHash": "0x11",
        "nullifierSecret": "0x12",
    })
}

fn public_inputs() -> Vec<[u8; 32]> {
    (1..=17).map(value).collect()
}

fn request_body(trees: &[ReferenceTree]) -> Value {
    let account = |index: usize| trees.get(index).map(|tree| tree.account.clone());
    json!({
        "circuitType": "transfer-confidential",
        "trees": [
            {"tree": account(0), "id": 3},
            {"tree": account(1), "id": 7},
        ],
        "inputs": [
            {"treeSlot": 0, "commitment": base58(&value(1002)), "nullifier": null},
            {"treeSlot": 1, "commitment": base58(&value(2001)), "nullifier": null},
            {"treeSlot": 0, "commitment": null, "nullifier": base58(&value(5003))},
        ],
        "publicInputs": public_inputs().iter().map(to_hex).collect::<Vec<_>>(),
        "minContextSlot": MIN_CONTEXT_SLOT,
        "prepared": {
            "circuitType": "transfer-confidential",
            "nInputs": 3,
            "nOutputs": 2,
            "inputs": [
                prepared_input("0x0", &to_hex(&value(5001))),
                prepared_input("0x1", &to_hex(&value(5002))),
                prepared_input("0x0", "0x0"),
            ],
            "outputs": [{}, {}],
            "blindingSeed": "0x5",
        },
    })
}

fn state_paths(tree: &ReferenceTree, leaf: Option<u64>) -> (Vec<String>, String) {
    match leaf {
        Some(leaf) => {
            let index = tree
                .state
                .get_leaf_index(&value(leaf))
                .expect("leaf in the reference tree");
            let path = tree.state.get_proof_of_leaf(index, true).expect("path");
            (path.iter().map(to_hex).collect(), format!("{index:#x}"))
        }
        None => (
            vec!["0x0".to_string(); STATE_TREE_HEIGHT],
            "0x0".to_string(),
        ),
    }
}

/// The prepared input with the paths the reference trees give it.
fn resolved_input(
    prepared: &Value,
    tree: &ReferenceTree,
    leaf: Option<u64>,
    nullifier: u64,
) -> Value {
    let (state_path, state_index) = state_paths(tree, leaf);
    let proof = tree
        .nullifiers
        .get_non_inclusion_proof(&BigUint::from(nullifier))
        .expect("non-inclusion proof");
    let mut input = prepared.clone();
    for (name, field) in [
        ("statePathElements", json!(state_path)),
        ("statePathIndex", json!(state_index)),
        (
            "nullifierLowValue",
            json!(to_hex(&proof.leaf_lower_range_value)),
        ),
        (
            "nullifierNextValue",
            json!(to_hex(&proof.leaf_higher_range_value)),
        ),
        (
            "nullifierLowPathElements",
            json!(proof.merkle_proof.iter().map(to_hex).collect::<Vec<_>>()),
        ),
        (
            "nullifierLowPathIndex",
            json!(format!("{:#x}", proof.leaf_index)),
        ),
    ] {
        if let Some(input) = input.as_object_mut() {
            input.insert(name.to_string(), field);
        }
    }
    input
}

async fn serve(photon: LocalPhoton) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let photon = Arc::new(photon);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let photon = Arc::clone(&photon);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let photon = Arc::clone(&photon);
                    async move {
                        let method = request
                            .uri()
                            .path()
                            .rsplit('/')
                            .next()
                            .unwrap_or_default()
                            .to_string();
                        let body = request.into_body().collect().await.expect("body");
                        let call: Value = serde_json::from_slice(&body.to_bytes()).expect("call");
                        let answer = photon.answer(&method, &call);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                            answer.to_string(),
                        ))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    url
}

impl LocalPhoton {
    /// Reads the call and writes the answer with Photon's own types, so the
    /// server's private ones cannot drift from them.
    fn answer(&self, method: &str, call: &Value) -> Value {
        let params = call["params"].clone();
        let context = Context {
            block_time: 0,
            slot: self.slot,
        };
        let tree_of = |account: &SerializablePubkey| {
            self.trees
                .iter()
                .find(|tree| tree.account == account.to_string())
                .expect("a reference tree")
        };
        let hashes = |values: &[[u8; 32]]| values.iter().copied().map(Hash).collect();
        let result = match method {
            GET_MERKLE_PROOFS => {
                let call: GetMerkleProofsRequest = serde_json::from_value(params).expect("call");
                let tree = tree_of(&call.tree_account);
                let proofs = call.leaves.into_iter().map(|leaf| {
                    let index = tree.state.get_leaf_index(&leaf.0).expect("indexed leaf");
                    let path = tree.state.get_proof_of_leaf(index, true).expect("path");
                    MerkleProof {
                        leaf,
                        merkle_context: MerkleContext {
                            tree_type: 1,
                            tree: call.tree_account,
                        },
                        path: hashes(&path),
                        leaf_index: index as u64,
                        root: Hash(tree.state.root()),
                        root_seq: 11,
                        root_index: STATE_ROOT_INDEX,
                    }
                });
                json!(GetMerkleProofsResponse {
                    context,
                    proofs: proofs.collect(),
                })
            }
            GET_NON_INCLUSION_PROOFS => {
                let call: GetNonInclusionProofsRequest =
                    serde_json::from_value(params).expect("call");
                let tree = tree_of(&call.tree_account);
                let proofs = call.leaves.into_iter().map(|leaf| {
                    let excluded = self
                        .exclude_instead
                        .map_or_else(|| BigUint::from_bytes_be(&leaf.0), BigUint::from);
                    let proof = tree
                        .nullifiers
                        .get_non_inclusion_proof(&excluded)
                        .expect("non-inclusion proof");
                    NonInclusionProof {
                        leaf,
                        merkle_context: MerkleContext {
                            tree_type: 2,
                            tree: call.tree_account,
                        },
                        path: hashes(&proof.merkle_proof),
                        low_element: Hash(proof.leaf_lower_range_value),
                        low_element_index: proof.leaf_index as u64,
                        high_element: Hash(proof.leaf_higher_range_value),
                        high_element_index: proof.next_index as u64,
                        root: Hash(proof.root),
                        root_seq: 12,
                        root_index: NULLIFIER_ROOT_INDEX,
                    }
                });
                json!(GetNonInclusionProofsResponse {
                    context,
                    proofs: proofs.collect(),
                })
            }
            other => panic!("unexpected method {other}"),
        };
        let mut answer = json!({ "jsonrpc": "2.0", "id": method, "result": result });
        (self.tamper)(method, &mut answer);
        answer
    }
}

fn untouched(_: &str, _: &mut Value) {}

/// Replaces the value at `pointer`, which must exist.
fn replace(value: &mut Value, pointer: &str, field: Value) {
    *value.pointer_mut(pointer).expect(pointer) = field;
}

/// Sets `key` of the object at `pointer`.
fn insert(value: &mut Value, pointer: &str, key: &str, field: Value) {
    value
        .pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .expect(pointer)
        .insert(key.to_string(), field);
}

fn at<'a>(value: &'a Value, pointer: &str) -> &'a Value {
    value.pointer(pointer).expect(pointer)
}

async fn resolve(slot: u64, tamper: Tamper) -> Result<Resolved, String> {
    resolve_against(LocalPhoton {
        trees: reference_trees(),
        slot,
        tamper,
        exclude_instead: None,
    })
    .await
    .map_err(|error| error.code().to_string())
}

async fn resolve_against(photon: LocalPhoton) -> Result<Resolved, spr_prover_server::Error> {
    let body = request_body(&reference_trees());
    let photon = Photon::new(serve(photon).await, &Egress::direct()).expect("indexer client");
    IndexedRequest::parse(body.to_string().as_bytes())?
        .resolve(&photon)
        .await
}

/// The first nullifier of tree 3 is 5001, between its nullifiers 4000 and
/// 6000. A real proof of 7000 (low element 6000) or of 3000 (high element
/// 4000) passes every check but the range.
#[tokio::test]
async fn refuses_a_valid_proof_of_a_range_that_misses_the_nullifier() {
    for (excluded, side) in [(7000, "low element above"), (3000, "high element below")] {
        let refused = resolve_against(LocalPhoton {
            trees: reference_trees(),
            slot: MIN_CONTEXT_SLOT,
            tamper: untouched,
            exclude_instead: Some(excluded),
        })
        .await
        .err();
        assert_eq!(
            refused,
            Some(spr_prover_server::Error::IndexerProofInvalid(
                "a nullifier is outside its low element's range".into()
            )),
            "{side}"
        );
    }
}

#[tokio::test]
async fn resolves_paths_roots_and_public_input_hash() {
    let resolved = resolve(MIN_CONTEXT_SLOT, untouched)
        .await
        .expect("resolved");

    let trees = reference_trees();
    let (first, second) = match trees.as_slice() {
        [first, second] => (first, second),
        _ => panic!("two reference trees"),
    };
    let mut slots = [TreeSlot::ZERO; 5];
    for (slot, tree) in slots.iter_mut().zip(&trees) {
        *slot = TreeSlot::new(tree.id, tree.state.root(), tree.nullifiers.root());
    }
    let mut transcript = public_inputs();
    transcript.insert(2, tree_slots_hash_chain(&slots).expect("tree hash"));
    let public_input_hash = create_hash_chain_4_from_slice(&transcript).expect("hash");

    let body = request_body(&trees);
    let prepared = at(&body, "/prepared");
    let mut expected_request = prepared.clone();
    insert(
        &mut expected_request,
        "",
        "inputs",
        json!([
            resolved_input(at(prepared, "/inputs/0"), first, Some(1002), 5001),
            resolved_input(at(prepared, "/inputs/1"), second, Some(2001), 5002),
            resolved_input(at(prepared, "/inputs/2"), first, None, 5003),
        ]),
    );
    insert(
        &mut expected_request,
        "",
        "treeSlots",
        slots
            .iter()
            .map(|slot| {
                json!({
                    "id": to_hex(&slot.id),
                    "utxoRoot": to_hex(&slot.utxo_root),
                    "nullifierRoot": to_hex(&slot.nullifier_root),
                })
            })
            .collect(),
    );
    insert(
        &mut expected_request,
        "",
        "publicInputHash",
        json!(to_hex(&public_input_hash)),
    );
    let expected_resolution = json!({
        "trees": trees.iter().map(|tree| json!({
            "tree": tree.account,
            "id": tree.id,
            "utxoRoot": to_hex(&tree.state.root()),
            "nullifierRoot": to_hex(&tree.nullifiers.root()),
            "utxoRootIndex": STATE_ROOT_INDEX,
            "nullifierRootIndex": NULLIFIER_ROOT_INDEX,
        })).collect::<Vec<_>>(),
        "publicInputHash": to_hex(&public_input_hash),
    });

    let request: Value = serde_json::from_str(&resolved.request).expect("request JSON");
    assert_eq!(
        (request, resolved.resolution),
        (expected_request, expected_resolution)
    );
}

#[tokio::test]
async fn refuses_proofs_that_fail_a_check() {
    fn replace_if_present(answer: &mut Value, pointer: &str, field: Value) {
        if let Some(target) = answer.pointer_mut(pointer) {
            *target = field;
        }
    }
    let cases: [(&str, Tamper, &str); 8] = [
        (
            "a path element changed",
            |method, answer| {
                if method == "getMerkleProofs" {
                    replace_if_present(
                        answer,
                        "/result/proofs/0/path/0",
                        json!(base58(&value(77))),
                    );
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "a Merkle proof for another leaf",
            |method, answer| {
                if method == "getMerkleProofs" {
                    replace_if_present(
                        answer,
                        "/result/proofs/0/leaf",
                        json!(base58(&value(1001))),
                    );
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "a Merkle proof from a nullifier tree",
            |method, answer| {
                if method == "getMerkleProofs" {
                    replace_if_present(answer, "/result/proofs/0/merkleContext/treeType", json!(2));
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "a low element above the nullifier",
            |method, answer| {
                if method == "getNonInclusionProofs" {
                    replace_if_present(
                        answer,
                        "/result/proofs/0/lowElement",
                        json!(base58(&value(9999))),
                    );
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "two roots in one tree",
            |method, answer| {
                if method == "getNonInclusionProofs" {
                    replace_if_present(answer, "/result/proofs/1/rootIndex", json!(10));
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "a proof missing",
            |method, answer| {
                if method == "getNonInclusionProofs" {
                    if let Some(proofs) = answer
                        .pointer_mut("/result/proofs")
                        .and_then(Value::as_array_mut)
                    {
                        proofs.pop();
                    }
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "a root that is not base58",
            |method, answer| {
                if method == "getMerkleProofs" {
                    replace_if_present(answer, "/result/proofs/0/root", json!("0OIl"));
                }
            },
            "indexer_proof_invalid",
        ),
        (
            "an error answer",
            |method, answer| {
                *answer = json!({
                    "jsonrpc": "2.0",
                    "id": method,
                    "error": {"code": -32000, "message": "unavailable"},
                });
            },
            "indexer_unavailable",
        ),
    ];
    for (name, tamper, code) in cases {
        let refused = resolve(MIN_CONTEXT_SLOT, tamper).await.err();
        assert_eq!(refused.as_deref(), Some(code), "{name}");
    }
}

#[tokio::test]
async fn answers_not_ready_below_the_min_context_slot() {
    let refused = resolve(MIN_CONTEXT_SLOT - 1, untouched).await.err();
    assert_eq!(refused.as_deref(), Some("indexer_not_ready"));
}

#[tokio::test]
async fn answers_unavailable_when_photon_does_not_answer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    drop(listener);
    let photon = Photon::new(url, &Egress::direct()).expect("indexer client");
    let body = request_body(&reference_trees());
    let refused = IndexedRequest::parse(body.to_string().as_bytes())
        .expect("parsed")
        .resolve(&photon)
        .await
        .err()
        .map(|error| error.code());
    assert_eq!(refused, Some("indexer_unavailable"));
}

#[test]
fn refuses_a_body_that_is_not_an_indexed_request() {
    let cases: [(&str, Edit); 9] = [
        ("an unknown envelope field", |body| {
            insert(body, "", "fallback", json!(1))
        }),
        ("a prepared request for another circuit", |body| {
            replace(body, "/prepared/circuitType", json!("merge"))
        }),
        ("a prepared input with a path", |body| {
            insert(body, "/prepared/inputs/0", "statePathElements", json!([]))
        }),
        ("a prepared public input hash", |body| {
            insert(body, "/prepared", "publicInputHash", json!("0x1"))
        }),
        ("an input in another tree than its lookup", |body| {
            replace(body, "/prepared/inputs/1/treeSlot", json!("0x0"))
        }),
        ("a lookup nullifier for a published nullifier", |body| {
            replace(body, "/inputs/0/nullifier", json!(base58(&value(5003))))
        }),
        ("a tree without input", |body| {
            replace(body, "/inputs/1/treeSlot", json!(0));
            replace(body, "/prepared/inputs/1/treeSlot", json!("0x0"));
        }),
        ("a public input fewer than the circuit has", |body| {
            let fewer: Vec<_> = public_inputs().iter().skip(1).map(to_hex).collect();
            replace(body, "/publicInputs", json!(fewer))
        }),
        ("a tree that is no account address", |body| {
            replace(body, "/trees/0/tree", json!("0OIl"))
        }),
    ];
    for (name, edit) in cases {
        let mut body = request_body(&reference_trees());
        edit(&mut body);
        let refused = IndexedRequest::parse(body.to_string().as_bytes())
            .err()
            .map(|error| error.code());
        assert_eq!(refused, Some("malformed_body"), "{name}");
    }
    let refused = IndexedRequest::parse(b"{").err().map(|error| error.code());
    assert_eq!(refused, Some("malformed_body"), "not JSON");
}

#[test]
fn refuses_more_inputs_than_the_widest_circuit() {
    let with_inputs = |count: usize| {
        let mut body = request_body(&reference_trees());
        for pointer in ["/inputs", "/prepared/inputs"] {
            let inputs = body
                .pointer_mut(pointer)
                .and_then(Value::as_array_mut)
                .expect(pointer);
            let first = inputs.first().expect("an input").clone();
            inputs.resize(count, first);
        }
        IndexedRequest::parse(body.to_string().as_bytes()).map(|_| ())
    };
    assert_eq!(with_inputs(MAX_MERGE_INPUTS).err(), None);
    assert_eq!(
        with_inputs(MAX_MERGE_INPUTS + 1).err(),
        Some(spr_prover_server::Error::MalformedBody(
            "the request has more inputs than any circuit".into()
        ))
    );
}

#[test]
fn accepts_eddsa_indexed_requests_with_nineteen_public_inputs() {
    for circuit_type in ["transfer-confidential-eddsa", "transfer-eddsa-ring"] {
        let make = |count: usize| {
            let mut body = request_body(&reference_trees());
            replace(&mut body, "/circuitType", json!(circuit_type));
            replace(&mut body, "/prepared/circuitType", json!(circuit_type));
            let inputs: Vec<_> = (1..=count as u64).map(|n| to_hex(&value(n))).collect();
            replace(&mut body, "/publicInputs", json!(inputs));
            IndexedRequest::parse(body.to_string().as_bytes()).map(|_| ())
        };
        assert_eq!(
            make(19).err(),
            None,
            "{circuit_type} accepts 19 public inputs"
        );
        for wrong in [17, 18, 20] {
            assert_eq!(
                make(wrong).err().map(|e| e.code()),
                Some("malformed_body"),
                "{circuit_type} rejects {wrong} public inputs"
            );
        }
    }
}

#[tokio::test]
async fn resolves_eddsa_paths_roots_and_public_input_hash() {
    let trees = reference_trees();
    let mut slots = [TreeSlot::ZERO; 5];
    for (slot, tree) in slots.iter_mut().zip(&trees) {
        *slot = TreeSlot::new(tree.id, tree.state.root(), tree.nullifiers.root());
    }
    let eddsa_public_inputs: Vec<[u8; 32]> = (1..=19).map(value).collect();
    let mut transcript = eddsa_public_inputs.clone();
    transcript.insert(2, tree_slots_hash_chain(&slots).expect("tree hash"));
    let expected_hash = to_hex(&create_hash_chain_4_from_slice(&transcript).expect("hash"));

    let photon_url = serve(LocalPhoton {
        trees: reference_trees(),
        slot: MIN_CONTEXT_SLOT,
        tamper: untouched,
        exclude_instead: None,
    })
    .await;
    let photon = Photon::new(photon_url, &Egress::direct()).expect("indexer client");

    for circuit_type in ["transfer-confidential-eddsa", "transfer-eddsa-ring"] {
        let mut body = request_body(&trees);
        replace(&mut body, "/circuitType", json!(circuit_type));
        replace(&mut body, "/prepared/circuitType", json!(circuit_type));
        replace(
            &mut body,
            "/publicInputs",
            json!(eddsa_public_inputs.iter().map(to_hex).collect::<Vec<_>>()),
        );
        let resolved = IndexedRequest::parse(body.to_string().as_bytes())
            .expect("parsed")
            .resolve(&photon)
            .await
            .expect("resolved");
        let request: Value = serde_json::from_str(&resolved.request).expect("request JSON");
        assert_eq!(
            request["publicInputHash"].as_str(),
            Some(expected_hash.as_str()),
            "{circuit_type} request publicInputHash"
        );
        assert_eq!(
            resolved.resolution["publicInputHash"].as_str(),
            Some(expected_hash.as_str()),
            "{circuit_type} resolution publicInputHash"
        );
    }
}

//! Resolving an indexed proof request against Photon's proofs.

use super::rpc::{Anchor, Hash, NullifierProof, Photon, Proofs, StateProof};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use spr_hasher::{hash_chain::create_hash_chain_4_from_slice, Hasher, Poseidon};
use spr_indexer_api::{GET_MERKLE_PROOFS, GET_NON_INCLUSION_PROOFS};
use spr_interface::{
    instruction::instruction_data::{merge_transact::MAX_MERGE_INPUTS, transact::NO_UTXO_ROOT},
    state::{NULLIFIER_TREE_HEIGHT, STATE_HEIGHT as STATE_TREE_HEIGHT},
    tree_slot::{tree_slots_hash_chain, TreeSlot},
    INPUT_TREES, MAX_INPUT_TREES,
};

use zopro_spr::Circuit;

use crate::Error;

/// Largest indexed proof request. It carries no paths, so it is shorter than
/// the direct proof request it resolves to.
pub const MAX_INDEXED_BODY: usize = 1 << 20;
const STATE_TREE_TYPE: u16 = 1;
const NULLIFIER_TREE_TYPE: u16 = 2;

/// The fields of a prepared input the server writes. A request that already
/// carries one is refused, so every path in a resolved request was checked.
const PATH_FIELDS: [&str; 6] = [
    "statePathElements",
    "statePathIndex",
    "nullifierLowValue",
    "nullifierNextValue",
    "nullifierLowPathElements",
    "nullifierLowPathIndex",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    circuit_type: String,
    trees: Vec<Tree>,
    inputs: Vec<Lookup>,
    public_inputs: Vec<String>,
    #[serde(default)]
    min_context_slot: u64,
    /// The direct proof request without the fields the server writes.
    prepared: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    /// Base58 tree account, passed to Photon and echoed in the resolution.
    tree: String,
    id: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Lookup {
    tree_slot: u8,
    /// `None` for an input that proves no inclusion: a dummy, a cached input
    /// or an address.
    commitment: Option<Hash>,
    /// The derived nullifier of compact padding, which publishes 0.
    #[serde(default)]
    nullifier: Option<Hash>,
}

struct Input {
    tree_slot: usize,
    commitment: Option<[u8; 32]>,
    nullifier: [u8; 32],
}

/// A parsed `IndexedProofRequest`.
pub struct IndexedRequest {
    trees: Vec<Tree>,
    inputs: Vec<Input>,
    public_inputs: Vec<[u8; 32]>,
    min_context_slot: u64,
    prepared: Map<String, Value>,
}

/// The direct proof request to prove, and the `ProofResolution` to return next
/// to the proof.
pub struct Resolved {
    pub request: String,
    pub resolution: Value,
}

/// The paths of one input, checked against its leaf and its tree's roots.
struct Bound {
    state: Option<StateProof>,
    exclusion: NullifierProof,
}

impl IndexedRequest {
    pub fn parse(body: &[u8]) -> Result<Self, Error> {
        let Envelope {
            circuit_type,
            trees,
            inputs,
            public_inputs,
            min_context_slot,
            prepared,
        } = serde_json::from_slice(body)
            .map_err(|_| malformed("the body is not an indexed proof request"))?;
        if prepared.get("circuitType").and_then(Value::as_str) != Some(circuit_type.as_str()) {
            return Err(malformed("the prepared request names another circuit"));
        }
        if trees.is_empty() || trees.len() > MAX_INPUT_TREES {
            return Err(malformed("the request names too few or too many trees"));
        }
        // The widest circuit is the widest merge, so a longer request has no
        // key, and Photon would be asked for more proofs than it serves.
        if inputs.len() > MAX_MERGE_INPUTS {
            return Err(malformed("the request has more inputs than any circuit"));
        }
        for (index, tree) in trees.iter().enumerate() {
            if bs58::decode(&tree.tree).onto(&mut [0u8; 32]).ok() != Some(32) {
                return Err(malformed("a tree is not an account address"));
            }
            if trees
                .iter()
                .take(index)
                .any(|previous| previous.id == tree.id || previous.tree == tree.tree)
            {
                return Err(malformed("the request names a tree twice"));
            }
        }
        if prepared.contains_key("treeSlots") || prepared.contains_key("publicInputHash") {
            return Err(malformed("the prepared request carries resolved values"));
        }
        let public_inputs = public_inputs
            .iter()
            .map(|value| parse_hex(value))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| malformed("the public inputs are not field elements"))?;
        let counted = match Circuit::from_type(&circuit_type) {
            Some(circuit) => public_inputs.len() == public_input_count(circuit),
            // A circuit zopro does not prove fails at its key, which says so.
            None => public_inputs.len() >= 2,
        };
        if !counted {
            return Err(malformed("the public inputs are not those of the circuit"));
        }
        let prepared_inputs = prepared
            .get("inputs")
            .and_then(Value::as_array)
            .filter(|prepared| !prepared.is_empty() && prepared.len() == inputs.len())
            .ok_or_else(|| malformed("the prepared inputs do not match the lookups"))?;
        let inputs = inputs
            .into_iter()
            .zip(prepared_inputs)
            .map(|(lookup, prepared)| Input::bind(lookup, prepared, trees.len()))
            .collect::<Result<Vec<_>, _>>()?;
        if (0..trees.len()).any(|slot| inputs.iter().all(|input| input.tree_slot != slot)) {
            return Err(malformed("a tree has no input"));
        }
        Ok(Self {
            trees,
            inputs,
            public_inputs,
            min_context_slot,
            prepared,
        })
    }

    pub async fn resolve(self, photon: &Photon) -> Result<Resolved, Error> {
        let fetches = self.trees.iter().enumerate().map(|(slot, tree)| {
            let of_tree = || {
                self.inputs
                    .iter()
                    .filter(move |input| input.tree_slot == slot)
            };
            let leaves: Vec<[u8; 32]> = of_tree().filter_map(|input| input.commitment).collect();
            let nullifiers: Vec<[u8; 32]> = of_tree().map(|input| input.nullifier).collect();
            async move {
                let state = async {
                    if leaves.is_empty() {
                        return Ok(None);
                    }
                    photon
                        .proofs::<StateProof>(GET_MERKLE_PROOFS, &tree.tree, &leaves)
                        .await
                        .map(Some)
                };
                let exclusion = photon.proofs::<NullifierProof>(
                    GET_NON_INCLUSION_PROOFS,
                    &tree.tree,
                    &nullifiers,
                );
                tokio::try_join!(state, exclusion)
            }
        });
        let fetched = futures::future::try_join_all(fetches).await?;
        let behind = |slot: u64| slot < self.min_context_slot;
        if fetched.iter().any(|(state, exclusion)| {
            state
                .as_ref()
                .is_some_and(|state| behind(state.context.slot))
                || behind(exclusion.context.slot)
        }) {
            return Err(Error::IndexerNotReady);
        }

        let mut bound: Vec<Option<Bound>> = self.inputs.iter().map(|_| None).collect();
        let mut slots = [TreeSlot::ZERO; INPUT_TREES];
        let mut trees = Vec::with_capacity(self.trees.len());
        for ((slot, tree), (state, exclusion), tree_slot) in self
            .trees
            .iter()
            .enumerate()
            .zip(fetched)
            .zip(slots.iter_mut())
            .map(|((tree, fetched), slot)| (tree, fetched, slot))
        {
            let state = state.map_or_else(Vec::new, |state: Proofs<StateProof>| state.proofs);
            let exclusion = exclusion.proofs;
            let utxo = state.first().map(|proof| proof.anchor);
            let nullifier = exclusion
                .first()
                .map(|proof| proof.anchor)
                .ok_or_else(|| invalid("no non-inclusion proof"))?;
            let mut state = state.into_iter();
            let mut exclusion = exclusion.into_iter();
            for (input, bound) in self
                .inputs
                .iter()
                .zip(bound.iter_mut())
                .filter(|(input, _)| input.tree_slot == slot)
            {
                let state = match (input.commitment, &utxo) {
                    (Some(leaf), Some(anchor)) => {
                        let proof = state
                            .next()
                            .ok_or_else(|| invalid("too few Merkle proofs"))?;
                        proof.check(&leaf, &tree.tree, anchor)?;
                        Some(proof)
                    }
                    (None, _) => None,
                    (Some(_), None) => return Err(invalid("too few Merkle proofs")),
                };
                let proof = exclusion
                    .next()
                    .ok_or_else(|| invalid("too few non-inclusion proofs"))?;
                proof.check(&input.nullifier, &tree.tree, &nullifier)?;
                *bound = Some(Bound {
                    state,
                    exclusion: proof,
                });
            }
            if state.next().is_some() || exclusion.next().is_some() {
                return Err(invalid("too many proofs"));
            }
            let utxo_root = utxo.map_or([0; 32], |anchor| anchor.root.0);
            *tree_slot = TreeSlot::new(tree.id, utxo_root, nullifier.root.0);
            trees.push(json!({
                "tree": tree.tree,
                "id": tree.id,
                "utxoRoot": to_hex(&utxo_root),
                "nullifierRoot": to_hex(&nullifier.root.0),
                "utxoRootIndex": utxo.map_or(NO_UTXO_ROOT, |anchor| anchor.root_index),
                "nullifierRootIndex": nullifier.root_index,
            }));
        }

        let tree_hash =
            tree_slots_hash_chain(&slots).map_err(|_| invalid("a root is not a field element"))?;
        let mut transcript = self.public_inputs;
        transcript.insert(2, tree_hash);
        let public_input_hash = create_hash_chain_4_from_slice(&transcript)
            .map_err(|_| malformed("the public inputs are not field elements"))?;

        let mut prepared = self.prepared;
        let prepared_inputs = prepared
            .get_mut("inputs")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| malformed("the prepared request has no inputs"))?;
        for (target, bound) in prepared_inputs.iter_mut().zip(bound) {
            let target = target
                .as_object_mut()
                .ok_or_else(|| malformed("a prepared input is not an object"))?;
            let bound = bound.ok_or_else(|| invalid("an input has no proof"))?;
            bound.write(target);
        }
        prepared.insert(
            "treeSlots".into(),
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
        prepared.insert("publicInputHash".into(), to_hex(&public_input_hash).into());
        Ok(Resolved {
            request: Value::Object(prepared).to_string(),
            resolution: json!({
                "trees": trees,
                "publicInputHash": to_hex(&public_input_hash),
            }),
        })
    }
}

impl Input {
    fn bind(lookup: Lookup, prepared: &Value, trees: usize) -> Result<Self, Error> {
        let prepared = prepared
            .as_object()
            .ok_or_else(|| malformed("a prepared input is not an object"))?;
        if PATH_FIELDS.iter().any(|name| prepared.contains_key(*name)) {
            return Err(malformed("a prepared input carries indexer data"));
        }
        let tree_slot = usize::from(lookup.tree_slot);
        let named = prepared
            .get("treeSlot")
            .and_then(Value::as_str)
            .and_then(parse_hex);
        if tree_slot >= trees || named != Some(right_align(u64::from(lookup.tree_slot))) {
            return Err(malformed("an input names another tree than its lookup"));
        }
        let published = prepared
            .get("nullifier")
            .and_then(Value::as_str)
            .and_then(parse_hex)
            .ok_or_else(|| malformed("an input has no nullifier"))?;
        let nullifier = match (published == [0; 32], lookup.nullifier) {
            (true, Some(Hash(derived))) => derived,
            (false, None) => published,
            _ => {
                return Err(malformed(
                    "a lookup nullifier is given for other than a published 0",
                ))
            }
        };
        Ok(Self {
            tree_slot,
            commitment: lookup.commitment.map(|Hash(commitment)| commitment),
            nullifier,
        })
    }
}

impl StateProof {
    fn check(&self, leaf: &[u8; 32], tree: &str, anchor: &Anchor) -> Result<(), Error> {
        if self.leaf.0 != *leaf
            || self.merkle_context.tree != tree
            || self.merkle_context.tree_type != STATE_TREE_TYPE
        {
            return Err(invalid("a Merkle proof is for another leaf or tree"));
        }
        if self.anchor != *anchor {
            return Err(invalid("the Merkle proofs of a tree differ in root"));
        }
        if self.path.len() != STATE_TREE_HEIGHT
            || root_of(*leaf, &self.path, self.leaf_index)? != self.anchor.root.0
        {
            return Err(invalid("a Merkle proof does not hash to its root"));
        }
        Ok(())
    }
}

impl NullifierProof {
    fn check(&self, nullifier: &[u8; 32], tree: &str, anchor: &Anchor) -> Result<(), Error> {
        if self.leaf.0 != *nullifier
            || self.merkle_context.tree != tree
            || self.merkle_context.tree_type != NULLIFIER_TREE_TYPE
        {
            return Err(invalid(
                "a non-inclusion proof is for another value or tree",
            ));
        }
        if self.anchor != *anchor {
            return Err(invalid("the non-inclusion proofs of a tree differ in root"));
        }
        // Big-endian arrays of one length order as the numbers they encode.
        if self.low_element.0 >= *nullifier || self.high_element.0 <= *nullifier {
            return Err(invalid("a nullifier is outside its low element's range"));
        }
        let leaf = Poseidon::hashv(&[&self.low_element.0, &self.high_element.0])
            .map_err(|_| invalid("a low element is not a field element"))?;
        if self.path.len() != NULLIFIER_TREE_HEIGHT as usize
            || root_of(leaf, &self.path, self.low_element_index)? != self.anchor.root.0
        {
            return Err(invalid("a non-inclusion proof does not hash to its root"));
        }
        Ok(())
    }
}

impl Bound {
    /// An input that proves no inclusion takes a zero state path at index 0.
    fn write(self, input: &mut Map<String, Value>) {
        let (state_path, state_index) = match &self.state {
            Some(proof) => (to_hex_list(&proof.path), proof.leaf_index),
            None => (vec![Value::from("0x0"); STATE_TREE_HEIGHT], 0),
        };
        let exclusion = self.exclusion;
        for (name, value) in [
            ("statePathElements", Value::from(state_path)),
            ("statePathIndex", format!("{state_index:#x}").into()),
            ("nullifierLowValue", to_hex(&exclusion.low_element.0).into()),
            (
                "nullifierNextValue",
                to_hex(&exclusion.high_element.0).into(),
            ),
            (
                "nullifierLowPathElements",
                to_hex_list(&exclusion.path).into(),
            ),
            (
                "nullifierLowPathIndex",
                format!("{:#x}", exclusion.low_element_index).into(),
            ),
        ] {
            input.insert(name.into(), value);
        }
    }
}

/// The root of `leaf` at `index` with `path` from the leaf up: bit `level` of
/// `index` set puts the node on the right at that level.
fn root_of(leaf: [u8; 32], path: &[Hash], index: u64) -> Result<[u8; 32], Error> {
    if u32::try_from(path.len()).map_or(true, |height| index.checked_shr(height).unwrap_or(0) != 0)
    {
        return Err(invalid("a proof's index exceeds its tree"));
    }
    path.iter()
        .enumerate()
        .try_fold(leaf, |node, (level, Hash(sibling))| {
            let right = (index >> level) & 1 == 1;
            let (left, right) = if right {
                (sibling, &node)
            } else {
                (&node, sibling)
            };
            Poseidon::hashv(&[left, right])
        })
        .map_err(|_| invalid("a proof's path holds a value that is not a field element"))
}

/// `0x` and lowercase hex without leading zeros, `0x0` for zero.
fn to_hex(value: &[u8; 32]) -> String {
    let digits = hex::encode(value);
    match digits.trim_start_matches('0') {
        "" => "0x0".to_string(),
        digits => format!("0x{digits}"),
    }
}

fn to_hex_list(values: &[Hash]) -> Vec<Value> {
    values
        .iter()
        .map(|Hash(value)| to_hex(value).into())
        .collect()
}

/// A big-endian value from `0x` and 1 to 64 hex digits.
fn parse_hex(value: &str) -> Option<[u8; 32]> {
    let digits = value.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(format!("{digits:0>64}"), &mut bytes).ok()?;
    Some(bytes)
}

fn right_align(value: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if let Some(tail) = bytes.get_mut(24..) {
        tail.copy_from_slice(&value.to_be_bytes());
    }
    bytes
}

/// The public inputs an indexed request of `circuit` carries: the transcript
/// of its public input hash without the tree hash, which the server computes.
fn public_input_count(circuit: Circuit) -> usize {
    match circuit {
        Circuit::TransferConfidential | Circuit::TransferRing => 17,
        Circuit::TransferConfidentialEddsa | Circuit::TransferAnonymousRingEddsa => 19,
        Circuit::TransferRingAuthority => 14,
        Circuit::Merge => 12,
        Circuit::MergeRing => 8,
    }
}

fn malformed(message: &str) -> Error {
    Error::MalformedBody(message.to_string())
}

fn invalid(message: &str) -> Error {
    Error::IndexerProofInvalid(message.to_string())
}

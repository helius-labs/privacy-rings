//! Independent synthetic Solana block, Rings transaction, and Nullifier Tree
//! batch update builder.
//!
//! Each builder produces BOTH:
//! - a genuine `photon_indexer::ingester::typedefs::block_info::BlockInfo`
//!   passed into Photon's real parser & `index_block_batch`, and
//! - an independent `SourceBlockJson` passed to the Lean 4 reference model.
//!
//! Nothing in `SourceBlockJson` is ever read back from Photon's database.

use photon_indexer::ingester::typedefs::block_info::{
    BlockInfo, BlockMetadata, Instruction, InstructionGroup, TransactionInfo,
};
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use spr_event::{
    encode_event_instruction, encode_output_data, EventKind, GeneralEvent, Input,
    InputTreeSequence, MessageData, NullifierTreeUpdateEvent, OutputUtxo, ProoflessOutput,
    TransactEvent,
};
use spr_indexer_api::Hash;
use spr_interface::instruction::{
    tag, CircuitId, CreateRingConfigData, InputUtxo, OwnerTag, ProofAttestation, TransactIxData,
    TransactOutput, TransactProof, TreeContext,
};
use spr_interface::pda;

use crate::trace::{
    hex_bytes, EventSpecJson, MessageSpecJson, NullifierBatchSpecJson, NullifierSpecJson,
    OutputSpecJson, RingRegSpecJson, SourceBlockJson, SourceTxJson,
};

#[derive(Debug, Clone)]
pub struct SynthOutput {
    pub view_tag: [u8; 32],
    pub utxo_hash: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SynthMessage {
    pub view_tag: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SynthInput {
    pub tree: Pubkey,
    pub input_queue_seq: u64,
    pub nullifier: [u8; 32],
}

#[derive(Debug, Clone)]
pub enum SynthEventKind {
    Transact,
    RingTransact { ring_program: Pubkey },
    Deposit,
    RingDeposit { ring_program: Pubkey },
}

#[derive(Debug, Clone)]
pub struct SynthEvent {
    pub kind: SynthEventKind,
    pub output_tree: Pubkey,
    pub first_output_leaf_index: u64,
    pub tx_viewing_pk: [u8; 33],
    pub salt: [u8; 16],
    pub outputs: Vec<SynthOutput>,
    pub messages: Vec<SynthMessage>,
    pub inputs: Vec<SynthInput>,
}

#[derive(Debug, Clone)]
pub struct SynthRingReg {
    pub ring_program: Pubkey,
    pub authority: Pubkey,
}

/// Real on-chain `NullifierTreeUpdateEvent` emitted under
/// `tag::BATCH_UPDATE_NULLIFIER_TREE` (Finding #7).
#[derive(Debug, Clone)]
pub struct SynthNullifierBatch {
    pub tree: Pubkey,
    pub zkp_batch_size: u16,
    pub old_next_index: u64,
    /// Sequence number AFTER the first applied batch in this event; the final
    /// sequence number is `start_sequence_number + num_update - 1`.
    pub start_sequence_number: u64,
    pub first_root_index: u32,
    pub num_update: u32,
    pub first_zkp_batch_index: u32,
    pub new_root: [u8; 32],
}

impl SynthNullifierBatch {
    pub fn final_sequence_number(&self) -> u64 {
        self.start_sequence_number
            .saturating_add(u64::from(self.num_update.saturating_sub(1)))
    }
}

#[derive(Debug, Clone)]
pub struct SynthTx {
    pub signature: Signature,
    pub failed: bool,
    pub events: Vec<SynthEvent>,
    pub ring_regs: Vec<SynthRingReg>,
    pub nullifier_batches: Vec<SynthNullifierBatch>,
    pub add_noise_ix: bool,
}

#[derive(Debug, Clone)]
pub struct SynthBlock {
    pub slot: u64,
    pub parent_slot: u64,
    pub block_time: i64,
    pub transactions: Vec<SynthTx>,
}

/* ---------- Small Typed Builders (reduce scenario fixture boilerplate) ---------- */

pub struct EventBuilder(SynthEvent);

impl EventBuilder {
    pub fn transact(output_tree: Pubkey, first_output_leaf_index: u64) -> Self {
        Self(SynthEvent {
            kind: SynthEventKind::Transact,
            output_tree,
            first_output_leaf_index,
            tx_viewing_pk: [0; 33],
            salt: [0; 16],
            outputs: Vec::new(),
            messages: Vec::new(),
            inputs: Vec::new(),
        })
    }

    pub fn ring_transact(
        ring_program: Pubkey,
        output_tree: Pubkey,
        first_output_leaf_index: u64,
    ) -> Self {
        let mut b = Self::transact(output_tree, first_output_leaf_index);
        b.0.kind = SynthEventKind::RingTransact { ring_program };
        b
    }

    pub fn deposit(output_tree: Pubkey, first_output_leaf_index: u64) -> Self {
        let mut b = Self::transact(output_tree, first_output_leaf_index);
        b.0.kind = SynthEventKind::Deposit;
        b
    }

    pub fn ring_deposit(
        ring_program: Pubkey,
        output_tree: Pubkey,
        first_output_leaf_index: u64,
    ) -> Self {
        let mut b = Self::transact(output_tree, first_output_leaf_index);
        b.0.kind = SynthEventKind::RingDeposit { ring_program };
        b
    }

    pub fn viewing(mut self, pk: [u8; 33], salt: [u8; 16]) -> Self {
        self.0.tx_viewing_pk = pk;
        self.0.salt = salt;
        self
    }

    pub fn output(mut self, view_tag: [u8; 32], utxo_hash: [u8; 32], payload: Vec<u8>) -> Self {
        self.0.outputs.push(SynthOutput {
            view_tag,
            utxo_hash,
            payload,
        });
        self
    }

    pub fn message(mut self, view_tag: [u8; 32], payload: Vec<u8>) -> Self {
        self.0.messages.push(SynthMessage { view_tag, payload });
        self
    }

    pub fn input(mut self, tree: Pubkey, input_queue_seq: u64, nullifier: [u8; 32]) -> Self {
        self.0.inputs.push(SynthInput {
            tree,
            input_queue_seq,
            nullifier,
        });
        self
    }

    pub fn build(self) -> SynthEvent {
        self.0
    }
}

pub struct TxBuilder(SynthTx);

impl TxBuilder {
    pub fn new(signature: Signature) -> Self {
        Self(SynthTx {
            signature,
            failed: false,
            events: Vec::new(),
            ring_regs: Vec::new(),
            nullifier_batches: Vec::new(),
            add_noise_ix: false,
        })
    }

    pub fn failed(mut self) -> Self {
        self.0.failed = true;
        self
    }

    pub fn noise(mut self) -> Self {
        self.0.add_noise_ix = true;
        self
    }

    pub fn event(mut self, ev: SynthEvent) -> Self {
        self.0.events.push(ev);
        self
    }

    pub fn ring_reg(mut self, ring_program: Pubkey, authority: Pubkey) -> Self {
        self.0.ring_regs.push(SynthRingReg {
            ring_program,
            authority,
        });
        self
    }

    pub fn nullifier_batch(mut self, nb: SynthNullifierBatch) -> Self {
        self.0.nullifier_batches.push(nb);
        self
    }

    pub fn build(self) -> SynthTx {
        self.0
    }
}

pub struct BlockBuilder(SynthBlock);

impl BlockBuilder {
    pub fn new(slot: u64, parent_slot: u64, block_time: i64) -> Self {
        Self(SynthBlock {
            slot,
            parent_slot,
            block_time,
            transactions: Vec::new(),
        })
    }

    pub fn at(slot: u64) -> Self {
        Self::new(
            slot,
            slot.saturating_sub(1),
            i64::try_from(slot * 10).unwrap(),
        )
    }

    pub fn tx(mut self, tx: SynthTx) -> Self {
        self.0.transactions.push(tx);
        self
    }

    pub fn build(self) -> SynthBlock {
        self.0
    }
}

/// Deterministic BN254-safe 32-byte value (top byte always 0x00, well below field modulus).
pub fn field_hash(tag: u8, id: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[1] = tag;
    b[24..32].copy_from_slice(&id.to_be_bytes());
    b
}

/// Deterministic 32-byte tag/hash value.
pub fn tag_bytes(id: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 0x11;
    b[31] = id;
    b
}

/// Deterministic 64-byte signature from `(prefix_byte, id)`.
pub fn sig_bytes(first_byte: u8, id: u64) -> Signature {
    let mut b = [0u8; 64];
    b[0] = first_byte;
    b[56..64].copy_from_slice(&id.to_be_bytes());
    Signature::from(b)
}

/// Constructs two signatures `(lo_raw, hi_raw)` where `lo_raw.as_ref() < hi_raw.as_ref()`
/// in raw byte order AND `lo_raw.to_string() > hi_raw.to_string()` in base58 order.
pub fn base58_reversed_sig_pair(salt: u64) -> (Signature, Signature) {
    let mut lo = [0u8; 64];
    lo[0] = 0x10;
    lo[56..64].copy_from_slice(&salt.to_be_bytes());
    let mut hi = [0u8; 64];
    hi[0] = 0x80;
    hi[56..64].copy_from_slice(&salt.to_be_bytes());
    let s_lo = Signature::from(lo);
    let s_hi = Signature::from(hi);
    assert!(s_lo.as_ref() < s_hi.as_ref());
    assert!(s_lo.to_string() > s_hi.to_string());
    (s_lo, s_hi)
}

pub fn proofless_payload(amount: u64, owner_byte: u8) -> Vec<u8> {
    let mut blinding = [2u8; 32];
    blinding[0] = 0;
    encode_output_data(ProoflessOutput {
        owner: [owner_byte; 32],
        blinding,
        asset: [0u8; 32],
        amount,
        data_hash: None,
        utxo_data: None,
        ring_program_id: None,
        ring_data_hash: None,
        ring_data: None,
        memo: None,
    })
}

fn input_trees_of(inputs: &[SynthInput]) -> Vec<[u8; 32]> {
    let mut trees = Vec::new();
    for inp in inputs {
        let bytes = inp.tree.to_bytes();
        if !trees.contains(&bytes) {
            trees.push(bytes);
        }
    }
    trees
}

fn tree_index_of(trees: &[[u8; 32]], tree: [u8; 32]) -> u8 {
    let pos = trees
        .iter()
        .position(|t| *t == tree)
        .expect("input tree present");
    u8::try_from(pos).expect("tree index fits in u8")
}

fn build_transact_ix_group(
    ev: &SynthEvent,
    ring_program: Option<Pubkey>,
) -> (InstructionGroup, Option<[u8; 32]>, u8) {
    let spp = pda::shielded_pool_program_id();
    let input_trees = input_trees_of(&ev.inputs);
    let source_tag = if ring_program.is_some() {
        tag::RING_TRANSACT
    } else {
        tag::TRANSACT
    };

    let outputs: Vec<TransactOutput> = ev
        .outputs
        .iter()
        .map(|o| TransactOutput {
            utxo_hash: o.utxo_hash,
            owner_tag: OwnerTag::Inline(o.view_tag),
            data: (!o.payload.is_empty()).then(|| o.payload.clone()),
        })
        .collect();

    let messages: Vec<MessageData> = ev
        .messages
        .iter()
        .map(|m| MessageData {
            view_tag: m.view_tag,
            data: m.payload.clone(),
        })
        .collect();

    let ix_data = TransactIxData {
        expiry_unix_ts: 0,
        private_tx_hash: [0u8; 32],
        circuit: CircuitId::ConfidentialSigner(
            u8::try_from(ev.inputs.len()).expect("inputs fit u8"),
            u8::try_from(outputs.len()).expect("outputs fit u8"),
            0,
        ),
        tx_viewing_pk: ev.tx_viewing_pk,
        salt: ev.salt,
        proof: TransactProof::zeroed(),
        inputs: ev
            .inputs
            .iter()
            .map(|inp| InputUtxo {
                nullifier_hash: inp.nullifier,
                tree_index: tree_index_of(&input_trees, inp.tree.to_bytes()),
            })
            .collect(),
        interface_transfers: Vec::new(),
        data_hash: None,
        ring_data_hash: None,
        outputs,
        messages,
        tree_contexts: vec![
            TreeContext {
                utxo_tree_root_index: 0,
                nullifier_tree_root_index: 0,
            };
            input_trees.len().max(1)
        ],
        attestation: Some(ProofAttestation::zeroed()),
    };

    let mut source_data = vec![source_tag];
    source_data.extend_from_slice(&ix_data.serialize().expect("serialize TransactIxData"));

    let event_input_trees = if input_trees.is_empty() {
        vec![InputTreeSequence {
            tree: ev.output_tree.to_bytes(),
            first_input_queue_seq: 0,
        }]
    } else {
        input_trees
            .iter()
            .map(|tree| InputTreeSequence {
                tree: *tree,
                first_input_queue_seq: ev
                    .inputs
                    .iter()
                    .find(|i| i.tree.to_bytes() == *tree)
                    .expect("input exists for tree")
                    .input_queue_seq,
            })
            .collect()
    };
    let transact_event = TransactEvent {
        input_trees: event_input_trees,
        output_tree: ev.output_tree.to_bytes(),
        first_output_leaf_index: ev.first_output_leaf_index,
    };
    let emit_data = encode_event_instruction(EventKind::Transact, &transact_event);

    match ring_program {
        None => (
            InstructionGroup {
                outer_instruction: Instruction {
                    program_id: spp,
                    accounts: Vec::new(),
                    data: source_data,
                    stack_height: Some(1),
                },
                inner_instructions: vec![Instruction {
                    program_id: spp,
                    accounts: Vec::new(),
                    data: emit_data,
                    stack_height: Some(2),
                }],
            },
            None,
            source_tag,
        ),
        Some(ring_prog) => {
            let (ring_cfg, _) = pda::ring_auth(&ring_prog);
            let accounts = vec![
                Pubkey::new_from_array([0xA0; 32]),
                ev.output_tree,
                spp,
                Pubkey::default(),
                ring_cfg,
            ];
            (
                InstructionGroup {
                    outer_instruction: Instruction {
                        program_id: ring_prog,
                        accounts: vec![spp, ring_cfg],
                        data: vec![tag::RING_TRANSACT],
                        stack_height: Some(1),
                    },
                    inner_instructions: vec![
                        Instruction {
                            program_id: spp,
                            accounts,
                            data: source_data,
                            stack_height: Some(2),
                        },
                        Instruction {
                            program_id: spp,
                            accounts: Vec::new(),
                            data: emit_data,
                            stack_height: Some(3),
                        },
                    ],
                },
                Some(ring_cfg.to_bytes()),
                source_tag,
            )
        }
    }
}

fn build_deposit_ix_group(
    ev: &SynthEvent,
    ring_program: Option<Pubkey>,
) -> (InstructionGroup, Option<[u8; 32]>, u8) {
    let spp = pda::shielded_pool_program_id();
    let source_tag = if ring_program.is_some() {
        tag::RING_DEPOSIT
    } else {
        tag::DEPOSIT
    };
    let general = GeneralEvent {
        inputs: ev
            .inputs
            .iter()
            .map(|i| Input {
                tree: i.tree.to_bytes(),
                input_queue_seq: i.input_queue_seq,
                nullifier: i.nullifier,
            })
            .collect(),
        outputs: ev
            .outputs
            .iter()
            .map(|o| OutputUtxo {
                view_tag: o.view_tag,
                utxo_hash: o.utxo_hash,
                data: o.payload.clone(),
            })
            .collect(),
        messages: ev
            .messages
            .iter()
            .map(|m| MessageData {
                view_tag: m.view_tag,
                data: m.payload.clone(),
            })
            .collect(),
        tx_viewing_pk: ev.tx_viewing_pk,
        salt: ev.salt,
        first_output_leaf_index: ev.first_output_leaf_index,
        output_tree: ev.output_tree.to_bytes(),
        spl_transfers: Vec::new(),
    };
    let emit_data = encode_event_instruction(EventKind::Deposit, &general);

    match ring_program {
        None => (
            InstructionGroup {
                outer_instruction: Instruction {
                    program_id: spp,
                    accounts: Vec::new(),
                    data: vec![source_tag],
                    stack_height: Some(1),
                },
                inner_instructions: vec![Instruction {
                    program_id: spp,
                    accounts: Vec::new(),
                    data: emit_data,
                    stack_height: Some(2),
                }],
            },
            None,
            source_tag,
        ),
        Some(ring_prog) => {
            let (ring_cfg, _) = pda::ring_auth(&ring_prog);
            let accounts = vec![ev.output_tree, Pubkey::new_from_array([0xB0; 32]), ring_cfg];
            (
                InstructionGroup {
                    outer_instruction: Instruction {
                        program_id: ring_prog,
                        accounts: vec![spp, ring_cfg],
                        data: vec![tag::RING_DEPOSIT],
                        stack_height: Some(1),
                    },
                    inner_instructions: vec![
                        Instruction {
                            program_id: spp,
                            accounts,
                            data: vec![source_tag],
                            stack_height: Some(2),
                        },
                        Instruction {
                            program_id: spp,
                            accounts: Vec::new(),
                            data: emit_data,
                            stack_height: Some(3),
                        },
                    ],
                },
                Some(ring_cfg.to_bytes()),
                source_tag,
            )
        }
    }
}

fn build_ring_reg_ix_group(reg: &SynthRingReg) -> (InstructionGroup, RingRegSpecJson) {
    let spp = pda::shielded_pool_program_id();
    let (ring_cfg, _) = pda::ring_auth(&reg.ring_program);
    let mut data = vec![tag::CREATE_RING_CONFIG];
    borsh::to_writer(
        &mut data,
        &CreateRingConfigData {
            program_id: reg.ring_program.to_bytes().into(),
            authority: reg.authority.to_bytes().into(),
        },
    )
    .expect("serialize CreateRingConfigData");
    let group = InstructionGroup {
        outer_instruction: Instruction {
            program_id: spp,
            accounts: vec![
                Pubkey::new_from_array([0xC0; 32]),
                pda::protocol_config(),
                ring_cfg,
                Pubkey::default(),
            ],
            data,
            stack_height: Some(1),
        },
        inner_instructions: Vec::new(),
    };
    let spec = RingRegSpecJson {
        ring_config: hex_bytes(ring_cfg.as_ref()),
        program_id: hex_bytes(reg.ring_program.as_ref()),
        authority: hex_bytes(reg.authority.as_ref()),
    };
    (group, spec)
}

fn build_nullifier_batch_ix_group(
    nb: &SynthNullifierBatch,
) -> (InstructionGroup, NullifierBatchSpecJson) {
    let spp = pda::shielded_pool_program_id();
    let event = NullifierTreeUpdateEvent {
        merkle_tree_pubkey: nb.tree.to_bytes(),
        zkp_batch_size: nb.zkp_batch_size,
        old_next_index: nb.old_next_index,
        start_sequence_number: nb.start_sequence_number,
        first_root_index: nb.first_root_index,
        num_update: nb.num_update,
        first_zkp_batch_index: nb.first_zkp_batch_index,
        new_root: nb.new_root,
    };
    let group = InstructionGroup {
        outer_instruction: Instruction {
            program_id: spp,
            accounts: Vec::new(),
            data: vec![tag::BATCH_UPDATE_NULLIFIER_TREE, 1, 2, 3],
            stack_height: Some(1),
        },
        inner_instructions: vec![Instruction {
            program_id: spp,
            accounts: Vec::new(),
            data: encode_event_instruction(EventKind::NullifierTreeUpdate, &event),
            stack_height: Some(2),
        }],
    };
    let spec = NullifierBatchSpecJson {
        tree: hex_bytes(nb.tree.as_ref()),
        new_root: hex_bytes(&nb.new_root),
        zkp_batch_size: u64::from(nb.zkp_batch_size),
        num_update: nb.num_update,
        old_next_index: nb.old_next_index,
        sequence_number: nb.final_sequence_number(),
    };
    (group, spec)
}

impl SynthBlock {
    /// Materialize both the real Photon `BlockInfo` AND the independent Lean
    /// `SourceBlockJson` from the same synthetic specification.
    pub fn build(&self) -> (BlockInfo, SourceBlockJson) {
        let mut photon_txs = Vec::with_capacity(self.transactions.len());
        let mut trace_txs = Vec::with_capacity(self.transactions.len());

        for tx in &self.transactions {
            let mut groups = Vec::new();
            let mut event_specs = Vec::new();
            let mut reg_specs = Vec::new();
            let mut nb_specs = Vec::new();

            if tx.add_noise_ix {
                groups.push(InstructionGroup {
                    outer_instruction: Instruction {
                        program_id: Pubkey::new_from_array([0xEE; 32]),
                        accounts: vec![Pubkey::new_from_array([0xED; 32])],
                        data: vec![0x42, 0x43],
                        stack_height: Some(1),
                    },
                    inner_instructions: Vec::new(),
                });
            }

            for reg in &tx.ring_regs {
                let (group, spec) = build_ring_reg_ix_group(reg);
                groups.push(group);
                reg_specs.push(spec);
            }

            for nb in &tx.nullifier_batches {
                let (group, spec) = build_nullifier_batch_ix_group(nb);
                groups.push(group);
                nb_specs.push(spec);
            }

            for (ev_idx, ev) in tx.events.iter().enumerate() {
                let (group, ring_cfg, source_tag) = match ev.kind {
                    SynthEventKind::Transact => build_transact_ix_group(ev, None),
                    SynthEventKind::RingTransact { ring_program } => {
                        build_transact_ix_group(ev, Some(ring_program))
                    }
                    SynthEventKind::Deposit => build_deposit_ix_group(ev, None),
                    SynthEventKind::RingDeposit { ring_program } => {
                        build_deposit_ix_group(ev, Some(ring_program))
                    }
                };
                groups.push(group);

                let tx_viewing_pk = ev
                    .tx_viewing_pk
                    .iter()
                    .any(|&b| b != 0)
                    .then(|| hex_bytes(&ev.tx_viewing_pk));
                let salt = ev.salt.iter().any(|&b| b != 0).then(|| hex_bytes(&ev.salt));
                let proofless = matches!(
                    ev.kind,
                    SynthEventKind::Deposit | SynthEventKind::RingDeposit { .. }
                );

                event_specs.push(EventSpecJson {
                    event_index: u16::try_from(ev_idx).expect("event_index fits u16"),
                    ring_config: ring_cfg.map(|rc| hex_bytes(&rc)),
                    source_instruction_tag: source_tag,
                    output_tree: hex_bytes(ev.output_tree.as_ref()),
                    first_output_leaf_index: ev.first_output_leaf_index,
                    tx_viewing_pk,
                    salt,
                    proofless,
                    outputs: ev
                        .outputs
                        .iter()
                        .enumerate()
                        .map(|(i, o)| OutputSpecJson {
                            output_index: u16::try_from(i).expect("output_index fits u16"),
                            output_tree: hex_bytes(ev.output_tree.as_ref()),
                            leaf_index: ev.first_output_leaf_index + u64::try_from(i).expect("u64"),
                            view_tag: hex_bytes(&o.view_tag),
                            utxo_hash: hex_bytes(&o.utxo_hash),
                            payload: hex_bytes(&o.payload),
                        })
                        .collect(),
                    messages: ev
                        .messages
                        .iter()
                        .enumerate()
                        .map(|(i, m)| MessageSpecJson {
                            message_index: u16::try_from(i).expect("message_index fits u16"),
                            view_tag: hex_bytes(&m.view_tag),
                            payload: hex_bytes(&m.payload),
                        })
                        .collect(),
                    nullifiers: ev
                        .inputs
                        .iter()
                        .enumerate()
                        .map(|(i, n)| NullifierSpecJson {
                            input_index: u16::try_from(i).expect("input_index fits u16"),
                            nullifier_tree: hex_bytes(n.tree.as_ref()),
                            input_queue_seq: n.input_queue_seq,
                            nullifier: hex_bytes(&n.nullifier),
                        })
                        .collect(),
                });
            }

            photon_txs.push(TransactionInfo {
                instruction_groups: groups,
                signature: tx.signature,
                error: tx
                    .failed
                    .then(|| "InstructionError(0, Custom(1))".to_string()),
            });
            trace_txs.push(SourceTxJson {
                signature: hex_bytes(tx.signature.as_ref()),
                failed: tx.failed,
                events: event_specs,
                ring_registrations: reg_specs,
                nullifier_batches: nb_specs,
            });
        }

        let mut bh = [0u8; 32];
        bh[24..32].copy_from_slice(&self.slot.to_be_bytes());
        let mut pbh = [0u8; 32];
        pbh[24..32].copy_from_slice(&self.parent_slot.to_be_bytes());

        let block_info = BlockInfo {
            metadata: BlockMetadata {
                slot: self.slot,
                parent_slot: self.parent_slot,
                block_time: self.block_time,
                blockhash: Hash::from(bh),
                parent_blockhash: Hash::from(pbh),
                block_height: self.slot,
            },
            transactions: photon_txs,
        };
        let trace_block = SourceBlockJson {
            slot: self.slot,
            parent_slot: self.parent_slot,
            block_time: self.block_time,
            transactions: trace_txs,
        };
        (block_info, trace_block)
    }
}

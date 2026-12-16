use super::event_site::{find_event_sites, to_rings_instruction_groups};
use super::state_update::{
    RingsMessageUpdate, RingsNullifierUpdate, RingsOutputUpdate, RingsTransactionUpdate,
    StateUpdate,
};
use crate::ingester::{error::IngesterError, typedefs::block_info::TransactionInfo};
use spr_event::tag;
use spr_event_parser::reconstruct_general_event_from_payload;
use spr_interface::pda;

/// Version 4: `transact`/`merge` emit a minimal body and the `GeneralEvent` is
/// rebuilt from it plus the emitting instruction, so `raw_event` holds that
/// minimal body rather than a full `GeneralEvent`.
const RINGS_PARSE_VERSION: i16 = 4;

pub fn parse_rings_events(
    tx: &TransactionInfo,
    slot: u64,
) -> Result<Option<StateUpdate>, IngesterError> {
    let rings_program_id = pda::shielded_pool_program_id();
    let groups = to_rings_instruction_groups(&tx.instruction_groups)?;
    let event_sites = find_event_sites(&groups, rings_program_id, is_general_event_source)?;

    if event_sites.is_empty() {
        return Ok(None);
    }

    let mut state_update = StateUpdate::new();

    for (event_index, event_site) in event_sites.into_iter().enumerate() {
        let event_index_i16 = i16::try_from(event_index).map_err(|_| {
            IngesterError::ParserError(format!("Event index {} does not fit in i16", event_index))
        })?;
        let event = reconstruct_general_event_from_payload(event_site.source, &event_site.payload)
            .map_err(|err| {
                IngesterError::ParserError(format!(
                    "Failed to reconstruct Rings event for {} event {}: {:?}",
                    tx.signature, event_index, err
                ))
            })?;
        let tx_viewing_pk = Some(event.tx_viewing_pk)
            .filter(|key| key.iter().any(|byte| *byte != 0))
            .map(|key| key.to_vec());
        let salt = Some(event.salt)
            .filter(|salt| salt.iter().any(|byte| *byte != 0))
            .map(|salt| salt.to_vec());

        let proofless = matches!(
            event_site.source_instruction_tag,
            tag::DEPOSIT | tag::RING_DEPOSIT
        );

        let outputs = event
            .outputs
            .iter()
            .enumerate()
            .map(|(output_index, output)| {
                let output_index_i16 = i16::try_from(output_index).map_err(|_| {
                    IngesterError::ParserError(format!(
                        "Output index {} does not fit in i16",
                        output_index
                    ))
                })?;
                let output_index_u64 = u64::try_from(output_index).map_err(|_| {
                    IngesterError::ParserError(format!(
                        "Output index {} does not fit in u64",
                        output_index
                    ))
                })?;
                Ok(RingsOutputUpdate {
                    output_index: output_index_i16,
                    output_tree: event.output_tree,
                    leaf_index: event
                        .first_output_leaf_index
                        .checked_add(output_index_u64)
                        .ok_or_else(|| {
                            IngesterError::ParserError(format!(
                                "Output leaf index overflowed for base {} and output index {}",
                                event.first_output_leaf_index, output_index
                            ))
                        })?,
                    view_tag: output.view_tag,
                    utxo_hash: output.utxo_hash,
                    payload: output.data.clone(),
                })
            })
            .collect::<Result<Vec<_>, IngesterError>>()?;

        let messages = event
            .messages
            .iter()
            .enumerate()
            .map(|(message_index, message)| {
                Ok(RingsMessageUpdate {
                    message_index: i16::try_from(message_index).map_err(|_| {
                        IngesterError::ParserError(format!(
                            "Message index {} does not fit in i16",
                            message_index
                        ))
                    })?,
                    view_tag: message.view_tag,
                    payload: message.data.clone(),
                })
            })
            .collect::<Result<Vec<_>, IngesterError>>()?;

        let nullifiers = event
            .inputs
            .iter()
            .enumerate()
            .map(|(input_index, input)| {
                Ok(RingsNullifierUpdate {
                    input_index: i16::try_from(input_index).map_err(|_| {
                        IngesterError::ParserError(format!(
                            "Input index {} does not fit in i16",
                            input_index
                        ))
                    })?,
                    nullifier_tree: input.tree,
                    input_queue_seq: input.input_queue_seq,
                    nullifier: input.nullifier,
                })
            })
            .collect::<Result<Vec<_>, IngesterError>>()?;

        state_update
            .rings_transactions
            .push(RingsTransactionUpdate {
                signature: tx.signature,
                event_index: event_index_i16,
                slot,
                ring_config: event_site.ring_config.map(|key| key.to_bytes()),
                source_instruction_tag: event_site.source_instruction_tag as i16,
                // Accepted events are Rings EMIT_EVENT inner instructions under a
                // Rings source instruction, so these fields are trusted as the
                // program-authored event state rather than re-derived from accounts.
                output_tree: event.output_tree,
                first_output_leaf_index: event.first_output_leaf_index,
                tx_viewing_pk,
                salt,
                proofless,
                encrypted_utxos: None,
                raw_event: Some(event_site.payload),
                parse_version: RINGS_PARSE_VERSION,
                outputs,
                messages,
                nullifiers,
            });
    }

    Ok(Some(state_update))
}

fn is_general_event_source(source_instruction_tag: u8) -> bool {
    // Keep this in sync with shielded-pool processors that call
    // `emit_event` with a GeneralEvent-view kind (Deposit, Transact, Merge).
    // Self-emitting instructions: TRANSACT, RING_TRANSACT,
    // RING_AUTHORITY_TRANSACT (transact core); MERGE_TRANSACT, RING_MERGE_TRANSACT
    // (merge core); DEPOSIT, RING_DEPOSIT (deposit). Missing a tag here silently
    // drops those transactions from the index (they never get a rings_transactions
    // row).
    matches!(
        source_instruction_tag,
        tag::TRANSACT
            | tag::RING_TRANSACT
            | tag::RING_AUTHORITY_TRANSACT
            | tag::MERGE_TRANSACT
            | tag::RING_MERGE_TRANSACT
            | tag::DEPOSIT
            | tag::RING_DEPOSIT
            | tag::PUBLIC_WITHDRAW
    )
}

#[cfg(test)]
mod public_withdraw_tests {
    use super::*;
    use crate::ingester::typedefs::block_info::{Instruction, InstructionGroup, TransactionInfo};
    use solana_pubkey::Pubkey;
    use solana_signature::Signature;
    use spr_event::{encode_event_instruction, EventKind, GeneralEvent, Input, SplTransfer};
    use spr_interface::instruction::{
        NullifierNonInclusionProof, PublicWithdrawAsset, PublicWithdrawInputs,
        PublicWithdrawIxData, PublicWithdrawUtxo, UtxoInclusionProof,
    };
    use spr_interface::state::{NULLIFIER_TREE_HEIGHT, STATE_HEIGHT};

    fn sample_public_withdraw_ix_data() -> Vec<u8> {
        let payload = PublicWithdrawIxData {
            asset: PublicWithdrawAsset::Sol,
            inputs: PublicWithdrawInputs {
                utxo: PublicWithdrawUtxo {
                    amount: 2_000_000,
                    data_hash: [0u8; 32],
                    blinding: [1u8; 32],
                    nullifier_secret: [2u8; 32],
                },
                utxo_inclusion: UtxoInclusionProof {
                    leaf_index: 0,
                    root_index: 0,
                    path: [[0u8; 32]; STATE_HEIGHT],
                },
                nullifier_non_inclusion: NullifierNonInclusionProof {
                    low_value: [0u8; 32],
                    next_value: [0x2f; 32],
                    low_leaf_index: 0,
                    root_index: 0,
                    low_path: [[0u8; 32]; NULLIFIER_TREE_HEIGHT as usize],
                },
            },
        }
        .serialize()
        .unwrap();
        let mut data = Vec::with_capacity(1 + payload.len());
        data.push(tag::PUBLIC_WITHDRAW);
        data.extend_from_slice(&payload);
        data
    }

    #[test]
    fn parses_direct_and_cpi_public_withdraw_events_with_proofless_false() {
        let spp = pda::shielded_pool_program_id();
        let tree = Pubkey::new_unique();
        let nullifier = [0x19u8; 32];
        let event_data = encode_event_instruction(
            EventKind::PublicWithdraw,
            &GeneralEvent {
                inputs: vec![Input {
                    tree: tree.to_bytes(),
                    input_queue_seq: 7,
                    nullifier,
                }],
                outputs: Vec::new(),
                messages: Vec::new(),
                tx_viewing_pk: [0u8; 33],
                salt: [0u8; 16],
                first_output_leaf_index: 0,
                output_tree: tree.to_bytes(),
                spl_transfers: vec![SplTransfer {
                    is_deposit: false,
                    amount: 2_000_000,
                    asset: None,
                }],
            },
        );
        let accounts = vec![
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            tree,
            Pubkey::new_unique(),
            spp,
            Pubkey::default(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        ];

        // 1. Direct outer public_withdraw (stack height 1) -> emit_event at height 2.
        let direct_tx = TransactionInfo {
            signature: Signature::from([1u8; 64]),
            error: None,
            instruction_groups: vec![InstructionGroup {
                outer_instruction: Instruction {
                    program_id: spp,
                    accounts: accounts.clone(),
                    data: sample_public_withdraw_ix_data(),
                    stack_height: Some(1),
                },
                inner_instructions: vec![Instruction {
                    program_id: spp,
                    accounts: vec![],
                    data: event_data.clone(),
                    stack_height: Some(2),
                }],
            }],
        };
        let update = parse_rings_events(&direct_tx, 42)
            .expect("parse direct")
            .expect("state update");
        assert_eq!(update.rings_transactions.len(), 1);
        let row = &update.rings_transactions[0];
        assert!(!row.proofless);
        assert_eq!(row.source_instruction_tag, tag::PUBLIC_WITHDRAW as i16);
        assert!(row.outputs.is_empty());
        assert_eq!(row.nullifiers.len(), 1);
        assert_eq!(row.nullifiers[0].nullifier, nullifier);
        assert_eq!(row.nullifiers[0].input_queue_seq, 7);

        // 2. CPI public_withdraw (outer program height 1 -> SPP height 2 -> emit_event height 3).
        let cpi_tx = TransactionInfo {
            signature: Signature::from([2u8; 64]),
            error: None,
            instruction_groups: vec![InstructionGroup {
                outer_instruction: Instruction {
                    program_id: Pubkey::new_unique(),
                    accounts: accounts.clone(),
                    data: vec![0xAA],
                    stack_height: Some(1),
                },
                inner_instructions: vec![
                    Instruction {
                        program_id: spp,
                        accounts,
                        data: sample_public_withdraw_ix_data(),
                        stack_height: Some(2),
                    },
                    Instruction {
                        program_id: spp,
                        accounts: vec![],
                        data: event_data,
                        stack_height: Some(3),
                    },
                ],
            }],
        };
        let cpi_update = parse_rings_events(&cpi_tx, 43)
            .expect("parse cpi")
            .expect("state update");
        assert_eq!(cpi_update.rings_transactions.len(), 1);
        let cpi_row = &cpi_update.rings_transactions[0];
        assert!(!cpi_row.proofless);
        assert_eq!(cpi_row.source_instruction_tag, tag::PUBLIC_WITHDRAW as i16);
        assert_eq!(cpi_row.nullifiers.len(), 1);
        assert_eq!(cpi_row.nullifiers[0].nullifier, nullifier);
        assert_eq!(cpi_row.nullifiers[0].input_queue_seq, 7);
    }
}

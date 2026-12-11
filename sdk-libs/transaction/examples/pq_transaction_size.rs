//! Offline wire-size comparison. No RPC, prover, or client dependency.

use solana_address::Address;
use solana_hash::Hash;
use solana_keypair::{Keypair, Signer};
use solana_message::{v1, VersionedMessage};
use solana_transaction::versioned::VersionedTransaction;
use spr_event::MessageData;
use spr_instruction::instruction::Transact;
use spr_interface::{
    instruction::{
        CircuitId, InputUtxo, OwnerTag, TransactIxData, TransactOutput, TransactProof, TreeContext,
    },
    pda,
    shape::SPP_SUPPORTED_SHAPES,
    N_PUBLIC_SLOTS,
};
use spr_keypair::{
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemRecoveryKey},
    random_blinding, random_salt, SigningKey, ViewingKey,
};
use spr_transaction::{
    serialization::{
        confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
        ml_kem::{MlKemConfidential, MlKemEncode},
        UtxoSerialization,
    },
    Data, SOL_ASSET_ID,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input_count: u8 = std::env::args()
        .nth(1)
        .map(|count| count.parse())
        .transpose()?
        .unwrap_or(2);
    let max_outputs = SPP_SUPPORTED_SHAPES
        .iter()
        .filter(|shape| shape.n_inputs() == usize::from(input_count))
        .map(|shape| shape.n_outputs())
        .max()
        .ok_or("no confidential proof shape for this input count")?;
    let payer = Keypair::new();
    let tx_viewing_key = ViewingKey::new();
    let salt = random_salt();
    let recovery = MlKemRecoveryKey::new();
    println!("{input_count} real inputs; one tree; payer is the input owner; no public transfers or extra UTXO data.");
    println!("Output 0 is change; every later output has a distinct recipient. Unused circuit outputs are compact padding.");
    println!("Real encryption, fixed-size proof/hash placeholders, signed v1 wire serialization; nothing is sent.");
    println!("PQ includes a 32-byte key identifier, 48-byte recovery wrap and 16-byte UTXO authentication tag per output.");
    println!("The existing transaction viewing-public-key header is retained, independently of PQ recovery.");
    println!("Current byte limit: {}. OVER marks a byte-limit violation; the account count is also checked.", v1::MAX_TRANSACTION_SIZE);
    println!();
    println!("| Outputs | Circuit outputs | Addresses | X25519 bytes | ML-KEM-768 bytes | Extra 768 | ML-KEM-1024 bytes | Extra 1024 |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|");
    let mut measurements = Vec::new();
    for output_count in 1..=max_outputs {
        let circuit_outputs = SPP_SUPPORTED_SHAPES
            .iter()
            .filter(|shape| {
                shape.n_inputs() == usize::from(input_count) && shape.n_outputs() >= output_count
            })
            .map(|shape| shape.n_outputs())
            .min()
            .ok_or("unsupported output count")?;
        let mut encoded_outputs = [Vec::new(), Vec::new(), Vec::new()];
        for slot_index in 0..u32::try_from(output_count)? {
            let plaintext = ConfidentialOutputPlaintext {
                asset_id: SOL_ASSET_ID,
                amount: 1,
                blinding: random_blinding(),
                ring_program_id: None,
                data: Data::default(),
            };
            let recipient = ViewingKey::new();
            let view_tag = if slot_index == 0 {
                payer.pubkey().to_bytes()
            } else {
                SigningKey::new_ed25519().pubkey().confidential_view_tag()?
            };
            let classical = Confidential::encode_plaintext(
                &plaintext,
                view_tag,
                &ConfidentialEncode {
                    recipient_pubkey: recipient.pubkey(),
                    tx: tx_viewing_key.clone(),
                    salt,
                    slot_index,
                },
            )?;
            encoded_outputs
                .first_mut()
                .ok_or("missing classical outputs")?
                .push(classical);
            for (outputs, parameter_set) in encoded_outputs
                .iter_mut()
                .skip(1)
                .zip([MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024])
            {
                let recipient = MlKemKeypair::new(parameter_set);
                outputs.push(MlKemConfidential::encode_plaintext(
                    &plaintext,
                    view_tag,
                    &MlKemEncode {
                        recipient_pubkey: &recipient.pubkey(),
                        recovery_key: &recovery,
                        salt,
                        slot_index,
                    },
                )?);
            }
        }
        let sizes = encoded_outputs
            .into_iter()
            .map(|outputs| {
                wire_size(
                    &payer,
                    input_count,
                    u8::try_from(circuit_outputs)?,
                    outputs,
                    &tx_viewing_key,
                    salt,
                )
            })
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        let [classical, pq768, pq1024]: [(usize, usize); 3] =
            sizes.try_into().map_err(|_| "expected three schemes")?;
        if classical.1 != pq768.1 || classical.1 != pq1024.1 {
            return Err("encryption changed the account count".into());
        }
        println!(
            "| {output_count} | {circuit_outputs} | {} | {} | {} | +{} | {} | +{} |",
            classical.1,
            size_cell(classical.0),
            size_cell(pq768.0),
            pq768.0 - classical.0,
            size_cell(pq1024.0),
            pq1024.0 - classical.0,
        );
        measurements.push((output_count, classical, pq768, pq1024));
    }
    println!();
    for (name, scheme_index) in [("X25519", 0), ("ML-KEM-768", 1), ("ML-KEM-1024", 2)] {
        let fits = measurements
            .iter()
            .filter(|(_, classical, pq768, pq1024)| {
                let (bytes, addresses) = match scheme_index {
                    0 => classical,
                    1 => pq768,
                    _ => pq1024,
                };
                *bytes <= v1::MAX_TRANSACTION_SIZE && *addresses <= usize::from(v1::MAX_ADDRESSES)
            })
            .map(|(outputs, ..)| *outputs)
            .max()
            .unwrap_or(0);
        println!("{name}: {fits} real outputs fit the current limits (among supported shapes).");
    }
    if let Some((outputs, _, pq768, pq1024)) =
        measurements.iter().rev().find(|(_, classical, _, _)| {
            classical.0 <= v1::MAX_TRANSACTION_SIZE && classical.1 <= usize::from(v1::MAX_ADDRESSES)
        })
    {
        println!("To retain the baseline's {outputs} outputs, the minimum byte ceiling is {} for ML-KEM-768 ({:.2}x current), or {} for ML-KEM-1024 ({:.2}x current).",
            pq768.0, pq768.0 as f64 / v1::MAX_TRANSACTION_SIZE as f64,
            pq1024.0, pq1024.0 as f64 / v1::MAX_TRANSACTION_SIZE as f64,
        );
    }
    Ok(())
}

fn size_cell(bytes: usize) -> String {
    format!(
        "{bytes}{}",
        if bytes > v1::MAX_TRANSACTION_SIZE {
            " OVER"
        } else {
            ""
        }
    )
}

fn wire_size(
    payer: &Keypair,
    input_count: u8,
    circuit_outputs: u8,
    outputs: Vec<MessageData>,
    tx_viewing_key: &ViewingKey,
    salt: [u8; 16],
) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let tree = pda::tree(0);
    let instruction = Transact {
        payer: payer.pubkey(),
        input_trees: vec![tree],
        output_tree: tree,
        owner_signers: vec![payer.pubkey()],
        interface_transfer_accounts: vec![],
        data: TransactIxData {
            expiry_unix_ts: 0,
            tx_viewing_pk: *tx_viewing_key.pubkey().as_bytes(),
            salt,
            interface_transfers: vec![],
            data_hash: None,
            ring_data_hash: None,
            outputs: outputs
                .into_iter()
                .enumerate()
                .map(|(index, output)| TransactOutput {
                    utxo_hash: [0; 32],
                    owner_tag: if index == 0 {
                        OwnerTag::Account(0)
                    } else {
                        OwnerTag::Inline(output.view_tag)
                    },
                    data: Some(output.data),
                })
                .collect(),
            messages: vec![],
            private_tx_hash: [0; 32],
            circuit: CircuitId::ConfidentialSigner(
                input_count,
                circuit_outputs,
                N_PUBLIC_SLOTS as u8,
            ),
            proof: TransactProof::zeroed(),
            inputs: (0..input_count)
                .map(|index| InputUtxo {
                    nullifier_hash: [index + 1; 32],
                    tree_index: 0,
                })
                .collect(),
            tree_contexts: vec![TreeContext {
                utxo_tree_root_index: 0,
                nullifier_tree_root_index: 0,
            }],
        },
    }
    .instruction();
    // This local compiler is deliberately offline: the config has the same
    // fields as ComputeBudgetConfig::new(1_400_000), without linking spr-client.
    let message = compile_message(&payer.pubkey(), &instruction)?;
    let address_count = message.account_keys.len();
    let transaction = VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer])?;
    Ok((wincode::serialize(&transaction)?.len(), address_count))
}

fn compile_message(
    payer: &Address,
    instruction: &solana_instruction::Instruction,
) -> Result<v1::Message, solana_message::CompileError> {
    let config = v1::TransactionConfig::empty()
        .with_compute_unit_limit(1_400_000)
        .with_loaded_accounts_data_size_limit(64 * 1024 * 1024);
    v1::Message::try_compile_with_config(
        payer,
        std::slice::from_ref(instruction),
        Hash::default(),
        config,
    )
}

//! Offline transaction size of the paired format: one ML-KEM-768 key exchange
//! per sender-recipient pair, then AES-only outputs. No RPC, prover, or client
//! dependency.

use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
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
    key_exchange::{KeyExchangeMessage, PairedConfidential, PairedEncode},
    serialization::{
        confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
        UtxoSerialization,
    },
    Data, SOL_ASSET_ID,
};

/// Exchange counts with their own column; the last column reports the most
/// that fit.
const EXCHANGE_COLUMNS: usize = 3;

type Error = Box<dyn std::error::Error>;

fn main() -> Result<(), Error> {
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
    let sender_tag = payer.pubkey().to_bytes();
    let tx_viewing_key = ViewingKey::new();
    let salt = random_salt();
    let recovery = MlKemRecoveryKey::new();
    let self_secret = recovery.pair_secret(&sender_tag)?;

    println!("{input_count} real inputs; one tree; payer is the input owner; no public transfers or extra UTXO data.");
    println!("Output 0 is change; every later output has a distinct recipient. Unused circuit outputs are compact padding.");
    println!("Real encryption, fixed-size proof/hash placeholders, signed v1 transaction bytes; nothing is sent.");
    println!("Paired outputs are AES-256-CTR under a pair secret the sender derives per recipient; change uses the sender's own tag and needs no exchange.");
    println!("An exchange is one ML-KEM-768 message in the same transaction, for a recipient the sender has not exchanged with yet.");
    println!(
        "Current byte limit: {}. OVER marks a byte-limit violation.",
        v1::MAX_TRANSACTION_SIZE
    );
    println!();
    print!("| Outputs | X25519 bytes | Paired, no exchange |");
    for exchanges in 1..=EXCHANGE_COLUMNS {
        print!(
            " {exchanges} exchange{} |",
            if exchanges == 1 { "" } else { "s" }
        );
    }
    println!(" Exchanges that fit |");
    println!("|---:|---:|---:|{}---:|", "---:|".repeat(EXCHANGE_COLUMNS));

    let mut exchange_len = 0;
    for output_count in 1..=max_outputs {
        let circuit_outputs = u8::try_from(
            SPP_SUPPORTED_SHAPES
                .iter()
                .filter(|shape| {
                    shape.n_inputs() == usize::from(input_count)
                        && shape.n_outputs() >= output_count
                })
                .map(|shape| shape.n_outputs())
                .min()
                .ok_or("unsupported output count")?,
        )?;
        let mut classical = Vec::new();
        let mut paired = Vec::new();
        let mut exchanges = Vec::new();
        for slot_index in 0..u32::try_from(output_count)? {
            let plaintext = ConfidentialOutputPlaintext {
                asset_id: SOL_ASSET_ID,
                amount: 1,
                blinding: random_blinding(),
                ring_program_id: None,
                data: Data::default(),
            };
            let view_tag = if slot_index == 0 {
                sender_tag
            } else {
                SigningKey::new_ed25519().pubkey().confidential_view_tag()?
            };
            classical.push(Confidential::encode_plaintext(
                &plaintext,
                view_tag,
                &ConfidentialEncode {
                    recipient_pubkey: ViewingKey::new().pubkey(),
                    tx: tx_viewing_key.clone(),
                    salt,
                    slot_index,
                },
            )?);
            let pair_secret = if slot_index == 0 {
                self_secret.clone()
            } else {
                let recipient = MlKemKeypair::new(MlKemParameterSet::MlKem768);
                let (exchange, pair_secret) =
                    KeyExchangeMessage::encode(&recipient.pubkey(), view_tag, &recovery)?;
                exchange_len = exchange.data.len();
                exchanges.push(exchange);
                pair_secret
            };
            paired.push(PairedConfidential::encode_plaintext(
                &plaintext,
                view_tag,
                &PairedEncode {
                    pair_secret: &pair_secret,
                    salt,
                    slot_index,
                },
            )?);
        }

        let transact = |outputs: &[MessageData], messages: &[MessageData], viewing_pk| {
            transact_size(
                &payer,
                input_count,
                circuit_outputs,
                outputs,
                messages,
                viewing_pk,
                salt,
            )
        };
        let classical_size = transact(&classical, &[], *tx_viewing_key.pubkey().as_bytes())?;
        // The paired format leaves the transaction viewing key field zero.
        let paired_sizes = (0..=exchanges.len())
            .map(|count| transact(&paired, exchanges.get(..count).unwrap_or_default(), [0; 33]))
            .collect::<Result<Vec<_>, Error>>()?;
        let fits = paired_sizes
            .iter()
            .rposition(|bytes| *bytes <= v1::MAX_TRANSACTION_SIZE);

        print!("| {output_count} | {} |", size_cell(classical_size));
        for count in 0..=EXCHANGE_COLUMNS {
            match paired_sizes.get(count) {
                Some(bytes) => print!(" {} |", size_cell(*bytes)),
                None => print!(" - |"),
            }
        }
        match fits {
            Some(count) => println!(" {count} of {} |", exchanges.len()),
            None => println!(" none |"),
        }
    }

    println!();
    println!("One exchange message is {exchange_len} bytes of data plus its 32-byte tag and 2-byte length.");
    println!();
    println!("Projected registry path: a transaction holding only key exchanges. The instruction does not exist;");
    println!("the layout assumed here is the sender as signer, one read-only recipient record account per exchange,");
    println!("and per exchange a 32-byte recipient tag and the exchange data.");
    println!();
    println!("| Exchanges | Bytes |");
    println!("|---:|---:|");
    for count in 1..=4 {
        println!(
            "| {count} | {} |",
            size_cell(registry_size(&payer, count, &recovery)?)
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

fn transact_size(
    payer: &Keypair,
    input_count: u8,
    circuit_outputs: u8,
    outputs: &[MessageData],
    messages: &[MessageData],
    tx_viewing_pk: [u8; 33],
    salt: [u8; 16],
) -> Result<usize, Error> {
    let tree = pda::tree(0);
    let instruction = Transact {
        payer: payer.pubkey(),
        input_trees: vec![tree],
        output_tree: tree,
        owner_signers: vec![payer.pubkey()],
        interface_transfer_accounts: vec![],
        data: TransactIxData {
            expiry_unix_ts: 0,
            tx_viewing_pk,
            salt,
            interface_transfers: vec![],
            data_hash: None,
            ring_data_hash: None,
            outputs: outputs
                .iter()
                .enumerate()
                .map(|(index, output)| TransactOutput {
                    utxo_hash: [0; 32],
                    owner_tag: if index == 0 {
                        OwnerTag::Account(0)
                    } else {
                        OwnerTag::Inline(output.view_tag)
                    },
                    data: Some(output.data.clone()),
                })
                .collect(),
            messages: messages.to_vec(),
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
    signed_size(payer, &instruction)
}

fn registry_size(
    payer: &Keypair,
    exchange_count: usize,
    recovery: &MlKemRecoveryKey,
) -> Result<usize, Error> {
    let mut accounts = vec![AccountMeta::new(payer.pubkey(), true)];
    let mut data = vec![0u8];
    for _ in 0..exchange_count {
        let recipient = MlKemKeypair::new(MlKemParameterSet::MlKem768);
        let recipient_tag = SigningKey::new_ed25519().pubkey().confidential_view_tag()?;
        let (exchange, _) =
            KeyExchangeMessage::encode(&recipient.pubkey(), recipient_tag, recovery)?;
        accounts.push(AccountMeta::new_readonly(Address::new_unique(), false));
        data.extend_from_slice(&exchange.view_tag);
        data.extend_from_slice(&u16::try_from(exchange.data.len())?.to_le_bytes());
        data.extend_from_slice(&exchange.data);
    }
    signed_size(
        payer,
        &Instruction {
            program_id: Address::new_unique(),
            accounts,
            data,
        },
    )
}

// This local compiler is deliberately offline: the config has the same fields
// as ComputeBudgetConfig::new(1_400_000), without linking spr-client.
fn signed_size(payer: &Keypair, instruction: &Instruction) -> Result<usize, Error> {
    let config = v1::TransactionConfig::empty()
        .with_compute_unit_limit(1_400_000)
        .with_loaded_accounts_data_size_limit(64 * 1024 * 1024);
    let message = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        std::slice::from_ref(instruction),
        Hash::default(),
        config,
    )?;
    let transaction = VersionedTransaction::try_new(VersionedMessage::V1(message), &[payer])?;
    Ok(wincode::serialize(&transaction)?.len())
}

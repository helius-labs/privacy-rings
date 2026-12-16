//! The wallet's history as the SDK reads and classifies it, in the records
//! the bindings carry.

use std::collections::{BTreeSet, HashMap, HashSet};

use solana_address::Address;
use spr_interface::event::OutputDataEncoding;
use spr_transaction::{
    AssetRegistry, EncryptedScheme, History, HistoryKind, OutputSlot, ShieldedTransaction, SOL_MINT,
};

use crate::{
    error::WalletError,
    types::{ActivityEntry, ActivityKind},
};

/// `None` for SOL, the base58 mint otherwise.
pub(crate) fn mint_name(mint: &Address) -> Option<String> {
    (*mint != SOL_MINT).then(|| mint.to_string())
}

/// `history` newest first: one entry per asset a transaction moved.
pub(crate) fn entries(
    history: &History,
    assets: &AssetRegistry,
) -> Result<Vec<ActivityEntry>, WalletError> {
    let owned: HashSet<_> = history.utxos.iter().map(|utxo| utxo.utxo_hash).collect();
    let mut recipients = HashMap::<_, BTreeSet<_>>::new();
    for transaction in &history.transactions {
        recipients
            .entry(transaction.tx_signature)
            .or_default()
            .extend(self::recipients(transaction, |slot| {
                history.view_tags.contains(&slot.view_tag)
                    || owned.contains(&slot.output_context.hash)
            }));
    }
    history
        .entries()
        .into_iter()
        .map(|entry| {
            let kind = match entry.kind {
                HistoryKind::Deposit => ActivityKind::Deposit,
                HistoryKind::Received => ActivityKind::Received,
                HistoryKind::Sent => ActivityKind::Sent,
                HistoryKind::Withdrawal => ActivityKind::Withdrawal,
                HistoryKind::SelfTransfer => ActivityKind::SelfTransfer,
            };
            let outgoing = matches!(kind, ActivityKind::Sent | ActivityKind::Withdrawal);
            Ok(ActivityEntry {
                kind,
                mint: mint_name(&entry.mint),
                amount: entry.amount,
                signature: entry.tx_signature.to_string(),
                slot: entry.slot,
                recipients: recipients
                    .get(&entry.tx_signature)
                    .filter(|_| outgoing)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect(),
                asset_id: assets.asset_id(&entry.mint)?,
            })
        })
        .collect()
}

/// The private addresses `transaction`'s output tags name, `own` outputs
/// excluded. Ring discovery tags are not recipient Solana addresses.
fn recipients<'a>(
    transaction: &'a ShieldedTransaction,
    own: impl Fn(&OutputSlot) -> bool + 'a,
) -> impl Iterator<Item = String> + 'a {
    let ring = transaction.ring_config.is_some() || transaction.ring_program_id.is_some();
    transaction
        .output_slots
        .iter()
        .filter(move |slot| {
            !ring
                && !own(slot)
                && matches!(slot.output_data(), Some(OutputDataEncoding::Encrypted(blob))
                    if blob.first() == Some(&EncryptedScheme::Confidential.as_byte()))
        })
        .map(|slot| Address::new_from_array(slot.view_tag).to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use solana_signature::Signature;
    use spr_keypair::{ShieldedKeypair, SigningKey};
    use spr_transaction::{Data, Mint, OutputContext, Utxo, WalletUtxo};

    use super::*;

    const TREE: u16 = 1;
    /// The tag the wallet reads its transactions by.
    const WALLET_TAG: [u8; 32] = [0xa5; 32];
    /// Another wallet's tag.
    const OTHER_TAG: [u8; 32] = [0x0b; 32];

    fn keypair(seed: u8) -> ShieldedKeypair {
        ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
    }

    /// A SOL UTXO of `owner` with a consistent commitment and nullifier.
    fn utxo(owner: &ShieldedKeypair, amount: u64, nonce: u8) -> WalletUtxo {
        let mut blinding = [0; 32];
        blinding[31] = nonce;
        let utxo = Utxo {
            owner: owner.signing_pubkey(),
            asset: Mint::SOL,
            amount,
            blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        let nullifier_pubkey = owner.shielded_address().unwrap().nullifier_pubkey;
        let utxo_hash = utxo
            .hash(&nullifier_pubkey, &[0; 32], &[0; 32], TREE)
            .unwrap();
        WalletUtxo {
            nullifier: owner.nullifier(&utxo_hash, &blinding).unwrap(),
            utxo,
            nullifier_pubkey,
            utxo_hash,
            tx_viewing_key: None,
            data_hash: None,
            ring_data_hash: None,
            tree_id: TREE,
            leaf_index: u64::from(nonce),
            latest_tree_id: None,
            slot: u64::from(nonce),
            tx_signature: Signature::from([nonce; 64]),
            slot_index: 0,
        }
    }

    /// Borsh of `OutputDataEncoding::Encrypted` holding a confidential blob,
    /// and of `OutputDataEncoding::Plaintext`.
    fn confidential() -> Vec<u8> {
        vec![1, 2, 0, 0, 0, EncryptedScheme::Confidential.as_byte(), 0]
    }
    fn plaintext() -> Vec<u8> {
        vec![0, 1, 0, 0, 0, 0]
    }

    fn output(utxo: &WalletUtxo, view_tag: [u8; 32], payload: Vec<u8>) -> OutputSlot {
        OutputSlot {
            view_tag,
            output_context: OutputContext {
                hash: utxo.utxo_hash,
                tree_id: utxo.tree_id,
                leaf_index: utxo.leaf_index,
            },
            payload,
        }
    }

    fn transaction(
        signature: u8,
        slot: u64,
        inputs: &[&WalletUtxo],
        output_slots: Vec<OutputSlot>,
    ) -> ShieldedTransaction {
        ShieldedTransaction {
            slot,
            tx_signature: Signature::from([signature; 64]),
            event_index: Some(0),
            tx_viewing_pk: None,
            salt: None,
            output_slots,
            messages: Vec::new(),
            nullifiers: inputs.iter().map(|utxo| utxo.nullifier).collect(),
            proofless: false,
            ring_config: None,
            ring_program_id: None,
        }
    }

    #[test]
    fn entries_name_the_recipients_of_outgoing_transfers_only() {
        let (owner, other) = (keypair(1), keypair(2));

        let deposited = utxo(&owner, 50, 1);
        let deposit = ShieldedTransaction {
            event_index: None,
            proofless: true,
            ..transaction(1, 1, &[], vec![output(&deposited, WALLET_TAG, plaintext())])
        };

        // A payment from another wallet, with that wallet's change.
        let (paid, their_change) = (utxo(&owner, 7, 2), utxo(&other, 3, 3));
        let received = transaction(
            2,
            2,
            &[],
            vec![
                output(&paid, WALLET_TAG, confidential()),
                output(&their_change, OTHER_TAG, confidential()),
            ],
        );

        // A payment to another wallet, with this wallet's change, a dummy
        // output under its own tag and an output that is not confidential.
        let (input, change, payment) = (
            utxo(&owner, 30, 4),
            utxo(&owner, 20, 5),
            utxo(&other, 10, 6),
        );
        let mut sent = transaction(
            3,
            3,
            &[&input],
            vec![
                output(&payment, OTHER_TAG, confidential()),
                output(&change, WALLET_TAG, confidential()),
                output(&utxo(&other, 0, 7), [0x0c; 32], plaintext()),
            ],
        );
        sent.output_slots.push(OutputSlot {
            view_tag: WALLET_TAG,
            output_context: OutputContext {
                hash: [0xd0; 32],
                tree_id: TREE,
                leaf_index: 9,
            },
            payload: confidential(),
        });

        let history = History {
            transactions: vec![deposit, received, sent],
            utxos: vec![deposited, paid, input, change],
            view_tags: BTreeSet::from([WALLET_TAG]),
            ..History::default()
        };
        let entries = entries(&history, &AssetRegistry::default()).unwrap();

        let seen: Vec<_> = entries
            .iter()
            .map(|entry| {
                (
                    entry.kind,
                    entry.amount,
                    entry.slot,
                    entry.recipients.clone(),
                )
            })
            .collect();
        let other_address = Address::new_from_array(OTHER_TAG).to_string();
        assert_eq!(
            seen,
            [
                (ActivityKind::Sent, 10, 3, vec![other_address]),
                (ActivityKind::Received, 7, 2, vec![]),
                (ActivityKind::Deposit, 50, 1, vec![]),
            ]
        );
        for entry in &entries {
            assert_eq!((entry.mint.as_deref(), entry.asset_id), (None, 1));
        }
        assert_eq!(entries[0].signature, Signature::from([3; 64]).to_string());
    }
}

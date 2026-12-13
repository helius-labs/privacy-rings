use std::collections::HashSet;

use solana_pubkey::Pubkey;
use spr_transaction::Mint;

use super::*;
use crate::wallet::tests::note;

#[test]
fn descriptions_keep_tree_and_mint_and_exclude_unavailable_notes() {
    let mut data = note(30, 3, 1);
    data.data_hash = Some([1; 32]);
    let mut token = note(40, 4, 1);
    token.utxo.asset = Mint::new(Pubkey::new_unique(), 7);
    let mut ring = note(50, 5, 0);
    ring.ring_data_hash = Some([1; 32]);
    let notes = vec![
        note(10, 1, 0),
        note(20, 2, 1),
        data,
        token.clone(),
        ring,
        note(0, 6, 0),
    ];
    let listed = describe_notes(notes.iter(), &HashSet::from([[2; 32]]));
    assert_eq!(
        listed
            .iter()
            .map(|note| (note.amount, note.tree_id, note.mergeable))
            .collect::<Vec<_>>(),
        [(10, 0, true), (30, 1, false), (40, 1, true)]
    );
    assert_eq!(listed[0].mint, None);
    assert_eq!(listed[2].mint, Some(token.utxo.asset.asset.to_string()));
    assert_eq!(listed[0].id, hex::encode([1; 32]));
    let mut reordered = notes;
    reordered.reverse();
    // Indexer order and metadata are not note identity.
    for note in &mut reordered {
        note.slot += 1;
        note.leaf_index += 1;
    }
    let mut again = describe_notes(reordered.iter(), &HashSet::from([[2; 32]]));
    again.reverse();
    assert_eq!(again, listed);
}

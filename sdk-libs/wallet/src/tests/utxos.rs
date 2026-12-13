use std::collections::HashSet;

use solana_pubkey::Pubkey;
use spr_transaction::Mint;

use super::utxo;
use crate::utxos::describe_utxos;

#[test]
fn descriptions_keep_tree_and_mint_and_exclude_unavailable_utxos() {
    let mut data = utxo(30, 3, 1);
    data.data_hash = Some([1; 32]);
    let mut token = utxo(40, 4, 1);
    token.utxo.asset = Mint::new(Pubkey::new_unique(), 7);
    let mut ring = utxo(50, 5, 0);
    ring.ring_data_hash = Some([1; 32]);
    let utxos = vec![
        utxo(10, 1, 0),
        utxo(20, 2, 1),
        data,
        token.clone(),
        ring,
        utxo(0, 6, 0),
    ];
    let listed = describe_utxos(utxos.iter(), &HashSet::from([[2; 32]]));
    assert_eq!(
        listed
            .iter()
            .map(|utxo| (utxo.amount, utxo.tree_id, utxo.mergeable))
            .collect::<Vec<_>>(),
        [(10, 0, true), (30, 1, false), (40, 1, true)]
    );
    assert_eq!(listed[0].mint, None);
    assert_eq!(listed[2].mint, Some(token.utxo.asset.asset.to_string()));
    assert_eq!(listed[0].id, hex::encode([1; 32]));
    let mut reordered = utxos;
    reordered.reverse();
    // Indexer order and metadata are not UTXO identity.
    for utxo in &mut reordered {
        utxo.slot += 1;
        utxo.leaf_index += 1;
    }
    let mut again = describe_utxos(reordered.iter(), &HashSet::from([[2; 32]]));
    again.reverse();
    assert_eq!(again, listed);
}

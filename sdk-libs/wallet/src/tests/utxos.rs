use spr_transaction::Mint;

use super::{lookup::fixture::*, *};
use crate::utxos::{describe_utxos, SpendableUtxo};

#[test]
fn listed_utxos_are_what_a_read_finds_less_what_prepared_spends_hold() {
    let (sender, signer) = (Keypair::new(), Keypair::new());
    let fixture = Fixture::spend(&sender, &identity(&signer), 20, 0, &[Mint::SOL]);
    let published: Vec<_> = fixture.events[0]
        .output_slots
        .iter()
        .map(|slot| hex::encode(slot.output_context.hash))
        .collect();
    let wallet = fixture.scanned(&signer);
    let [received] = &wallet.spendable_utxos().unwrap()[..] else {
        panic!("not one UTXO");
    };
    assert!(published.contains(&received.id));
    let expected = SpendableUtxo {
        id: received.id.clone(),
        mint: None,
        amount: 20,
        tree_id: 0,
        mergeable: true,
    };
    assert_eq!(*received, expected);

    let read = wallet.spendable().unwrap();
    let held = read.utxos().map(|utxo| utxo.nullifier).collect();
    wallet.reserve_until(unsigned(&signer), held, 5).unwrap();
    assert_eq!(wallet.spendable_utxos(), Ok(vec![]));
}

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

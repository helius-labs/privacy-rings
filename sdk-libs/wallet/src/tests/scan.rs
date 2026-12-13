use spr_transaction::{AssetRegistry, Mint};

use super::{lookup::fixture::*, *};

/// The pool's registrations are final, so kept ones that disagree with
/// them are wrong: the read fails, and the next one lists them afresh.
#[test]
fn a_read_that_disagrees_with_the_kept_asset_registry_forgets_it() {
    let (sender, signer) = (Keypair::new(), Keypair::new());
    let tokens = [7, 8].map(|asset_id| Mint::new(Pubkey::new_unique(), asset_id));
    let fixture = Fixture::spend(&sender, &identity(&signer), 20, 0, &tokens);
    // Kept: the first token under another id, or its id for another mint.
    for (asset_id, mint, failure) in [
        (5, tokens[0].asset, "asset registry account"),
        (7, Pubkey::new_unique(), "duplicate asset id: 7"),
    ] {
        let wallet = fixture.clone().scanned(&signer);
        let mut kept = AssetRegistry::default();
        kept.insert(asset_id, mint).unwrap();
        wallet.assets().remember_registry(kept);
        let refused = wallet.balances().unwrap_err();
        assert!(
            matches!(&refused, WalletError::Client { message } if message.contains(failure)),
            "{refused:?}"
        );
        let mut held: Vec<_> = wallet
            .balances()
            .unwrap()
            .into_iter()
            .map(|balance| (balance.mint, balance.amount))
            .collect();
        held.sort();
        let mut paid = tokens.map(|token| (Some(token.asset.to_string()), 20));
        paid.sort();
        assert_eq!(held, paid);
    }
}

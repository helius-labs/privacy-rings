use std::{cell::Cell, collections::HashMap};

use solana_account::Account;
use solana_pubkey::Pubkey;
use spr_client::{ClientError, Rpc};
use spr_interface::{pda, state::SplAssetRegistry};
use spr_transaction::{AssetRegistry, SOL_MINT};

use crate::{
    asset::{Assets, MintConfig},
    error::WalletError,
};

/// The accounts it holds; counts the reads.
#[derive(Default)]
struct Accounts {
    accounts: HashMap<Pubkey, Account>,
    reads: Cell<usize>,
}

impl Accounts {
    fn with(mut self, address: Pubkey, owner: Pubkey, data: Vec<u8>) -> Self {
        self.accounts.insert(address, account(owner, data));
        self
    }
}

impl Rpc for Accounts {
    fn get_account(&self, address: Pubkey) -> Result<Option<Account>, ClientError> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.accounts.get(&address).cloned())
    }
}

fn account(owner: Pubkey, data: Vec<u8>) -> Account {
    Account {
        lamports: 1,
        data,
        owner,
        executable: false,
        rent_epoch: 0,
    }
}

const MINT: Pubkey = Pubkey::new_from_array([7; 32]);

fn registered(asset_id: u64) -> Accounts {
    Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        pda::shielded_pool_program_id(),
        SplAssetRegistry::account_bytes(MINT, asset_id).to_vec(),
    )
}

fn configured(token_program: Pubkey) -> Assets {
    Assets::new(Some(vec![MintConfig {
        mint: MINT.to_string(),
        token_program: token_program.to_string(),
    }]))
    .unwrap()
}

#[test]
fn resolves_a_configured_mint_with_one_read() {
    let mut assets = configured(pda::spl_token_2022_program_id());
    let rpc = registered(2);
    let mint = MINT.to_string();
    let asset = assets.resolve(&rpc, Some(&mint)).unwrap();
    assert_eq!(asset.token_program, Some(pda::spl_token_2022_program_id()));
    assert_eq!(assets.resolve(&rpc, Some(&mint)).unwrap(), asset);
    assert_eq!(assets.registry(&rpc).unwrap().asset_id(&MINT).unwrap(), 2);
    assert_eq!(rpc.reads.get(), 1, "only the asset id is read, once");
    assert_eq!(assets.resolve(&rpc, None).unwrap().mint, SOL_MINT);
}

#[test]
fn refuses_a_mint_it_was_not_given() {
    let mut assets = configured(pda::spl_token_program_id());
    let rpc = Accounts::default();
    let other = Pubkey::new_from_array([8; 32]).to_string();
    assert_eq!(
        assets.resolve(&rpc, Some(&other)).unwrap_err(),
        WalletError::MintNotConfigured { mint: other }
    );
    assert_eq!(
        assets.resolve(&rpc, Some("not-a-mint")).unwrap_err(),
        WalletError::InvalidMint {
            mint: "not-a-mint".into()
        }
    );
    assert_eq!(rpc.reads.get(), 0);
    let system = Pubkey::new_from_array([9; 32]).to_string();
    let config = || MintConfig {
        mint: MINT.to_string(),
        token_program: system.clone(),
    };
    assert_eq!(
        Assets::new(Some(vec![config()])).err(),
        Some(WalletError::InvalidTokenProgram {
            mint: MINT.to_string(),
            token_program: system.clone(),
        })
    );
}

/// A configured mint without a usable registry entry has no UTXOs: the
/// registry leaves it out instead of failing, and asks again next time.
/// A deposit learns whether it must register the mint first.
#[test]
fn leaves_out_a_mint_the_pool_has_not_registered() {
    let mint = MINT.to_string();
    let lamports_only = Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        Pubkey::default(),
        Vec::new(),
    );
    let invalid = Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        pda::shielded_pool_program_id(),
        vec![1, 2, 3],
    );
    for (rpc, registers) in [
        (Accounts::default(), Some(false)),
        (lamports_only, Some(false)),
        (invalid, None),
    ] {
        let mut assets = configured(pda::spl_token_program_id());
        assert!(assets.registry(&rpc).unwrap().asset_id(&MINT).is_err());
        assets.registry(&rpc).unwrap();
        assert_eq!(rpc.reads.get(), 2, "asked again on the next read");
        let deposit = assets.resolve_for_deposit(&rpc, Some(&mint));
        match registers {
            Some(registered) => assert_eq!(deposit.unwrap().1, registered),
            None => assert_eq!(
                deposit.unwrap_err(),
                WalletError::AssetNotSupported { mint: mint.clone() }
            ),
        }
    }
    let mut assets = configured(pda::spl_token_program_id());
    let rpc = registered(2);
    assert!(assets.resolve_for_deposit(&rpc, Some(&mint)).unwrap().1);
    assert_eq!(assets.registry(&rpc).unwrap().asset_id(&MINT).unwrap(), 2);
    assert_eq!(rpc.reads.get(), 1);
    let (sol, registered) = assets.resolve_for_deposit(&rpc, None).unwrap();
    assert!(sol.token_program.is_none() && registered);
}

#[test]
fn refuses_mints_the_pool_has_not_registered() {
    let mint = MINT.to_string();
    let resolve = |rpc: &Accounts| {
        configured(pda::spl_token_program_id())
            .resolve(rpc, Some(&mint))
            .unwrap_err()
    };
    let unsupported = WalletError::AssetNotSupported { mint: mint.clone() };
    assert_eq!(resolve(&Accounts::default()), unsupported);
    let forged = registered(2).with(
        pda::spl_asset_registry(&MINT),
        Pubkey::new_from_array([9; 32]),
        SplAssetRegistry::account_bytes(MINT, 2).to_vec(),
    );
    assert_eq!(resolve(&forged), unsupported);
    let invalid = Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        pda::shielded_pool_program_id(),
        vec![1, 2, 3],
    );
    assert_eq!(resolve(&invalid), unsupported);
}

#[test]
fn discovers_a_mint_a_call_names() {
    let mut assets = Assets::new(None).unwrap();
    assert!(assets.discovers());
    let rpc = registered(2).with(MINT, pda::spl_token_2022_program_id(), Vec::new());
    let mint = MINT.to_string();
    let asset = assets.resolve(&rpc, Some(&mint)).unwrap();
    assert_eq!(asset.token_program, Some(pda::spl_token_2022_program_id()));
    assert_eq!(assets.resolve(&rpc, Some(&mint)).unwrap(), asset);
    assert_eq!(assets.registry(&rpc).unwrap().asset_id(&MINT).unwrap(), 2);
    assert_eq!(
        rpc.reads.get(),
        2,
        "the token program and the asset id, once"
    );

    let unsupported = WalletError::AssetNotSupported { mint: mint.clone() };
    let discover = |rpc: &Accounts| Assets::new(None).unwrap().resolve(rpc, Some(&mint));
    assert_eq!(discover(&Accounts::default()), Err(unsupported.clone()));
    let not_a_token = registered(2).with(MINT, Pubkey::new_from_array([9; 32]), Vec::new());
    assert_eq!(discover(&not_a_token), Err(unsupported));
    let unregistered = Accounts::default().with(MINT, pda::spl_token_program_id(), Vec::new());
    let (asset, registered) = Assets::new(None)
        .unwrap()
        .resolve_for_deposit(&unregistered, Some(&mint))
        .unwrap();
    assert_eq!(asset.token_program, Some(pda::spl_token_program_id()));
    assert!(!registered, "its first deposit registers it");
    assert!(!configured(pda::spl_token_program_id()).discovers());
}

#[test]
fn a_discovered_registry_keeps_token_program_lookup_lazy() {
    let mut assets = Assets::new(None).unwrap();
    assets.remember_registry(AssetRegistry::new([(2, MINT)]).unwrap());
    // There is no registry account in this RPC: the scan already read it.
    let rpc = Accounts::default().with(MINT, pda::spl_token_2022_program_id(), Vec::new());
    let asset = assets.resolve(&rpc, Some(&MINT.to_string())).unwrap();
    assert_eq!(asset.token_program, Some(pda::spl_token_2022_program_id()));
    assert_eq!(assets.registry(&rpc).unwrap().asset_id(&MINT).unwrap(), 2);
    assert_eq!(rpc.reads.get(), 1, "only the mint's token program is read");
}

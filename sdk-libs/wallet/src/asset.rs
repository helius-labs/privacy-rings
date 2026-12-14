use std::collections::HashMap;

use solana_pubkey::Pubkey;
use spr_client::{fetch_asset_id, BlockingIndexer, BlockingRpc, ClientError, Rpc, UtxoScanResult};
use spr_interface::pda;
use spr_transaction::{AssetRegistry, TransactionError, SOL_MINT};

use crate::{error::WalletError, wallet::Wallet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Asset {
    pub mint: Pubkey,
    pub token_program: Option<Pubkey>,
}

#[derive(Default)]
pub(crate) struct AssetCache {
    pub registry: AssetRegistry,
    pub token_programs: HashMap<Pubkey, Pubkey>,
}

impl AssetCache {
    /// Retain registry mappings learned by a scan, resetting on conflict so the
    /// next scan refreshes from chain.
    pub(crate) fn learn(&mut self, scan: &Result<UtxoScanResult, ClientError>) {
        match scan {
            Ok(scan) => self.registry = scan.asset_registry.clone(),
            Err(
                ClientError::InvalidSplAssetRegistry { .. }
                | ClientError::Transaction(
                    TransactionError::DuplicateAssetId(_) | TransactionError::DuplicateMint(_),
                ),
            ) => self.registry = AssetRegistry::default(),
            Err(_) => {}
        }
    }
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    pub(crate) fn resolve_asset(&self, mint: Option<Pubkey>) -> Result<Asset, WalletError> {
        let (asset, registered) = self.resolve_for_deposit(mint)?;
        if !registered {
            return Err(WalletError::AssetNotSupported { mint: asset.mint });
        }
        Ok(asset)
    }

    pub(crate) fn resolve_for_deposit(
        &self,
        mint: Option<Pubkey>,
    ) -> Result<(Asset, bool), WalletError> {
        let mint = mint.unwrap_or(SOL_MINT);
        if mint == SOL_MINT {
            return Ok((
                Asset {
                    mint: SOL_MINT,
                    token_program: None,
                },
                true,
            ));
        }
        let token_program = self.token_program_for(mint)?;
        let registered = self.is_mint_registered(mint)?;
        Ok((
            Asset {
                mint,
                token_program: Some(token_program),
            },
            registered,
        ))
    }

    fn token_program_for(&self, mint: Pubkey) -> Result<Pubkey, WalletError> {
        if let Some(&program) = self.state().assets.token_programs.get(&mint) {
            return Ok(program);
        }
        let program = self
            .client
            .get_account(mint)?
            .map(|account| account.owner)
            .filter(|p| *p == pda::spl_token_program_id() || *p == pda::spl_token_2022_program_id())
            .ok_or(WalletError::AssetNotSupported { mint })?;
        self.state().assets.token_programs.insert(mint, program);
        Ok(program)
    }

    fn is_mint_registered(&self, mint: Pubkey) -> Result<bool, WalletError> {
        if self.state().assets.registry.asset_id(&mint).is_ok() {
            return Ok(true);
        }
        let asset_id = match fetch_asset_id(&self.client, mint) {
            Ok(asset_id) => asset_id,
            Err(ClientError::SplAssetNotRegistered { .. }) => return Ok(false),
            Err(ClientError::InvalidSplAssetRegistry { .. }) => {
                return Err(WalletError::AssetNotSupported { mint });
            }
            Err(failure) => return Err(failure.into()),
        };
        let mut state = self.state();
        if state.assets.registry.asset_id(&mint).is_err() {
            state.assets.registry.insert(asset_id, mint)?;
        }
        Ok(true)
    }
}

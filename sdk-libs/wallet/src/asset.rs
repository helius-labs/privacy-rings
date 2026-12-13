//! SOL and the SPL Token / Token-2022 mints the wallet holds, each with its
//! token program. The application lists the mints, or the wallet discovers
//! the ones the shielded pool registered as it meets them. Of a mint the
//! wallet reads only the asset id the pool registered for it and, when it
//! discovers the mint, the token program that owns it.

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Mutex, MutexGuard},
};

use solana_pubkey::Pubkey;
use spr_client::{fetch_asset_id, ClientError, Rpc, UtxoScanResult};
use spr_interface::pda;
use spr_transaction::{AssetRegistry, TransactionError, SOL_MINT};

use crate::{error::WalletError, wallet::lock};

/// An SPL mint the wallet holds, and the token program that owns it: SPL
/// Token or Token-2022. Both base58.
pub struct MintConfig {
    pub mint: String,
    pub token_program: String,
}

/// An asset the wallet can hold. `token_program` is `None` for SOL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Asset {
    pub mint: Pubkey,
    pub token_program: Option<Pubkey>,
}

impl Asset {
    /// `owner`'s associated token account; `None` for SOL.
    pub fn token_account(&self, owner: &Pubkey) -> Option<Pubkey> {
        self.token_program
            .map(|program| pda::associated_token_address_with_program(owner, &self.mint, &program))
    }
}

/// The mints the wallet may use, with their token programs, and the asset ids
/// read for them so far. Calls share it; it is not locked across a request.
pub(crate) struct Assets {
    /// Whether a mint outside the known ones is looked up rather than
    /// refused.
    discover: bool,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    /// The configured mints, or the ones discovered so far.
    token_programs: HashMap<Pubkey, Pubkey>,
    registry: AssetRegistry,
}

impl Assets {
    /// The listed mints only, or, for `None`, every mint the pool registered.
    pub fn new(mints: Option<Vec<MintConfig>>) -> Result<Self, WalletError> {
        let discover = mints.is_none();
        let token_programs = mints
            .unwrap_or_default()
            .into_iter()
            .map(|config| {
                let mint = parse_mint(&config.mint)?;
                let token_program = Pubkey::from_str(&config.token_program)
                    .ok()
                    .filter(is_token_program)
                    .ok_or(WalletError::InvalidTokenProgram {
                        mint: config.mint,
                        token_program: config.token_program,
                    })?;
                Ok((mint, token_program))
            })
            .collect::<Result<_, WalletError>>()?;
        Ok(Self {
            discover,
            known: Mutex::new(Known {
                token_programs,
                registry: AssetRegistry::default(),
            }),
        })
    }

    pub fn discovers(&self) -> bool {
        self.discover
    }

    /// SOL for `None`, otherwise a known mint, its asset id read the first
    /// time it is used. A mint the pool has not registered fails with
    /// [`WalletError::AssetNotSupported`].
    pub fn resolve(&self, rpc: &impl Rpc, mint: Option<&str>) -> Result<Asset, WalletError> {
        let asset = self.asset(rpc, mint)?;
        if asset.token_program.is_some() && !self.registered(rpc, asset.mint)? {
            return Err(WalletError::AssetNotSupported {
                mint: asset.mint.to_string(),
            });
        }
        Ok(asset)
    }

    /// SOL for `None`, otherwise a known mint, with whether the pool has
    /// registered it: a deposit of a mint it has not registered creates the
    /// mint's registry entry and vault first.
    pub fn resolve_for_deposit(
        &self,
        rpc: &impl Rpc,
        mint: Option<&str>,
    ) -> Result<(Asset, bool), WalletError> {
        let asset = self.asset(rpc, mint)?;
        let registered = asset.token_program.is_none() || self.registered(rpc, asset.mint)?;
        Ok((asset, registered))
    }

    /// SOL for `None`, otherwise a mint and its token program. A known mint
    /// takes no request. A wallet that discovers reads an unknown mint's
    /// token program once: the program that owns the mint account, which
    /// must be SPL Token or Token-2022.
    pub fn asset(&self, rpc: &impl Rpc, mint: Option<&str>) -> Result<Asset, WalletError> {
        let Some(name) = mint else {
            return Ok(Asset {
                mint: SOL_MINT,
                token_program: None,
            });
        };
        let mint = parse_mint(name)?;
        let known = self.known().token_programs.get(&mint).copied();
        let token_program = match known {
            Some(program) => program,
            None if self.discover => {
                let program = rpc
                    .get_account(mint)?
                    .map(|account| account.owner)
                    .filter(is_token_program)
                    .ok_or_else(|| WalletError::AssetNotSupported { mint: name.into() })?;
                self.known().token_programs.insert(mint, program);
                program
            }
            None => return Err(WalletError::MintNotConfigured { mint: name.into() }),
        };
        Ok(Asset {
            mint,
            token_program: Some(token_program),
        })
    }

    /// SOL and the known mints the pool has registered, each asset id read
    /// once. A mint without a usable registry entry has no UTXOs, so it is
    /// left out rather than failing the read, and asked again next time,
    /// since a deposit may register it.
    pub fn registry(&self, rpc: &impl Rpc) -> Result<AssetRegistry, WalletError> {
        let mints: Vec<Pubkey> = self.known().token_programs.keys().copied().collect();
        for mint in mints {
            match self.registered(rpc, mint) {
                Ok(_) | Err(WalletError::AssetNotSupported { .. }) => {}
                Err(failure) => return Err(failure),
            }
        }
        Ok(self.known().registry.clone())
    }

    /// Keep what a discovering read says of the pool's registrations: its
    /// registry, or none when the kept one disagrees with the pool, so that
    /// the next read lists them afresh.
    pub fn learn(&self, scan: &Result<UtxoScanResult, ClientError>) {
        if !self.discover {
            return;
        }
        match scan {
            Ok(scan) => self.remember_registry(scan.asset_registry.clone()),
            Err(
                ClientError::InvalidSplAssetRegistry { .. }
                | ClientError::Transaction(
                    TransactionError::DuplicateAssetId(_) | TransactionError::DuplicateMint(_),
                ),
            ) => self.remember_registry(AssetRegistry::default()),
            Err(_) => {}
        }
    }

    /// Keep the validated mappings returned by the SDK's successful scan.
    /// Token programs remain lazy: `asset` reads one when a call names a mint.
    pub fn remember_registry(&self, registry: AssetRegistry) {
        self.known().registry = registry;
    }

    /// Whether the pool has registered `mint`, reading its asset id the
    /// first time. `false` when there is no registry entry, including an
    /// account at the registry address that only holds lamports, which the
    /// pool's create path accepts. An entry the pool owns but that does not
    /// decode as this mint's fails with [`WalletError::AssetNotSupported`].
    fn registered(&self, rpc: &impl Rpc, mint: Pubkey) -> Result<bool, WalletError> {
        if self.known().registry.asset_id(&mint).is_ok() {
            return Ok(true);
        }
        let asset_id = match fetch_asset_id(rpc, mint) {
            Ok(asset_id) => asset_id,
            Err(ClientError::SplAssetNotRegistered { .. }) => return Ok(false),
            Err(ClientError::InvalidSplAssetRegistry { .. }) => {
                return Err(WalletError::AssetNotSupported {
                    mint: mint.to_string(),
                })
            }
            Err(failure) => return Err(failure.into()),
        };
        // Another call may have read it meanwhile.
        let mut known = self.known();
        if known.registry.asset_id(&mint).is_err() {
            known.registry.insert(asset_id, mint)?;
        }
        Ok(true)
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        lock(&self.known)
    }
}

/// `None` for SOL, the base58 mint otherwise: how the wallet names assets.
pub(crate) fn mint_name(mint: &Pubkey) -> Option<String> {
    (*mint != SOL_MINT).then(|| mint.to_string())
}

fn is_token_program(program: &Pubkey) -> bool {
    *program == pda::spl_token_program_id() || *program == pda::spl_token_2022_program_id()
}

pub(crate) fn parse_pubkey(value: &str) -> Result<Pubkey, WalletError> {
    Pubkey::from_str(value).map_err(|_| WalletError::InvalidPubkey {
        value: value.to_string(),
    })
}

fn parse_mint(mint: &str) -> Result<Pubkey, WalletError> {
    Pubkey::from_str(mint).map_err(|_| WalletError::InvalidMint { mint: mint.into() })
}

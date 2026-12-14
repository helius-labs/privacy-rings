//! The wallet's record in the user registry: its published shielded address
//! and whether its UTXOs may be merged.

use solana_pubkey::Pubkey;
use spr_client::{
    check_merge_record,
    user_registry::{
        fetch_user_record_optional_checked, resolved_address_from_record,
        set_merge_encryption_instruction,
    },
    ClientError, Rpc,
};
use spr_keypair::ShieldedAddress;
use spr_user_registry_interface::{
    instruction::{register, RegisterData},
    user_record_pda, MergeEncryptionScheme,
};

#[cfg(doc)]
use crate::wallet::WalletConfig;
use crate::{
    error::{invalid, WalletError},
    operation::Operation,
    prepared::{message, PreparedTransaction},
    wallet::Wallet,
};

/// Whether the user registry publishes this wallet's shielded address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationStatus {
    /// No record: others cannot pay this account privately yet.
    NotRegistered,
    /// The record holds this wallet's keys.
    Registered,
    /// The record holds other keys: registered by another client, rotated, or
    /// derived by a signer whose signatures differ between calls. Payments to
    /// this account go to those keys, not to this wallet.
    Conflict,
}

impl Wallet {
    /// Whether the user registry publishes this wallet's shielded address.
    /// Others can only send to a registered wallet.
    pub fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        let record = fetch_user_record_optional_checked(&self.client, self.owner)?;
        let published = record.map(|record| {
            resolved_address_from_record(self.owner, &record).map(|resolved| resolved.address)
        });
        Ok(registration_status_of(published, &self.keys.address))
    }

    /// `None` when the registry already holds this wallet's address. Fails
    /// with [`WalletError::RegistrationConflict`] when it holds other keys:
    /// this wallet never replaces them.
    ///
    /// With `enable_merging` the registration also turns merging on, in the
    /// same message. An existing registration is left as it is;
    /// [`Self::prepare_merging`] changes it.
    ///
    /// `fee_payer` pays the network fee and the record's rent, this account
    /// when `None`; another fee payer signs first, before this account.
    /// `priority_fee_lamports` overrides
    /// [`WalletConfig::priority_fee_lamports`], as on every prepared
    /// transaction.
    pub fn prepare_registration(
        &self,
        enable_merging: bool,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        let payer = self.fee_payer(fee_payer)?;
        match self.registration_status()? {
            RegistrationStatus::NotRegistered => {}
            RegistrationStatus::Registered => return Ok(None),
            RegistrationStatus::Conflict => {
                return Err(WalletError::RegistrationConflict {
                    owner: self.owner.to_string(),
                })
            }
        }
        let mut instructions = vec![register(
            user_record_pda(&self.owner).0,
            self.owner,
            payer,
            RegisterData {
                nullifier_pubkey: self.keys.address.nullifier_pubkey,
                viewing_pubkey: *self.keys.address.viewing_pubkey.as_bytes(),
            },
        )];
        if enable_merging {
            instructions.push(set_merge_encryption_instruction(
                self.owner,
                MergeEncryptionScheme::PoseidonCtrV1,
            ));
        }
        let message = self
            .settings
            .with_priority_fee(message(&payer, &instructions)?, priority_fee_lamports)?;
        self.pending(Operation::Registration, message).map(Some)
    }

    /// Whether this account's user record lets merges of its UTXOs run.
    /// `false` before registration.
    pub fn merging_enabled(&self) -> Result<bool, WalletError> {
        Ok(self
            .merge_scheme()?
            .is_some_and(|scheme| scheme != MergeEncryptionScheme::Disabled))
    }

    /// The merge scheme of this account's user record, `None` without one.
    fn merge_scheme(&self) -> Result<Option<MergeEncryptionScheme>, WalletError> {
        Ok(
            fetch_user_record_optional_checked(&self.client, self.owner)?
                .map(|record| record.merge_encryption),
        )
    }

    /// Turn merges of this account's UTXOs on or off; this account signs.
    /// `None` when the record already says so, or there is none to turn off.
    /// Turning merging on fails for an account without a record:
    /// [`Self::prepare_registration`] registers it with merging on. While
    /// merging is on, a merge proved with this wallet's nullifier secret is
    /// valid without this account's signature: whoever holds the secret and
    /// the UTXOs, such as the prover of its spends, can merge them. It cannot
    /// move funds.
    pub fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        let scheme = if enabled {
            MergeEncryptionScheme::PoseidonCtrV1
        } else {
            MergeEncryptionScheme::Disabled
        };
        let Some(current) = self.merge_scheme()? else {
            return if enabled {
                Err(invalid("register the account before turning merging on"))
            } else {
                Ok(None)
            };
        };
        if (current != MergeEncryptionScheme::Disabled) == enabled {
            return Ok(None);
        }
        let instruction = set_merge_encryption_instruction(self.owner, scheme);
        let message = self
            .settings
            .with_priority_fee(message(&self.owner, &[instruction])?, priority_fee_lamports)?;
        self.pending(Operation::Merging { enabled }, message)
            .map(Some)
    }

    /// The user record lets this wallet's UTXOs be merged, and holds its keys.
    pub(crate) fn check_merging(&self) -> Result<(), WalletError> {
        let record = fetch_user_record_optional_checked(&self.client, self.owner)?
            .ok_or(WalletError::MergingDisabled)?;
        check_merge_record(&record, self.owner, &self.keys.address).map_err(|error| match error {
            ClientError::MergeNullifierKeyMismatch => WalletError::RegistrationConflict {
                owner: self.owner.to_string(),
            },
            error => error.into(),
        })
    }

    /// The shielded address each of `recipients` registered, as the RPC and
    /// the indexer both hold it: one server alone does not name the keys a
    /// payment goes to.
    pub(crate) fn registered_addresses(
        &self,
        recipients: &[Pubkey],
    ) -> Result<Vec<ShieldedAddress>, WalletError> {
        if recipients.is_empty() {
            return Ok(Vec::new());
        }
        let name = |recipient: &Pubkey| recipient.to_string();
        let records = recipients
            .iter()
            .map(|recipient| {
                fetch_user_record_optional_checked(&self.client, *recipient)?.ok_or_else(|| {
                    WalletError::RecipientNotRegistered {
                        recipient: name(recipient),
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let indexed = self
            .client
            .get_user_records(recipients.to_vec(), Some(self.caught_up()?))?
            .records;
        if indexed.len() != recipients.len() {
            return Err(ClientError::Rpc("inconsistent user records response".into()).into());
        }
        recipients
            .iter()
            .zip(records)
            .zip(indexed)
            .map(|((recipient, record), indexed)| {
                if !indexed.is_some_and(|indexed| {
                    indexed.nullifier_pubkey == record.nullifier_pubkey
                        && indexed.viewing_pubkey == record.viewing_pubkey
                }) {
                    return Err(WalletError::RecipientKeysMismatch {
                        recipient: name(recipient),
                    });
                }
                Ok(resolved_address_from_record(*recipient, &record)?.address)
            })
            .collect()
    }
}

/// A record that does not parse is someone else's keys as much as a record
/// that differs: both are a conflict.
pub(crate) fn registration_status_of<E>(
    published: Option<Result<ShieldedAddress, E>>,
    identity: &ShieldedAddress,
) -> RegistrationStatus {
    match published {
        None => RegistrationStatus::NotRegistered,
        Some(Ok(address)) if address == *identity => RegistrationStatus::Registered,
        Some(_) => RegistrationStatus::Conflict,
    }
}

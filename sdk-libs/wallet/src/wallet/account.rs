//! Wallet identity, configuration and on-chain registration.
use super::SharedProver;
use super::{
    prepared::PreparedTransaction, submission::SEND_LOOKUP, types::Operation, util::parse_pubkey,
    Wallet,
};
use crate::{
    asset::{Assets, MintConfig},
    error::WalletError,
    transport::Transport,
};
use solana_pubkey::Pubkey;
use spr_client::{
    user_registry::{
        build_registration_transaction_sync, fetch_user_record_optional_checked,
        resolved_address_from_record, set_merge_encryption_instruction,
        try_resolve_registered_address,
    },
    SprClient,
};
use spr_keypair::{derivation, Curve, NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::{instructions::transact::MAX_SPEND_INPUTS, LocalShieldedKeys};
use spr_user_registry_interface::{
    instruction::{register, RegisterData},
    user_record_pda, MergeEncryptionScheme,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

/// Where the wallet reads chain state and has its transactions proved.
pub struct WalletConfig {
    pub rpc_url: String,
    pub indexer_url: String,
    /// The prover of every spend and merge, asked through the transport: the
    /// network's prover, or the application's backend as a proxy of its
    /// routes. It receives each witness, the wallet's nullifier secret
    /// included, encrypted to the enclave the network's signed policy pins
    /// once the prover attests to it; only a loopback prover gets it in
    /// plaintext.
    pub prover_url: String,
    /// The network whose signed prover policy the wallet fetches and verifies
    /// with the SDK's pinned signers. The Rust client owns policy refresh,
    /// expiry and re-attestation. Required unless `prover_url` is loopback:
    /// opening fails with [`WalletError::ProverPolicyMissing`] without it.
    pub prover_tee_network: Option<crate::ProverTeeNetwork>,
    /// Refuse queue fallback and status polling for proofs.
    pub prover_sync_only: Option<bool>,
    /// The most notes a spend takes, 1 to 40; 40 when `None`. A spend that
    /// needs more fails with [`WalletError::MergeRequired`] naming this cap,
    /// before proving.
    pub max_spend_inputs: Option<u32>,
    /// For how many milliseconds a spend may take its notes from the last
    /// read ([`Wallet::balances`], [`Wallet::overview`],
    /// [`Wallet::private_balance`] or [`Wallet::activity`])
    /// instead of reading the indexer again; `None` reads before every
    /// spend. A send or a confirmation ends the reuse. A note spent
    /// elsewhere since the read fails the spend when it is sent, with
    /// [`WalletError::NotesAlreadySpent`], as a note spent right after a
    /// read would.
    pub reuse_notes_ms: Option<u64>,
    /// The SPL mints the wallet holds, each with its token program. A call
    /// that names another mint fails with [`WalletError::MintNotConfigured`],
    /// and [`Wallet::balances`] reports SOL and these only; notes in
    /// other mints are left out. `None` holds every mint the shielded pool
    /// registered: the wallet looks up a mint a call names, and the mints of
    /// notes a read meets.
    pub mints: Option<Vec<MintConfig>>,
    /// Default total priority fee per transaction, in lamports. Each prepare
    /// call can override it, including with zero. `None` adds no priority fee.
    pub priority_fee_lamports: Option<u64>,
}

/// The Zolana derivation message the wallet's signer signs once to open it.
pub fn derivation_message(solana_pubkey: String) -> Result<Vec<u8>, WalletError> {
    let owner = parse_pubkey(&solana_pubkey)?;
    Ok(derivation::ed25519_derivation_message(&owner.to_bytes()))
}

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

/// The wallet's derived keys, for the application's secure storage. They open
/// the wallet with [`Wallet::open_with_keys`] without a derivation
/// signature. They cannot move funds, but they show the wallet's balances and
/// history and link its spends.
///
/// - `viewing_private_key`: 32 bytes, the clamped X25519 secret.
/// - `viewing_public_key`: 33 bytes, `0x04` and the X25519 u-coordinate.
/// - `nullifier_private_key`: 31 bytes.
/// - `nullifier_public_key`: 32 bytes, the Poseidon hash of the private key.
pub struct WalletKeys {
    pub viewing_private_key: Vec<u8>,
    pub viewing_public_key: Vec<u8>,
    pub nullifier_private_key: Vec<u8>,
    pub nullifier_public_key: Vec<u8>,
}

impl Wallet {
    /// Open the wallet of `solana_pubkey` from its signature over
    /// [`derivation_message`]. Every request of the wallet goes through
    /// `transport`; it opens no connection itself.
    pub fn open(
        config: WalletConfig,
        solana_pubkey: String,
        derivation_signature: Vec<u8>,
        transport: Transport,
    ) -> Result<Wallet, WalletError> {
        let owner = parse_pubkey(&solana_pubkey)?;
        let seed: [u8; derivation::ED25519_SEED_LEN] =
            derivation_signature
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::InvalidDerivationSignature)?;
        let signing_pubkey = PublicKey::from_ed25519(&owner.to_bytes());
        let message = derivation::ed25519_derivation_message(&owner.to_bytes());
        if !signing_pubkey.verify_message(&message, &seed) {
            return Err(WalletError::InvalidDerivationSignature);
        }
        let (nullifier_key, viewing_key) = derivation::expand_roles(&seed, Curve::Ed25519)
            .map_err(|_| WalletError::InvalidDerivationSignature)?;
        Self::from_keys(config, owner, nullifier_key, viewing_key, transport)
    }

    /// Open the wallet of `solana_pubkey` from keys [`Self::export_keys`]
    /// returned. Fails with [`WalletError::InvalidWalletKeys`] unless each
    /// private key yields its public key. `transport` works as in
    /// [`Self::open`].
    pub fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: String,
        keys: WalletKeys,
        transport: Transport,
    ) -> Result<Wallet, WalletError> {
        let owner = parse_pubkey(&solana_pubkey)?;
        let viewing_secret = Zeroizing::new(keys.viewing_private_key);
        let nullifier_secret = Zeroizing::new(keys.nullifier_private_key);
        let viewing_key = ViewingKey::from_canonical_bytes(
            viewing_secret.as_slice().try_into().map_err(invalid_keys)?,
        )
        .map_err(invalid_keys)?;
        let nullifier_key = NullifierKey::from_secret(
            nullifier_secret
                .as_slice()
                .try_into()
                .map_err(invalid_keys)?,
        );
        if viewing_key.pubkey().as_bytes().as_slice() != keys.viewing_public_key
            || nullifier_key.pubkey().map_err(invalid_keys)?.as_slice() != keys.nullifier_public_key
        {
            return Err(WalletError::InvalidWalletKeys);
        }
        Self::from_keys(config, owner, nullifier_key, viewing_key, transport)
    }

    fn from_keys(
        config: WalletConfig,
        owner: Pubkey,
        nullifier_key: NullifierKey,
        viewing_key: ViewingKey,
        transport: Transport,
    ) -> Result<Wallet, WalletError> {
        let address = ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(&owner.to_bytes()),
            nullifier_pubkey: nullifier_key.pubkey().map_err(invalid_keys)?,
            viewing_pubkey: viewing_key.pubkey(),
        };
        let keys =
            LocalShieldedKeys::new(address, vec![viewing_key.clone()], nullifier_key.clone())?;
        let assets = Mutex::new(Assets::new(config.mints)?);
        let max_spend_inputs = match config.max_spend_inputs {
            None => MAX_SPEND_INPUTS,
            Some(max) if (1..=MAX_SPEND_INPUTS as u32).contains(&max) => max as usize,
            Some(max) => {
                return Err(WalletError::InvalidMaxSpendInputs {
                    max_inputs: max.into(),
                    limit: MAX_SPEND_INPUTS as u64,
                })
            }
        };
        let prover = Arc::new(transport.prover(
            config.prover_url,
            config.prover_tee_network,
            config.prover_sync_only.unwrap_or(false),
        )?);
        // As a custom prover the client fetches every Merkle proof from the
        // indexer itself and sends the prover only complete witnesses.
        let recovery_domain = format!("{}\n{}", config.rpc_url, config.indexer_url);
        let client = SprClient::with_prover(
            transport.solana_rpc(config.rpc_url)?,
            transport.indexer(&config.indexer_url),
            SharedProver(Arc::clone(&prover)),
        );
        Ok(Wallet {
            owner,
            address,
            keys,
            nullifier_key,
            viewing_key,
            assets,
            reservations: Mutex::default(),
            max_spend_inputs,
            reuse_notes: Duration::from_millis(config.reuse_notes_ms.unwrap_or(0)),
            recent: Mutex::new(None),
            block_times: Mutex::default(),
            send_lookup: SEND_LOOKUP,
            priority_fee: config.priority_fee_lamports,
            recovery_domain,
            prover,
            client,
        })
    }

    pub fn shielded_address(&self) -> String {
        self.address.to_string()
    }

    /// The keys [`Self::open_with_keys`] opens this wallet from.
    pub fn export_keys(&self) -> WalletKeys {
        WalletKeys {
            viewing_private_key: self.viewing_key.secret_bytes().to_vec(),
            viewing_public_key: self.address.viewing_pubkey.as_bytes().to_vec(),
            nullifier_private_key: self.nullifier_key.secret().to_vec(),
            nullifier_public_key: self.address.nullifier_pubkey.to_vec(),
        }
    }

    /// Whether the user registry publishes this wallet's shielded address.
    /// Others can only send to a registered wallet.
    pub fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        let record = fetch_user_record_optional_checked(&self.client, self.owner)?;
        let published = record.map(|record| {
            resolved_address_from_record(self.owner, &record).map(|resolved| resolved.address)
        });
        Ok(registration_status_of(published, &self.address))
    }

    /// `None` when the registry already holds this wallet's address. Fails
    /// with [`WalletError::RegistrationConflict`] when it holds other keys:
    /// this wallet never replaces them. `priority_fee_lamports` overrides
    /// [`WalletConfig::priority_fee_lamports`], as on every prepared
    /// transaction.
    /// When `enable_merging` is `Some(true)`, a new registration also selects
    /// `PoseidonCtrV1` in the same message, after register. `None` and
    /// `Some(false)` leave merging disabled. An existing registration is
    /// still a no-op; use [`Self::prepare_merging`] to change its scheme.
    pub fn prepare_registration(
        &self,
        priority_fee_lamports: Option<u64>,
        enable_merging: Option<bool>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        let message =
            build_registration_transaction_sync(&self.client, self.owner, &self.address, None)?;
        message
            .map(|message| {
                let message = if enable_merging.unwrap_or(false) {
                    self.message(&[
                        register(
                            user_record_pda(&self.owner).0,
                            self.owner,
                            self.owner,
                            RegisterData {
                                nullifier_pubkey: self.address.nullifier_pubkey,
                                viewing_pubkey: *self.address.viewing_pubkey.as_bytes(),
                            },
                        ),
                        set_merge_encryption_instruction(
                            self.owner,
                            MergeEncryptionScheme::PoseidonCtrV1,
                        ),
                    ])?
                } else {
                    message
                };
                let message = self.with_priority_fee(message, priority_fee_lamports)?;
                self.pending(Operation::Registration, message)
            })
            .transpose()
    }

    /// Whether this account's user record lets merges of its notes run.
    /// `false` before registration.
    pub fn merging_enabled(&self) -> Result<bool, WalletError> {
        Ok(
            fetch_user_record_optional_checked(&self.client, self.owner)?
                .is_some_and(|record| record.merge_encryption != MergeEncryptionScheme::Disabled),
        )
    }

    /// Turn merges of this account's notes on or off; this account signs.
    /// `None` when the record already says so. While merging is on, a merge
    /// proved with this wallet's nullifier secret is valid without this
    /// account's signature: whoever holds the secret and the notes, such as
    /// the prover of its spends, can merge them. It cannot move funds.
    pub fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        if self.merging_enabled()? == enabled {
            return Ok(None);
        }
        let scheme = if enabled {
            MergeEncryptionScheme::PoseidonCtrV1
        } else {
            MergeEncryptionScheme::Disabled
        };
        let instruction = set_merge_encryption_instruction(self.owner, scheme);
        let message =
            self.with_priority_fee(self.message(&[instruction])?, priority_fee_lamports)?;
        self.pending(Operation::Merging { enabled }, message)
            .map(Some)
    }

    /// The shielded address `recipient` registered.
    pub(super) fn registered_address(
        &self,
        recipient: Pubkey,
    ) -> Result<ShieldedAddress, WalletError> {
        try_resolve_registered_address(&self.client, recipient)?
            .map(|registered| registered.address)
            .ok_or_else(|| WalletError::RecipientNotRegistered {
                recipient: recipient.to_string(),
            })
    }
}

/// A record that does not parse is someone else's keys as much as a record
/// that differs: both are a conflict.
pub(super) fn registration_status_of<E>(
    published: Option<Result<ShieldedAddress, E>>,
    identity: &ShieldedAddress,
) -> RegistrationStatus {
    match published {
        None => RegistrationStatus::NotRegistered,
        Some(Ok(address)) if address == *identity => RegistrationStatus::Registered,
        Some(_) => RegistrationStatus::Conflict,
    }
}

/// Whether `signature` is `signer`'s Ed25519 signature over `message`.
pub(super) fn signed_by(signer: &Pubkey, message: &[u8], signature: &[u8; 64]) -> bool {
    PublicKey::from_ed25519(&signer.to_bytes()).verify_message(message, signature)
}

/// Saved keys that are malformed or do not match their public keys.
fn invalid_keys<E>(_: E) -> WalletError {
    WalletError::InvalidWalletKeys
}

//! Spends: private payments and public withdrawals of one asset, in one proof.

use solana_instruction::{AccountMeta, Instruction};
use solana_message::{v1, VersionedMessage};
use solana_pubkey::Pubkey;
use spr_client::{
    ClientError, Rpc, SignedPrivateTransaction, Submission, TransactionSize, UnsignedMessage,
};
use spr_interface::instruction::instruction_data::transact::TransactProof;
use spr_keypair::ShieldedAddress;
use spr_program::instruction::{CreateAssociatedTokenAccount, TransactInterfaceTransferAccounts};
use spr_transaction::{
    instructions::transact::{ConfidentialTransaction, MAX_SPEND_INPUTS},
    select_spend_excluding, TransactionError, WalletUtxo,
};

use crate::{
    asset::{mint_name, parse_pubkey, Asset},
    cache::CachedOutput,
    error::{invalid, WalletError},
    operation::{output_openings, Operation, OutputOpening, Payment},
    prepared::PreparedTransaction,
    reservations::{nullifiers, Selected},
    wallet::{beside, Wallet},
};
#[cfg(doc)]
use crate::{balance::TokenBalance, wallet::WalletConfig};

/// A payment whose recipient was checked on chain.
pub(crate) enum Leg {
    Private {
        address: ShieldedAddress,
        amount: u64,
    },
    Public {
        recipient: Pubkey,
        amount: u64,
        /// A token recipient without its associated token account, which the
        /// transaction creates.
        creates_token_account: bool,
    },
}

impl Wallet {
    /// Build and prove a spend of `mint` (SOL for `None`) on `payments`, in
    /// one transaction. A private payment is a UTXO for a registered wallet,
    /// its amount hidden and the UTXO tagged with the recipient's Solana
    /// address on chain; a public payment moves funds to a Solana account,
    /// tokens to its associated token account, recipient and amount public.
    /// An application's own fee is one more private payment, to its
    /// registered collector.
    ///
    /// Before the network: no payments fail with [`WalletError::NoPayments`],
    /// a zero amount with [`WalletError::AmountZero`]. Then, beside the UTXO
    /// selection, an unregistered private recipient fails with
    /// [`WalletError::RecipientNotRegistered`] instead of being paid
    /// publicly, and one whose keys the RPC and the indexer do not both
    /// hold with [`WalletError::RecipientKeysMismatch`]. A public token recipient without an associated token
    /// account for the mint gets one: the transaction creates it ahead of
    /// the spend, the fee payer pays its rent, and
    /// [`Operation::Spend`]'s `created_token_accounts` names the recipient.
    ///
    /// The private payments and the change take the proof's output slots,
    /// public payments none: a spend with `k` private payments proves with
    /// `k + 1` outputs, whose keys take at most 40 UTXOs for `k <= 1`, 24
    /// for `k <= 3`, 16 for `k <= 7` and 8 for `k <= 15`, within
    /// [`WalletConfig::max_spend_inputs`]; past that it fails with
    /// [`WalletError::MergeRequired`]. [`TokenBalance::limits`] says what
    /// each width can take now.
    ///
    /// `fee_payer` pays the network fee, this account when `None`. The proof
    /// binds it, so it cannot change after this call. Another fee payer signs
    /// first, before this account.
    ///
    /// The prover at [`WalletConfig::prover_url`] proves it. The client
    /// verifies the proof against the pinned verifying key and the public
    /// input it computed itself before the message is built: a response that
    /// is not a proof of the pinned key fails with
    /// [`WalletError::ProofMalformed`], a proof that does not verify with
    /// [`WalletError::ProofInvalid`]. A spend whose transaction would exceed
    /// the v1 limits fails before the prover is asked.
    pub fn prepare_spend(
        &self,
        payments: Vec<Payment>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        self.prepare_spend_of(Vec::new(), payments, mint, fee_payer, priority_fee_lamports)
    }

    /// [`Self::prepare_spend`], of the `cached` merge outputs when there are
    /// any, else of the wallet's UTXOs.
    pub(crate) fn prepare_spend_of(
        &self,
        cached: Vec<CachedOutput>,
        payments: Vec<Payment>,
        mint: Option<String>,
        fee_payer: Option<String>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        let (recipients, total) = recipients(&payments)?;
        let payer = self.fee_payer(fee_payer)?;
        let asset = self.asset(mint)?;
        let width = proof_outputs(&payments);
        let (legs, inputs) = beside(
            || self.legs(asset, &payments, &recipients),
            || {
                if cached.is_empty() {
                    self.select_utxos(asset, total, width)
                } else {
                    self.select_cached_utxos(&cached, asset, total, width)
                }
            },
        );
        let (legs, (inputs, _held)) = (legs?, inputs?);
        let spends = nullifiers(&inputs);
        let mut transaction = ConfidentialTransaction::new(inputs, payer)?;
        if let Some(first) = cached.first() {
            transaction = transaction.with_output_tree_id(first.target.tree_id)?;
        }
        let (settlements, created) = add_legs(&mut transaction, asset, legs)?;
        let setup = create_token_accounts(asset, payer, &created);
        let finish = |message| {
            self.settings
                .with_priority_fee(with_setup(message, &payer, &setup)?, priority_fee_lamports)
        };
        let (unsigned, openings) = self.prove(transaction, settlements, payer, &cached, finish)?;
        let mut pending = self.proved(
            Operation::Spend {
                mint: mint_name(&asset.mint),
                payments,
                created_token_accounts: created.iter().map(ToString::to_string).collect(),
            },
            unsigned,
        );
        pending.openings = openings;
        // Proving may have outlived the run.
        cached
            .iter()
            .try_for_each(|output| output.target.validate())?;
        pending.cache_inputs = cached;
        self.reserve(pending, spends)
    }

    /// The UTXOs a spend of `amount` with `outputs` outputs takes, other than
    /// those prepared spends reserve: at most the configured cap and what the
    /// pinned shapes allow, [`WalletError::MergeRequired`] beyond.
    /// Reservations past their last valid block height are dropped: those
    /// spends can no longer land.
    fn select_utxos(
        &self,
        asset: Asset,
        amount: u64,
        outputs: usize,
    ) -> Result<Selected<'_>, WalletError> {
        let cap = self.settings.input_cap(outputs);
        self.select(|utxos, reserved| {
            let inputs = select_spend_excluding(utxos.utxos(), asset.mint, amount, reserved)
                .map_err(|failure| spend_failure(amount, failure))?;
            within_cap(inputs, amount, cap)
        })
    }

    /// `payments` with each recipient checked on chain: a private recipient
    /// is registered, and a public recipient of a token has its associated
    /// token account or gets one. SOL needs no account.
    pub(crate) fn legs(
        &self,
        asset: Asset,
        payments: &[Payment],
        recipients: &[Pubkey],
    ) -> Result<Vec<Leg>, WalletError> {
        let private: Vec<Pubkey> = payments
            .iter()
            .zip(recipients)
            .filter(|(payment, _)| matches!(payment, Payment::Private { .. }))
            .map(|(_, recipient)| *recipient)
            .collect();
        let mut addresses = self.registered_addresses(&private)?.into_iter();
        payments
            .iter()
            .zip(recipients)
            .map(|(payment, &recipient)| match *payment {
                Payment::Private { amount, .. } => Ok(Leg::Private {
                    address: addresses.next().expect("one per private payment"),
                    amount,
                }),
                Payment::Public { amount, .. } => {
                    let creates_token_account = match asset.token_account(&recipient) {
                        Some(token_account) => self.client.get_account(token_account)?.is_none(),
                        None => false,
                    };
                    Ok(Leg::Public {
                        recipient,
                        amount,
                        creates_token_account,
                    })
                }
            })
            .collect()
    }

    pub(crate) fn fee_payer(&self, fee_payer: Option<String>) -> Result<Pubkey, WalletError> {
        fee_payer.as_deref().map_or(Ok(self.owner), parse_pubkey)
    }

    /// Encrypt and prove `transaction`, and build the Solana message `payer`
    /// pays for, which `finish` completes. A message past the v1 limits fails
    /// before the proof is asked for.
    fn prove(
        &self,
        transaction: ConfidentialTransaction,
        settlement_transfers: Vec<TransactInterfaceTransferAccounts>,
        payer: Pubkey,
        cached: &[CachedOutput],
        finish: impl Fn(VersionedMessage) -> Result<VersionedMessage, WalletError>,
    ) -> Result<(UnsignedMessage, Vec<OutputOpening>), WalletError> {
        let mut inputs = transaction.encrypt(&self.keys.shielded)?;
        if let Some(first) = cached.first() {
            inputs = inputs.with_read_cache(first.target.address()?);
            for input in inputs
                .input_utxos
                .iter_mut()
                .filter(|input| !input.is_dummy())
            {
                let output = cached
                    .iter()
                    .find(|output| output.commitment == input.utxo_hash)
                    .ok_or_else(|| invalid("cached input commitment mismatch"))?;
                *input = input.clone().with_cache_slot(output.target.slot)?;
            }
        }
        let openings = output_openings(&inputs);
        let signed = SignedPrivateTransaction {
            transaction: inputs,
            settlement_transfers,
        };
        let submission = Submission::new(&signed, payer, &self.keys.nullifier);
        let unproved = submission.placeholder_message(
            self.client.compute_budget(),
            self.prover.placeholder(TransactProof::zeroed()),
        )?;
        check_size(&finish(unproved)?)?;
        let mut unsigned = submission.finish_unsigned_sync(&self.client)?;
        unsigned.message = finish(unsigned.message)?;
        check_size(&unsigned.message)?;
        Ok((unsigned, openings))
    }
}

/// The recipient of each of `payments`, and what they pay in all.
fn recipients(payments: &[Payment]) -> Result<(Vec<Pubkey>, u64), WalletError> {
    if payments.is_empty() {
        return Err(WalletError::NoPayments);
    }
    let mut recipients = Vec::with_capacity(payments.len());
    let mut total = 0u64;
    for payment in payments {
        if payment.amount() == 0 {
            return Err(WalletError::AmountZero);
        }
        total = total
            .checked_add(payment.amount())
            .ok_or(TransactionError::SelectedBalanceOverflow)?;
        recipients.push(parse_pubkey(payment.recipient())?);
    }
    Ok((recipients, total))
}

/// `legs` added to `transaction`: the settlement of each public one, and
/// the recipients whose token account the transaction creates.
pub(crate) fn add_legs(
    transaction: &mut ConfidentialTransaction,
    asset: Asset,
    legs: Vec<Leg>,
) -> Result<(Vec<TransactInterfaceTransferAccounts>, Vec<Pubkey>), WalletError> {
    let mut settlements = Vec::new();
    let mut created = Vec::new();
    for leg in legs {
        match leg {
            Leg::Private { address, amount } => {
                match asset.token_program {
                    None => transaction.transfer_sol(&address, amount),
                    Some(_) => transaction.transfer(&address, asset.mint, amount),
                }?;
            }
            Leg::Public {
                recipient,
                amount,
                creates_token_account,
            } => {
                if creates_token_account && !created.contains(&recipient) {
                    created.push(recipient);
                }
                settlements.push(transaction.withdraw_to(
                    asset.mint,
                    amount,
                    recipient,
                    asset.token_program,
                )?);
            }
        }
    }
    Ok((settlements, created))
}

/// The instructions that create the token account of each of `owners`.
pub(crate) fn create_token_accounts(
    asset: Asset,
    payer: Pubkey,
    owners: &[Pubkey],
) -> Vec<Instruction> {
    let Some(token_program) = asset.token_program else {
        return Vec::new();
    };
    owners
        .iter()
        .map(|&owner| {
            CreateAssociatedTokenAccount {
                payer,
                owner,
                mint: asset.mint,
                token_program,
            }
            .instruction()
        })
        .collect()
}

/// A spend of `amount` the free UTXOs cannot cover. The SDK reports an asset
/// without spendable UTXOs by its mint alone; the wallet reports the amounts.
pub(crate) fn spend_failure(amount: u64, failure: TransactionError) -> WalletError {
    match failure {
        TransactionError::NoSpendableBalance { .. } => WalletError::InsufficientPrivateBalance {
            requested: amount,
            available: 0,
        },
        failure => failure.into(),
    }
}

/// The proof's output slots a spend on `payments` takes: each private payment
/// and the change, two at least, the narrowest keys' width. Public payments
/// settle outside the proof's outputs.
pub(crate) fn proof_outputs(payments: &[Payment]) -> usize {
    let private = payments
        .iter()
        .filter(|payment| matches!(payment, Payment::Private { .. }))
        .count();
    (private + 1).max(2)
}

/// The most UTXOs a spend with `outputs` outputs takes: the widest pinned
/// shape for them, within the Zolana SDK's selection cap.
pub(crate) fn max_spend_inputs(outputs: usize) -> usize {
    spr_client::SPP_SUPPORTED_SHAPES
        .iter()
        .filter(|shape| shape.n_outputs() >= outputs)
        .map(|shape| shape.n_inputs())
        .max()
        .unwrap_or(0)
        .min(MAX_SPEND_INPUTS)
}

/// `inputs` when a spend may take that many UTXOs, else what to merge for.
pub(crate) fn within_cap(
    inputs: Vec<WalletUtxo>,
    amount: u64,
    cap: usize,
) -> Result<Vec<WalletUtxo>, WalletError> {
    if inputs.len() > cap {
        return Err(WalletError::MergeRequired {
            amount,
            max_inputs: cap as u64,
        });
    }
    Ok(inputs)
}

/// Fails a message past the v1 limits, which no RPC takes: a wide spend
/// with many public payments, or token accounts to create.
pub(crate) fn check_size(message: &VersionedMessage) -> Result<(), WalletError> {
    let VersionedMessage::V1(message) = message else {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    };
    if !TransactionSize::of(message)?.fits() {
        return Err(invalid(
            "the spend exceeds transaction limits; merge first or pay fewer recipients",
        ));
    }
    Ok(())
}

/// Compute units each created associated token account adds to a message's
/// limit: SPL's `CreateIdempotent` stays well under it, for SPL Token and
/// Token-2022 alike.
const CREATE_TOKEN_ACCOUNT_UNITS: u32 = 40_000;

/// The most compute units a transaction can ask for.
pub(crate) const MAX_COMPUTE_UNITS: u32 = 1_400_000;

/// `message` with `setup` ahead of its instructions and its compute limit
/// raised for them. The client builds a v1 message of static keys, so its
/// instructions decompile exactly and compile again behind `setup`; the
/// blockhash stays. The program checks the accounts of its own instruction,
/// not its position.
pub(crate) fn with_setup(
    message: VersionedMessage,
    payer: &Pubkey,
    setup: &[Instruction],
) -> Result<VersionedMessage, WalletError> {
    if setup.is_empty() {
        return Ok(message);
    }
    let VersionedMessage::V1(message) = &message else {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    };
    let header = message.header;
    let signers = usize::from(header.num_required_signatures);
    let writable_signers = signers - usize::from(header.num_readonly_signed_accounts);
    let writable_accounts =
        message.account_keys.len() - usize::from(header.num_readonly_unsigned_accounts);
    let account = |index: u8| {
        let index = usize::from(index);
        AccountMeta {
            pubkey: message.account_keys[index],
            is_signer: index < signers,
            is_writable: if index < signers {
                index < writable_signers
            } else {
                index < writable_accounts
            },
        }
    };
    let instructions: Vec<Instruction> = setup
        .iter()
        .cloned()
        .chain(message.instructions.iter().map(|compiled| Instruction {
            program_id: message.account_keys[usize::from(compiled.program_id_index)],
            accounts: compiled.accounts.iter().copied().map(account).collect(),
            data: compiled.data.clone(),
        }))
        .collect();
    let mut config = message.config;
    if let Some(limit) = config.compute_unit_limit {
        let added = CREATE_TOKEN_ACCOUNT_UNITS
            .saturating_mul(u32::try_from(setup.len()).unwrap_or(u32::MAX));
        config.compute_unit_limit = Some(limit.saturating_add(added).min(MAX_COMPUTE_UNITS));
    }
    let rebuilt = v1::Message::try_compile_with_config(
        payer,
        &instructions,
        message.lifetime_specifier,
        config,
    )
    .map_err(|error| ClientError::TransactionCompile(error.to_string()))?;
    Ok(VersionedMessage::V1(rebuilt))
}

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use spr_client::{
    compile_message,
    user_registry::{
        build_registration_unsigned_sync, build_set_merging_unsigned_sync,
        fetch_user_record_optional_checked, is_merging_enabled, resolved_address_from_record,
    },
    BlockingIndexer, BlockingRpc, ClientError, ComputeBudgetConfig, InstructionProof,
    MergeSubmission, Rpc, SignedPrivateTransaction, Submission, TransactionSize, UnsignedMessage,
    MERGE_CU_LIMIT,
};
use spr_instruction::instruction::{
    AssetDeposit, CreateAssociatedTokenAccount, CreateSplInterface, Deposit, DepositAsset,
    DepositSplAccounts,
};
use spr_interface::{
    instruction::instruction_data::transact::TransactProof, pda, state::ProtocolConfig,
    MAX_INPUT_TREES, PROGRAM_ID_PUBKEY,
};
use spr_keypair::ShieldedAddress;
use spr_transaction::{
    instructions::{
        merge::{MergeTransaction, MAX_MERGE_INPUTS, MERGE_DEFAULT_INPUT_COUNT},
        transact::ConfidentialTransaction,
    },
    is_spend_eligible, max_spend_inputs_for_outputs, select_merge, select_spend_with_limit,
    TransactionError, WalletUtxo,
};

use crate::{
    error::WalletError,
    pending::{Operation, Payment, PreparedTransaction, PreparingGuard},
    wallet::Wallet,
};

const CREATE_TOKEN_ACCOUNT_UNITS: u32 = 40_000;
const MERGE_LIFETIME: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationStatus {
    NotRegistered,
    Registered { merging_enabled: bool },
    Conflict,
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    pub fn registration_status(&self) -> Result<RegistrationStatus, WalletError> {
        let Some(record) = fetch_user_record_optional_checked(&self.client, self.owner)? else {
            return Ok(RegistrationStatus::NotRegistered);
        };
        let matches = resolved_address_from_record(self.owner, &record)
            .is_ok_and(|resolved| resolved.address == *self.keys.shielded_address());
        Ok(if matches {
            RegistrationStatus::Registered {
                merging_enabled: is_merging_enabled(&record),
            }
        } else {
            RegistrationStatus::Conflict
        })
    }

    pub fn prepare_registration(
        &self,
        enable_merging: bool,
        fee_payer: Option<Pubkey>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        let Some(unsigned) = build_registration_unsigned_sync(
            &self.client,
            self.owner,
            self.keys.shielded_address(),
            fee_payer,
            enable_merging,
            self.effective_priority_fee(priority_fee_lamports),
        )?
        else {
            return Ok(None);
        };
        Ok(Some(self.state().insert_prepared(
            self.id,
            Operation::Registration { enable_merging },
            unsigned,
        )))
    }

    pub fn prepare_merging(
        &self,
        enabled: bool,
        priority_fee_lamports: Option<u64>,
    ) -> Result<Option<PreparedTransaction>, WalletError> {
        let Some(unsigned) = build_set_merging_unsigned_sync(
            &self.client,
            self.owner,
            enabled,
            self.effective_priority_fee(priority_fee_lamports),
        )?
        else {
            return Ok(None);
        };
        Ok(Some(self.state().insert_prepared(
            self.id,
            Operation::Merging { enabled },
            unsigned,
        )))
    }

    pub fn prepare_deposit(
        &self,
        mint: Option<Pubkey>,
        amount: u64,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        if amount == 0 {
            return Err(WalletError::AmountZero);
        }
        let (asset, registered) = self.resolve_for_deposit(mint)?;
        let mut instructions = Vec::with_capacity(2);
        if let (false, Some(token_program)) = (registered, asset.token_program) {
            self.check_spl_interface_creation(asset.mint)?;
            instructions.push(
                CreateSplInterface {
                    authority: self.owner,
                    mint: asset.mint,
                    token_program,
                }
                .instruction(),
            );
        }
        let deposit_asset = match asset.token_program {
            None => DepositAsset::Sol,
            Some(token_program) => DepositAsset::Spl(DepositSplAccounts {
                mint: asset.mint,
                user_token: pda::associated_token_address_with_program(
                    &self.owner,
                    &asset.mint,
                    &token_program,
                ),
                token_program,
            }),
        };
        let address = self.keys.shielded_address();
        instructions.push(
            Deposit {
                tree: pda::tree(0),
                depositor: self.owner,
                deposits: vec![AssetDeposit {
                    asset: deposit_asset,
                    view_tag: address.viewing_pubkey.u(),
                    owner: address.owner_hash()?,
                    amount,
                    memo: None,
                }],
            }
            .instruction()?,
        );
        let (blockhash, last_valid_block_height) = self.client.get_latest_blockhash()?;
        let budget = ComputeBudgetConfig::for_instruction_count(instructions.len())
            .with_priority_fee_override(self.effective_priority_fee(priority_fee_lamports));
        let message = compile_message(&self.owner, &instructions, blockhash, budget)?;
        Ok(self.state().insert_prepared(
            self.id,
            Operation::Deposit {
                mint: asset.mint,
                amount,
                creates_spl_interface: !registered,
            },
            UnsignedMessage {
                message,
                last_valid_block_height,
            },
        ))
    }

    pub fn prepare_spend(
        &self,
        mint: Option<Pubkey>,
        payments: Vec<Payment>,
        fee_payer: Option<Pubkey>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        let total = validate_payments(&payments)?;
        let payer = fee_payer.unwrap_or(self.owner);
        let asset = self.resolve_asset(mint)?;
        let recipients = self.verify_private_recipients(&payments)?;
        let created = self.missing_token_accounts(asset.mint, asset.token_program, &payments)?;

        let private_outputs = payments
            .iter()
            .filter(|p| matches!(p, Payment::Private { .. }))
            .count();
        let (cap_with_change, cap_exact) = spend_input_caps(self.max_spend_inputs, private_outputs);
        let (inputs, guard) = self.scan_and_reserve(|utxos, reserved| {
            select_spend_inputs(
                utxos,
                asset.mint,
                total,
                reserved,
                cap_with_change,
                cap_exact,
            )
        })?;

        let mut tx = ConfidentialTransaction::new(inputs, payer)?;
        let mut settlements = Vec::new();
        for payment in &payments {
            match *payment {
                Payment::Private { recipient, amount } => {
                    let address = &recipients[&recipient];
                    match asset.token_program {
                        None => tx.transfer_sol(address, amount)?,
                        Some(_) => tx.transfer(address, asset.mint, amount)?,
                    };
                }
                Payment::Public { recipient, amount } => {
                    settlements.push(tx.withdraw_to(
                        asset.mint,
                        amount,
                        recipient,
                        asset.token_program,
                    )?);
                }
            }
        }
        let setup: Vec<_> = match asset.token_program {
            Some(token_program) => created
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
                .collect(),
            None => Vec::new(),
        };
        let added_cu = CREATE_TOKEN_ACCOUNT_UNITS
            .saturating_mul(u32::try_from(setup.len()).unwrap_or(u32::MAX));
        let budget = self
            .client
            .compute_budget()
            .add_compute_units(added_cu)
            .with_priority_fee_override(priority_fee_lamports);

        let signed = SignedPrivateTransaction {
            transaction: tx.encrypt(&self.keys)?,
            settlement_transfers: settlements,
        };
        let submission = Submission::new(&signed, payer, self.keys.nullifier_key())
            .with_setup_instructions(setup)
            .with_compute_budget(budget);
        let mut placeholder_proof = InstructionProof::placeholder(TransactProof::zeroed());
        if !self.client.expects_proof_attestation() {
            placeholder_proof.attestation = None;
        }
        let placeholder = submission.placeholder_message(budget, placeholder_proof)?;
        check_v1_size(&placeholder)?;

        let unsigned = submission.finish_unsigned_sync(&self.client)?;
        check_v1_size(&unsigned.message)?;

        let id = guard.disarm();
        Ok(self.state().finish_preparing(
            id,
            Operation::Spend {
                mint: asset.mint,
                payments,
                created_token_accounts: created,
            },
            unsigned,
        ))
    }

    pub fn prepare_merge(
        &self,
        mint: Option<Pubkey>,
        max_inputs: Option<usize>,
        fee_payer: Option<Pubkey>,
        priority_fee_lamports: Option<u64>,
    ) -> Result<PreparedTransaction, WalletError> {
        let payer = fee_payer.unwrap_or(self.owner);
        let asset = self.resolve_asset(mint)?;
        let max_inputs = max_inputs
            .unwrap_or(MERGE_DEFAULT_INPUT_COUNT)
            .min(MAX_MERGE_INPUTS);

        let (inputs, guard) = self.scan_and_reserve(|utxos, reserved| {
            Ok(select_merge(utxos, asset.mint, max_inputs, reserved)?)
        })?;

        let tree_id = inputs[0].tree_id();
        let merge = MergeTransaction::new(inputs)?
            .with_output_tree_id(tree_id)
            .with_expiry(merge_expiry())
            .encrypt(&self.keys)?;
        let amount = merge.output_utxo.amount;
        let budget = ComputeBudgetConfig::new(MERGE_CU_LIMIT)
            .with_priority_fee_override(self.effective_priority_fee(priority_fee_lamports));
        let unsigned = MergeSubmission::new(
            &merge,
            self.owner,
            self.keys.shielded_address(),
            self.keys.nullifier_key(),
        )
        .with_compute_budget(budget)
        .finish_unsigned_sync(&self.client, payer)
        .map_err(|err| match err {
            ClientError::UserRegistryRecordNotFound { .. } => WalletError::MergingDisabled,
            ClientError::MergeNullifierKeyMismatch => {
                WalletError::RegistrationConflict { owner: self.owner }
            }
            other => other.into(),
        })?;

        let id = guard.disarm();
        Ok(self.state().finish_preparing(
            id,
            Operation::Merge {
                mint: asset.mint,
                amount,
            },
            unsigned,
        ))
    }

    fn scan_and_reserve<'a>(
        &'a self,
        mut pick: impl FnMut(&[WalletUtxo], &HashSet<[u8; 32]>) -> Result<Vec<WalletUtxo>, WalletError>,
    ) -> Result<(Vec<WalletUtxo>, PreparingGuard<'a, R, I>), WalletError> {
        const MAX_SCAN_RETRIES: usize = 4;
        for _ in 0..MAX_SCAN_RETRIES {
            let epoch_before = self.state().settled_epoch;
            let utxos: Vec<WalletUtxo> = self.scan_raw()?.spendable.utxos().cloned().collect();
            let mut state = self.state();
            if state.settled_epoch != epoch_before {
                continue;
            }
            let reserved = state.reserved_nullifiers();
            let inputs = pick(&utxos, &reserved)?;
            let id = state.begin_preparing(self.id, inputs.iter().map(|u| u.nullifier).collect());
            return Ok((inputs, PreparingGuard::new(self, id)));
        }
        Err(WalletError::Client {
            message: "wallet state changed concurrently during scan; retry".into(),
        })
    }

    /// Verify every unique private recipient's shielded keys agree across both
    /// the Solana RPC and the caught-up indexer so neither server alone can
    /// redirect a private payment.
    fn verify_private_recipients(
        &self,
        payments: &[Payment],
    ) -> Result<HashMap<Pubkey, ShieldedAddress>, WalletError> {
        let mut unique = Vec::new();
        for payment in payments {
            if let Payment::Private { recipient, .. } = *payment {
                if !unique.contains(&recipient) {
                    unique.push(recipient);
                }
            }
        }
        if unique.is_empty() {
            return Ok(HashMap::new());
        }
        let records = unique
            .iter()
            .map(|&recipient| {
                fetch_user_record_optional_checked(&self.client, recipient)?
                    .ok_or(WalletError::RecipientNotRegistered { recipient })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let indexed = self
            .client
            .get_user_records(unique.clone(), Some(self.caught_up()?))?
            .records;
        if indexed.len() != unique.len() {
            return Err(ClientError::Rpc("inconsistent user records response".into()).into());
        }
        unique
            .into_iter()
            .zip(records)
            .zip(indexed)
            .map(|((recipient, record), indexed)| {
                let agrees = indexed.is_some_and(|indexed| {
                    indexed.nullifier_pubkey == record.nullifier_pubkey
                        && indexed.viewing_pubkey == record.viewing_pubkey
                });
                if !agrees {
                    return Err(WalletError::RecipientKeysMismatch { recipient });
                }
                Ok((
                    recipient,
                    resolved_address_from_record(recipient, &record)?.address,
                ))
            })
            .collect()
    }

    fn missing_token_accounts(
        &self,
        mint: Pubkey,
        token_program: Option<Pubkey>,
        payments: &[Payment],
    ) -> Result<Vec<Pubkey>, WalletError> {
        let Some(token_program) = token_program else {
            return Ok(Vec::new());
        };
        let mut missing = Vec::new();
        for payment in payments {
            if let Payment::Public { recipient, .. } = *payment {
                if !missing.contains(&recipient) {
                    let ata = pda::associated_token_address_with_program(
                        &recipient,
                        &mint,
                        &token_program,
                    );
                    if self.client.get_account(ata)?.is_none() {
                        missing.push(recipient);
                    }
                }
            }
        }
        Ok(missing)
    }

    fn check_spl_interface_creation(&self, mint: Pubkey) -> Result<(), WalletError> {
        let address = pda::protocol_config();
        let account = self
            .client
            .get_account(address)?
            .filter(|account| account.owner == PROGRAM_ID_PUBKEY)
            .ok_or(ClientError::ProtocolConfigNotFound(address))?;
        let config = ProtocolConfig::from_account_bytes(&account.data)
            .map_err(|failure| ClientError::InvalidProtocolConfig(format!("{failure:?}")))?;
        if config.allows_permissionless_spl_interface_creation()
            || config.check_protocol_authority(&self.owner).is_ok()
        {
            Ok(())
        } else {
            Err(WalletError::AssetNotSupported { mint })
        }
    }

    fn effective_priority_fee(&self, override_fee: Option<u64>) -> Option<u64> {
        override_fee.or(self.client.compute_budget().priority_fee_lamports)
    }
}

pub(crate) fn spend_input_caps(max_spend_inputs: usize, private_outputs: usize) -> (usize, usize) {
    let cap_with_change =
        max_spend_inputs.min(max_spend_inputs_for_outputs((private_outputs + 1).max(2)));
    let cap_exact = max_spend_inputs.min(max_spend_inputs_for_outputs(private_outputs.max(2)));
    (cap_with_change, cap_exact)
}

fn select_spend_inputs(
    utxos: &[WalletUtxo],
    mint: Pubkey,
    total: u64,
    reserved: &HashSet<[u8; 32]>,
    cap_with_change: usize,
    cap_exact: usize,
) -> Result<Vec<WalletUtxo>, WalletError> {
    let map_err = |err: TransactionError| match err {
        TransactionError::NoSpendableBalance { .. } => WalletError::InsufficientPrivateBalance {
            requested: total,
            available: 0,
        },
        other => other.into(),
    };
    if cap_exact == 0 {
        return Err(WalletError::TransactionTooLarge);
    }
    if cap_with_change == 0 {
        let greedy =
            select_spend_with_limit(utxos, mint, total, reserved, cap_exact).map_err(map_err)?;
        if greedy.iter().map(|u| u.utxo.amount).sum::<u64>() == total {
            return Ok(greedy);
        }
        if let Some(inputs) = select_exact(utxos, mint, total, reserved, cap_exact) {
            return Ok(inputs);
        }
        if !reserved.is_empty()
            && find_exact_spend(utxos, mint, total, &HashSet::new(), cap_exact).is_some()
        {
            return Err(WalletError::UtxosReserved { amount: total });
        }
        return Err(WalletError::TransactionTooLarge);
    }
    match select_spend_with_limit(utxos, mint, total, reserved, cap_with_change) {
        Ok(inputs) => Ok(inputs),
        Err(err) => {
            if cap_exact > cap_with_change
                && matches!(
                    err,
                    TransactionError::SpendNeedsMerge { .. }
                        | TransactionError::TooManyInputTrees { .. }
                )
            {
                if let Some(inputs) = find_exact_spend(utxos, mint, total, reserved, cap_exact) {
                    return Ok(inputs);
                }
            }
            let maybe_reserved_exact = matches!(
                err,
                TransactionError::InsufficientBalance { .. }
                    | TransactionError::NoSpendableBalance { .. }
                    | TransactionError::SpendNeedsMerge { .. }
                    | TransactionError::TooManyInputTrees { .. }
            );
            if !reserved.is_empty()
                && maybe_reserved_exact
                && find_exact_spend(utxos, mint, total, &HashSet::new(), cap_exact).is_some()
            {
                return Err(WalletError::UtxosReserved { amount: total });
            }
            Err(map_err(err))
        }
    }
}

fn find_exact_spend(
    utxos: &[WalletUtxo],
    mint: Pubkey,
    total: u64,
    excluded: &HashSet<[u8; 32]>,
    cap_exact: usize,
) -> Option<Vec<WalletUtxo>> {
    if let Ok(greedy) = select_spend_with_limit(utxos, mint, total, excluded, cap_exact) {
        if greedy.iter().map(|u| u.utxo.amount).sum::<u64>() == total {
            return Some(greedy);
        }
    }
    select_exact(utxos, mint, total, excluded, cap_exact)
}

fn select_exact(
    utxos: &[WalletUtxo],
    mint: Pubkey,
    total: u64,
    excluded: &HashSet<[u8; 32]>,
    max_inputs: usize,
) -> Option<Vec<WalletUtxo>> {
    let mut candidates: Vec<&WalletUtxo> = utxos
        .iter()
        .filter(|u| {
            u.utxo.asset.asset == mint
                && is_spend_eligible(u)
                && !excluded.contains(&u.nullifier)
                && u.utxo.amount <= total
        })
        .collect();
    candidates.sort_by_key(|u| (std::cmp::Reverse(u.utxo.amount), u.tree_id()));
    if max_inputs >= 1 && candidates.first().is_some_and(|u| u.utxo.amount == total) {
        return Some(vec![candidates[0].clone()]);
    }
    if max_inputs >= 2 && candidates.len() >= 2 {
        let (mut lo, mut hi) = (0usize, candidates.len() - 1);
        while lo < hi {
            match candidates[lo]
                .utxo
                .amount
                .saturating_add(candidates[hi].utxo.amount)
                .cmp(&total)
            {
                std::cmp::Ordering::Equal => {
                    return Some(vec![candidates[lo].clone(), candidates[hi].clone()]);
                }
                std::cmp::Ordering::Greater => lo += 1,
                std::cmp::Ordering::Less => hi -= 1,
            }
        }
    }
    if max_inputs < 3 {
        return None;
    }
    let mut suffix = vec![0u64; candidates.len() + 1];
    for i in (0..candidates.len()).rev() {
        suffix[i] = suffix[i + 1].saturating_add(candidates[i].utxo.amount);
    }
    let mut search = ExactSearch {
        candidates: &candidates,
        suffix: &suffix,
        max_inputs,
        picked: Vec::new(),
        trees: Vec::with_capacity(MAX_INPUT_TREES),
        budget: 256,
    };
    search
        .find(0, total)
        .then(|| search.picked.into_iter().cloned().collect())
}

struct ExactSearch<'a> {
    candidates: &'a [&'a WalletUtxo],
    suffix: &'a [u64],
    max_inputs: usize,
    picked: Vec<&'a WalletUtxo>,
    trees: Vec<u16>,
    budget: usize,
}

impl<'a> ExactSearch<'a> {
    fn find(&mut self, start: usize, remaining: u64) -> bool {
        if remaining == 0 {
            return true;
        }
        if self.picked.len() == self.max_inputs
            || self.budget == 0
            || start >= self.candidates.len()
            || self.suffix[start] < remaining
        {
            return false;
        }
        self.budget -= 1;
        let mut prev: Option<(u64, u16)> = None;
        for i in start..self.candidates.len() {
            let utxo = self.candidates[i];
            let amount = utxo.utxo.amount;
            if amount > remaining {
                continue;
            }
            if self.suffix[i] < remaining {
                break;
            }
            let tree = utxo.tree_id();
            if prev == Some((amount, tree)) {
                continue;
            }
            let added_tree = !self.trees.contains(&tree);
            if added_tree && self.trees.len() == MAX_INPUT_TREES {
                continue;
            }
            prev = Some((amount, tree));
            self.picked.push(utxo);
            if added_tree {
                self.trees.push(tree);
            }
            if self.find(i + 1, remaining - amount) {
                return true;
            }
            if added_tree {
                self.trees.pop();
            }
            self.picked.pop();
        }
        false
    }
}

fn validate_payments(payments: &[Payment]) -> Result<u64, WalletError> {
    if payments.is_empty() {
        return Err(WalletError::NoPayments);
    }
    payments.iter().try_fold(0u64, |total, payment| {
        if payment.amount() == 0 {
            return Err(WalletError::AmountZero);
        }
        total
            .checked_add(payment.amount())
            .ok_or_else(|| TransactionError::SelectedBalanceOverflow.into())
    })
}

pub(crate) fn check_v1_size(message: &VersionedMessage) -> Result<(), WalletError> {
    let VersionedMessage::V1(v1) = message else {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    };
    if !TransactionSize::of(v1)?.fits() {
        return Err(WalletError::TransactionTooLarge);
    }
    Ok(())
}

pub(crate) fn merge_expiry() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(MERGE_LIFETIME.as_secs())
}

//! The transactions the wallet builds: registration, deposits, private
//! transfers and withdrawals.
//!
//! Each is returned unsigned, as a version 1 message whose fee payer is the
//! account the application names, which can be a sponsor: the wallet's own
//! account then signs beside it and needs no SOL. The wallet holds no Solana
//! key, so it signs nothing and sends nothing. What it does hold, the
//! nullifier and viewing keys, is what a spend needs: they pick the notes,
//! encrypt the outputs and complete the proof's inputs.
//!
//! A spend is proved by the prover the wallet was opened with, never on the
//! device.

use std::collections::HashSet;

use solana_instruction::{AccountMeta, Instruction};
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{
    compile_message, fetch_asset_id,
    user_registry::{
        build_registration_transaction_sync, fetch_user_record_optional_checked,
        set_merge_encryption_instruction, try_resolve_registered_address,
    },
    ClientError, ComputeBudgetConfig, Rpc, SignedPrivateTransaction, Submission,
};
use spr_instruction::instruction::{
    AssetDeposit, CreateAssociatedTokenAccount, CreateSplInterface, Deposit, DepositAsset,
    DepositSplAccounts, TransactInterfaceTransferAccounts,
};
use spr_interface::pda;
use spr_keypair::{ShieldedAddress, SHIELDED_ADDRESS_LEN};
use spr_transaction::{instructions::transact::ConfidentialTransaction, select_spend, SOL_MINT};
use spr_user_registry_interface::MergeEncryptionScheme;

use crate::{
    error::WalletError,
    types::{
        DepositRequest, PoolAccount, PoolInstruction, ProverAttestation, ReadFrom,
        RegistrationStep, RegistrationTransaction, TransactionSignature, TransferRecipient,
        UnsignedTransaction,
    },
    wallet::Wallet,
};

/// The tree a deposit's notes are appended to: the pool's first, as the
/// SDK's clients default to.
const DEPOSIT_TREE_ID: u16 = 0;

fn parse(address: &str) -> Result<Pubkey, WalletError> {
    address.parse().map_err(|_| WalletError::InvalidAddress {
        address: address.to_string(),
    })
}

fn invalid(reason: &str) -> WalletError {
    WalletError::InvalidRequest {
        reason: reason.to_string(),
    }
}

/// `message` with the accounts that sign it.
fn unsigned(message: &VersionedMessage) -> UnsignedTransaction {
    let signers = usize::from(message.header().num_required_signatures);
    UnsignedTransaction {
        message: message.serialize(),
        signers: message
            .static_account_keys()
            .iter()
            .take(signers)
            .map(ToString::to_string)
            .collect(),
    }
}

/// The transaction of `message` with `signatures` in their signers' slots,
/// as the bytes an RPC or a sponsor takes. A signer without a signature
/// keeps an empty slot, for whoever signs next: a sponsor fills its own.
///
/// Fails when `message` is not a version 1 message, when a signature is not
/// of one of its signers, and when one does not verify: a transaction that
/// would be refused is not handed on.
pub(crate) fn signed_transaction(
    message: &[u8],
    signatures: &[TransactionSignature],
) -> Result<Vec<u8>, WalletError> {
    let parsed: VersionedMessage =
        wincode::deserialize(message).map_err(|_| invalid("not a transaction message"))?;
    if !matches!(parsed, VersionedMessage::V1(_)) {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    }
    let required = usize::from(parsed.header().num_required_signatures);
    let signers = &parsed.static_account_keys()[..required];
    let mut slots = vec![Signature::default(); required];
    for given in signatures {
        let signer = parse(&given.signer)?;
        let slot = signers
            .iter()
            .position(|key| *key == signer)
            .ok_or_else(|| invalid("a signature of an account that does not sign this message"))?;
        let signature = Signature::try_from(given.signature.as_slice())
            .map_err(|_| invalid("a signature is 64 bytes"))?;
        if !signature.verify(signer.as_ref(), message) {
            return Err(invalid("a signature does not verify"));
        }
        slots[slot] = signature;
    }
    let transaction = VersionedTransaction {
        signatures: slots,
        message: parsed,
    };
    wincode::serialize(&transaction).map_err(|_| invalid("the transaction does not serialize"))
}

/// `message` with `leading` in front of its instructions, compiled again
/// for the same payer, blockhash and budget.
fn with_leading(
    message: VersionedMessage,
    leading: Vec<Instruction>,
    budget: ComputeBudgetConfig,
) -> Result<VersionedMessage, WalletError> {
    let VersionedMessage::V1(v1) = &message else {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    };
    let keys = message.static_account_keys();
    let payer = *keys
        .first()
        .ok_or_else(|| invalid("a message without a payer"))?;
    let mut instructions = leading;
    for compiled in message.instructions() {
        let account = |index: &u8| -> Result<AccountMeta, WalletError> {
            let index = usize::from(*index);
            let pubkey = *keys
                .get(index)
                .ok_or_else(|| invalid("an instruction account outside the message"))?;
            Ok(AccountMeta {
                pubkey,
                is_signer: message.is_signer(index),
                is_writable: message
                    .is_maybe_writable_with_reserved_addresses(index, None::<&HashSet<Pubkey>>),
            })
        };
        instructions.push(Instruction {
            program_id: *keys
                .get(usize::from(compiled.program_id_index))
                .ok_or_else(|| invalid("an instruction program outside the message"))?,
            accounts: compiled
                .accounts
                .iter()
                .map(account)
                .collect::<Result<_, _>>()?,
            data: compiled.data.clone(),
        });
    }
    Ok(compile_message(
        &payer,
        &instructions,
        v1.lifetime_specifier,
        budget,
    )?)
}

impl Wallet {
    /// The registration step still missing, with `fee_payer` paying the fee
    /// and the record's rent: the record itself, then its opt-in to merges.
    /// `None` when both are on chain.
    pub(crate) fn registration_step(
        &self,
        fee_payer: &str,
    ) -> Result<Option<RegistrationTransaction>, WalletError> {
        let payer = parse(fee_payer)?;
        if let Some(message) = build_registration_transaction_sync(
            &self.client,
            self.owner,
            &self.address,
            Some(payer),
        )? {
            return Ok(Some(RegistrationTransaction {
                step: RegistrationStep::Register,
                transaction: unsigned(&message),
            }));
        }
        let record = fetch_user_record_optional_checked(&self.client, self.owner)?;
        if !record
            .is_some_and(|record| record.merge_encryption != MergeEncryptionScheme::PoseidonCtrV1)
        {
            return Ok(None);
        }
        let instruction =
            set_merge_encryption_instruction(self.owner, MergeEncryptionScheme::PoseidonCtrV1);
        let message = self.compile(payer, &[instruction])?;
        Ok(Some(RegistrationTransaction {
            step: RegistrationStep::EnableMerging,
            transaction: unsigned(&message),
        }))
    }

    /// Whether the pool has registered `mint`: a deposit of a mint it has
    /// not must create its entry first.
    pub(crate) fn asset_registered(&self, mint: &str) -> Result<bool, WalletError> {
        match fetch_asset_id(&self.client, parse(mint)?) {
            Ok(_) => Ok(true),
            Err(ClientError::SplAssetNotRegistered { .. }) => Ok(false),
            Err(failure) => Err(failure.into()),
        }
    }

    /// The pool's instructions that deposit `deposits` from `depositor`'s
    /// public funds into this wallet's private balance: the entry creation
    /// each asks for, then the one `deposit`.
    fn deposit_instructions(
        &self,
        depositor: Pubkey,
        deposits: &[DepositRequest],
    ) -> Result<Vec<Instruction>, WalletError> {
        // Wallet scans find default-ring outputs by the recipient's signing key.
        let view_tag = self
            .address
            .confidential_view_tag()
            .map_err(ClientError::from)?;
        let owner = self.address.owner_hash().map_err(ClientError::from)?;
        let mut instructions = Vec::new();
        let mut entries = Vec::with_capacity(deposits.len());
        for request in deposits {
            if request.amount == 0 {
                return Err(invalid("a deposit of nothing"));
            }
            let asset = match (&request.mint, &request.token_program) {
                (None, None) => DepositAsset::Sol,
                (None, Some(_)) => return Err(invalid("SOL has no token program")),
                (Some(_), None) => return Err(invalid("a token deposit names its token program")),
                (Some(mint), Some(token_program)) => {
                    let mint = parse(mint)?;
                    let token_program = parse(token_program)?;
                    if request.create_interface {
                        instructions.push(
                            CreateSplInterface {
                                authority: depositor,
                                mint,
                                token_program,
                            }
                            .instruction(),
                        );
                    }
                    DepositAsset::Spl(DepositSplAccounts {
                        mint,
                        user_token: pda::associated_token_address_with_program(
                            &depositor,
                            &mint,
                            &token_program,
                        ),
                        token_program,
                    })
                }
            };
            entries.push(AssetDeposit {
                asset,
                view_tag,
                owner,
                amount: request.amount,
                memo: None,
            });
        }
        instructions.push(
            Deposit {
                tree: pda::tree(DEPOSIT_TREE_ID),
                depositor,
                deposits: entries,
            }
            .instruction()
            .map_err(|failure| invalid(&failure.to_string()))?,
        );
        Ok(instructions)
    }

    /// A deposit into this wallet's private balance, from `depositor`'s
    /// public funds (this wallet's own account when `None`), with
    /// `fee_payer` paying the fee. The depositor signs beside the fee payer.
    pub(crate) fn deposit(
        &self,
        fee_payer: &str,
        depositor: Option<&str>,
        deposits: &[DepositRequest],
    ) -> Result<UnsignedTransaction, WalletError> {
        let payer = parse(fee_payer)?;
        let depositor = depositor.map(parse).transpose()?.unwrap_or(self.owner);
        let instructions = self.deposit_instructions(depositor, deposits)?;
        Ok(unsigned(&self.compile(payer, &instructions)?))
    }

    /// The pool's `deposit` of one asset from `depositor` into this wallet's
    /// private balance, as an instruction: for a depositor that runs it
    /// inside a transaction of its own, as a multisig does.
    pub(crate) fn deposit_instruction(
        &self,
        depositor: &str,
        deposit: &DepositRequest,
    ) -> Result<PoolInstruction, WalletError> {
        if deposit.create_interface {
            return Err(invalid(
                "one instruction cannot create the pool's entry too",
            ));
        }
        let mut instructions =
            self.deposit_instructions(parse(depositor)?, std::slice::from_ref(deposit))?;
        let instruction = instructions
            .pop()
            .ok_or_else(|| invalid("a deposit of nothing"))?;
        Ok(PoolInstruction {
            program: instruction.program_id.to_string(),
            accounts: instruction
                .accounts
                .iter()
                .map(|account| PoolAccount {
                    address: account.pubkey.to_string(),
                    signer: account.is_signer,
                    writable: account.is_writable,
                })
                .collect(),
            data: instruction.data,
        })
    }

    /// Where a private transfer goes. An account must be registered. A
    /// shielded address needs no registration, but when its account did
    /// register, the registry's keys must be these: a stale or altered copy
    /// would send to keys nobody holds.
    fn transfer_target(
        &self,
        recipient: &TransferRecipient,
    ) -> Result<ShieldedAddress, WalletError> {
        match recipient {
            TransferRecipient::Account { address } => {
                try_resolve_registered_address(&self.client, parse(address)?)?
                    .map(|resolved| resolved.address)
                    .ok_or(WalletError::RecipientNotRegistered)
            }
            TransferRecipient::Shielded { address } => {
                let bytes: &[u8; SHIELDED_ADDRESS_LEN] = address
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::InvalidShieldedAddress)?;
                let shielded = ShieldedAddress::from_bytes(bytes)
                    .map_err(|_| WalletError::InvalidShieldedAddress)?;
                let account = shielded
                    .solana_address()
                    .map_err(|_| WalletError::InvalidShieldedAddress)?;
                match try_resolve_registered_address(&self.client, account)? {
                    Some(registered) if registered.address != shielded => {
                        Err(WalletError::RecipientKeysMismatch)
                    }
                    _ => Ok(shielded),
                }
            }
        }
    }

    /// The notes of `asset` that cover `amount`, from a read made now that
    /// starts from `from`, in a transaction `payer` pays for.
    fn spend(
        &self,
        from: &ReadFrom,
        payer: Pubkey,
        asset: Pubkey,
        amount: u64,
    ) -> Result<ConfidentialTransaction, WalletError> {
        if amount == 0 {
            return Err(invalid("a transfer of nothing"));
        }
        if !self.can_prove() {
            return Err(WalletError::NoProver);
        }
        let read = self.scan(from)?;
        let inputs = select_spend(read.scan.spendable.utxos(), asset, amount)?;
        Ok(ConfidentialTransaction::new(inputs, payer)?)
    }

    /// Encrypts and proves `transaction`, and returns its message with
    /// `leading` in front of the pool's instruction.
    fn prove(
        &self,
        transaction: ConfidentialTransaction,
        settlement_transfers: Vec<TransactInterfaceTransferAccounts>,
        payer: Pubkey,
        leading: Vec<Instruction>,
    ) -> Result<UnsignedTransaction, WalletError> {
        let signed = SignedPrivateTransaction {
            transaction: transaction.encrypt(&self.keys)?,
            settlement_transfers,
        };
        let proved = Submission::new(&signed, payer, &self.nullifier_key)
            .finish_unsigned_sync(&self.client)?;
        let message = if leading.is_empty() {
            proved.message
        } else {
            with_leading(proved.message, leading, self.client.compute_budget())?
        };
        Ok(unsigned(&message))
    }

    /// A private transfer of `amount` of `mint` (SOL when `None`) to
    /// `recipient`, with `fee_payer` paying the fee and the pool's charge.
    /// Only the sender and the recipient can read it.
    pub(crate) fn transfer(
        &self,
        from: &ReadFrom,
        fee_payer: &str,
        recipient: &TransferRecipient,
        mint: Option<&str>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        let payer = parse(fee_payer)?;
        let asset = mint.map(parse).transpose()?.unwrap_or(SOL_MINT);
        // Refused before the read and the proof.
        let to = self.transfer_target(recipient)?;
        let mut transaction = self.spend(from, payer, asset, amount)?;
        if asset == SOL_MINT {
            transaction.transfer_sol(&to, amount)?;
        } else {
            transaction.transfer(&to, asset, amount)?;
        }
        self.prove(transaction, Vec::new(), payer, Vec::new())
    }

    /// A withdrawal of `amount` of `mint` (SOL when `None`) from the private
    /// balance to the public account `recipient`: destination, asset and
    /// amount are public. A token goes to the recipient's associated token
    /// account under `token_program`, which `fee_payer` creates first when
    /// it does not exist.
    pub(crate) fn withdraw(
        &self,
        from: &ReadFrom,
        fee_payer: &str,
        recipient: &str,
        mint: Option<&str>,
        token_program: Option<&str>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        let payer = parse(fee_payer)?;
        let recipient = parse(recipient)?;
        let asset = mint.map(parse).transpose()?.unwrap_or(SOL_MINT);
        let token_program = token_program.map(parse).transpose()?;
        let leading = match (asset == SOL_MINT, token_program) {
            (true, None) => Vec::new(),
            (true, Some(_)) => return Err(invalid("SOL has no token program")),
            (false, None) => return Err(invalid("a token withdrawal names its token program")),
            (false, Some(token_program)) => vec![CreateAssociatedTokenAccount {
                payer,
                owner: recipient,
                mint: asset,
                token_program,
            }
            .instruction()],
        };
        let mut transaction = self.spend(from, payer, asset, amount)?;
        let settlement = transaction.withdraw_to(asset, amount, recipient, token_program)?;
        self.prove(transaction, vec![settlement], payer, leading)
    }

    /// The view tags of the outputs the pool's transactions in `signature`
    /// made, base58: what tells a transfer's other party apart.
    pub(crate) fn output_view_tags(&self, signature: &str) -> Result<Vec<String>, WalletError> {
        let signature: Signature = signature
            .parse()
            .map_err(|_| invalid("not a transaction signature"))?;
        let found = self
            .client
            .get_shielded_transactions_by_signature(signature, None)?;
        Ok(found
            .transactions
            .iter()
            .flat_map(|indexed| &indexed.transaction.output_slots)
            .map(|slot| bs58::encode(slot.view_tag).into_string())
            .collect())
    }

    /// Asks the prover to attest now, against the policy the wallet was
    /// opened with: what a spend does before it sends the prover anything.
    pub(crate) fn attest_prover(&self) -> Result<ProverAttestation, WalletError> {
        let attested = self.prover().ok_or(WalletError::NoProver)?.attest()?;
        Ok(ProverAttestation {
            platform: format!("{:?}", attested.platform),
            image: attested
                .image_id
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        })
    }

    /// `instructions` as a version 1 message `payer` pays for, at a
    /// blockhash read now.
    fn compile(
        &self,
        payer: Pubkey,
        instructions: &[Instruction],
    ) -> Result<VersionedMessage, WalletError> {
        let (blockhash, _) = self.client.get_latest_blockhash()?;
        Ok(compile_message(
            &payer,
            instructions,
            blockhash,
            ComputeBudgetConfig::for_instruction_count(instructions.len()),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use solana_instruction::AccountMeta;

    use super::*;

    /// An instruction shaped as the pool's `transact` is: the payer written
    /// and signing, an owner that only signs, and accounts that do neither.
    fn spend(payer: Pubkey, owner: Pubkey) -> Instruction {
        Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(Pubkey::new_unique(), false),
                AccountMeta::new_readonly(Pubkey::new_unique(), false),
                AccountMeta::new_readonly(owner, true),
            ],
            data: vec![16, 1, 2, 3],
        }
    }

    #[test]
    fn a_leading_instruction_is_compiled_in_as_if_it_had_been_there() {
        let payer = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let recipient = Pubkey::new_unique();
        // Any blockhash, the same for both.
        let blockhash = Default::default();
        let budget = ComputeBudgetConfig::new(450_000);
        let create = CreateAssociatedTokenAccount {
            payer,
            owner: recipient,
            mint: Pubkey::new_unique(),
            token_program: pda::spl_token_program_id(),
        }
        .instruction();
        let spend = spend(payer, owner);

        let alone =
            compile_message(&payer, std::slice::from_ref(&spend), blockhash, budget).unwrap();
        let together =
            compile_message(&payer, &[create.clone(), spend], blockhash, budget).unwrap();

        let rebuilt = with_leading(alone, vec![create], budget).unwrap();
        assert_eq!(rebuilt.serialize(), together.serialize());
        // The payer and the owner still sign, and only they.
        assert_eq!(
            unsigned(&rebuilt).signers,
            [payer.to_string(), owner.to_string()]
        );
        assert_eq!(rebuilt.header().num_readonly_signed_accounts, 1);
    }
}

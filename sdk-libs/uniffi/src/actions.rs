//! The transactions the wallet builds: registration, private transfers and
//! withdrawals, each as the SDK builds it.
//!
//! Each is returned unsigned, as a version 1 message whose fee payer is the
//! account the application names, which can be a sponsor: the wallet's own
//! account then signs beside it and needs no SOL. The wallet holds no Solana
//! key, so it signs nothing and sends nothing. What it does hold, the
//! nullifier and viewing keys, is what a spend needs: they pick the UTXOs,
//! encrypt the outputs and complete the proof's inputs.
//!
//! A spend is proved by the prover the wallet was opened with, never on the
//! device.

use solana_address::Address;
use solana_message::VersionedMessage;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{
    compile_message,
    prover::tee::{v1::Platform, AttestedProver},
    user_registry::{
        build_registration_transaction_sync, fetch_user_record_optional_checked,
        set_merge_encryption_instruction, try_resolve_registered_address,
    },
    ClientError, ComputeBudgetConfig, Rpc, SignedPrivateTransaction, Submission,
};
use spr_instruction::instruction::TransactInterfaceTransferAccounts;
use spr_keypair::{ShieldedAddress, SHIELDED_ADDRESS_LEN};
use spr_transaction::{
    instructions::transact::ConfidentialTransaction, select_spend, TransactionError, SOL_MINT,
};
use spr_user_registry_interface::MergeEncryptionScheme;

use crate::{
    error::WalletError,
    types::{
        parse_address, ProverAttestation, RegistrationStep, RegistrationTransaction,
        TransactionSignature, TransferRecipient, UnsignedTransaction,
    },
    wallet::Wallet,
};

fn invalid(reason: &str) -> WalletError {
    WalletError::InvalidRequest {
        reason: reason.to_string(),
    }
}

/// `message` with the accounts that sign it and the last block height its
/// blockhash lets it land at.
fn unsigned(message: &VersionedMessage, last_valid_block_height: u64) -> UnsignedTransaction {
    let signers = usize::from(message.header().num_required_signatures);
    UnsignedTransaction {
        message: message.serialize(),
        signers: message
            .static_account_keys()
            .iter()
            .take(signers)
            .map(ToString::to_string)
            .collect(),
        last_valid_block_height,
    }
}

/// The transaction of `message` with `signatures` in their signers' slots,
/// as the bytes an RPC or a sponsor takes. A signer without a signature
/// keeps an empty slot, for whoever signs next: a sponsor fills its own.
///
/// Fails when `message` is not exactly one well-formed version 1 message,
/// when a signature is not of one of its signers, and when one does not
/// verify: a transaction that would be refused is not handed on.
pub(crate) fn signed_transaction(
    message: &[u8],
    signatures: &[TransactionSignature],
) -> Result<Vec<u8>, WalletError> {
    let parsed: VersionedMessage =
        wincode::deserialize(message).map_err(|_| invalid("not a transaction message"))?;
    if !matches!(parsed, VersionedMessage::V1(_)) {
        return Err(ClientError::UnsupportedTransactionVersion.into());
    }
    // The reader takes a message with bytes after it, and one whose header
    // counts more signers than it has accounts. The transaction carries the
    // message as it serializes, so that is what the signatures must be of.
    parsed
        .sanitize()
        .map_err(|_| invalid("not a well-formed transaction message"))?;
    if parsed.serialize() != message {
        return Err(invalid("bytes beside the transaction message"));
    }
    let required = usize::from(parsed.header().num_required_signatures);
    let signers = parsed
        .static_account_keys()
        .get(..required)
        .ok_or_else(|| invalid("a message with fewer accounts than signers"))?;
    let mut slots = vec![Signature::default(); required];
    for given in signatures {
        let signer = parse_address(&given.signer)?;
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

impl Wallet {
    /// The registration step still missing, with `fee_payer` paying the fee
    /// and the record's rent: the record itself, then its opt-in to merges.
    /// `None` when both are on chain.
    pub(crate) fn registration_step(
        &self,
        fee_payer: &str,
    ) -> Result<Option<RegistrationTransaction>, WalletError> {
        let payer = parse_address(fee_payer)?;
        if let Some(mut message) = build_registration_transaction_sync(
            &self.client,
            self.owner,
            &self.address,
            Some(payer),
        )? {
            // The SDK returns the message without the height its blockhash
            // is good until. So the message is given a blockhash read here,
            // with the height that came in the same answer: the two are of
            // one block, which two requests need not be.
            let (blockhash, last_valid_block_height) = self.client.get_latest_blockhash()?;
            message.set_recent_blockhash(blockhash);
            return Ok(Some(RegistrationTransaction {
                step: RegistrationStep::Register,
                transaction: unsigned(&message, last_valid_block_height),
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
        let (blockhash, last_valid_block_height) = self.client.get_latest_blockhash()?;
        let message = compile_message(
            &payer,
            &[instruction],
            blockhash,
            ComputeBudgetConfig::for_instruction_count(1),
        )?;
        Ok(Some(RegistrationTransaction {
            step: RegistrationStep::EnableMerging,
            transaction: unsigned(&message, last_valid_block_height),
        }))
    }

    /// Where a private transfer goes: the shielded address the user registry
    /// publishes for an account, or the one the application gives.
    fn transfer_target(
        &self,
        recipient: &TransferRecipient,
    ) -> Result<ShieldedAddress, WalletError> {
        match recipient {
            TransferRecipient::Account { address } => {
                try_resolve_registered_address(&self.client, parse_address(address)?)?
                    .map(|resolved| resolved.address)
                    .ok_or(WalletError::RecipientNotRegistered)
            }
            TransferRecipient::Shielded { address } => {
                let bytes: &[u8; SHIELDED_ADDRESS_LEN] = address
                    .as_slice()
                    .try_into()
                    .map_err(|_| WalletError::InvalidShieldedAddress)?;
                ShieldedAddress::from_bytes(bytes).map_err(|_| WalletError::InvalidShieldedAddress)
            }
        }
    }

    /// The UTXOs of `asset` that cover `amount`, from a read made now, in a
    /// transaction `payer` pays for.
    fn spend(
        &self,
        payer: Address,
        asset: Address,
        amount: u64,
    ) -> Result<ConfidentialTransaction, WalletError> {
        if amount == 0 {
            return Err(invalid("a transfer of nothing"));
        }
        if !self.can_prove() {
            return Err(WalletError::NoProver);
        }
        let scan = self.scan()?;
        let inputs = select_spend(scan.spendable.utxos(), asset, amount).map_err(|failure| {
            match failure {
                // Holding none of the asset is holding too little of it.
                TransactionError::NoSpendableBalance { .. } => WalletError::InsufficientBalance {
                    requested: amount,
                    available: 0,
                },
                failure => failure.into(),
            }
        })?;
        Ok(ConfidentialTransaction::new(inputs, payer)?)
    }

    /// Encrypts and proves `transaction`, and returns its message.
    fn prove(
        &self,
        transaction: ConfidentialTransaction,
        settlement_transfers: Vec<TransactInterfaceTransferAccounts>,
        payer: Address,
    ) -> Result<UnsignedTransaction, WalletError> {
        let signed = SignedPrivateTransaction {
            transaction: transaction.encrypt(&self.keys)?,
            settlement_transfers,
        };
        let proved = Submission::new(&signed, payer, &self.nullifier_key)
            .finish_unsigned_sync(&self.client)?;
        Ok(unsigned(&proved.message, proved.last_valid_block_height))
    }

    /// A private transfer of `amount` of `mint` (SOL when `None`) to
    /// `recipient`, with `fee_payer` paying the fee and the pool's charge.
    /// Only the sender and the recipient can read it.
    pub(crate) fn transfer(
        &self,
        fee_payer: &str,
        recipient: &TransferRecipient,
        mint: Option<&str>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        let payer = parse_address(fee_payer)?;
        let asset = mint.map(parse_address).transpose()?.unwrap_or(SOL_MINT);
        // Refused before the read and the proof.
        let to = self.transfer_target(recipient)?;
        let mut transaction = self.spend(payer, asset, amount)?;
        if asset == SOL_MINT {
            transaction.transfer_sol(&to, amount)?;
        } else {
            transaction.transfer(&to, asset, amount)?;
        }
        self.prove(transaction, Vec::new(), payer)
    }

    /// A withdrawal of `amount` of `mint` (SOL when `None`) from the private
    /// balance to the public account `recipient`: destination, asset and
    /// amount are public. A token goes to the recipient's associated token
    /// account under `token_program`. That account must exist, and nothing
    /// here checks that it does: the pool refuses the transaction if not.
    pub(crate) fn withdraw(
        &self,
        fee_payer: &str,
        recipient: &str,
        mint: Option<&str>,
        token_program: Option<&str>,
        amount: u64,
    ) -> Result<UnsignedTransaction, WalletError> {
        let payer = parse_address(fee_payer)?;
        let recipient = parse_address(recipient)?;
        let asset = mint.map(parse_address).transpose()?.unwrap_or(SOL_MINT);
        let token_program = token_program.map(parse_address).transpose()?;
        match (asset == SOL_MINT, token_program) {
            (true, Some(_)) => return Err(invalid("SOL has no token program")),
            (false, None) => return Err(invalid("a token withdrawal names its token program")),
            _ => {}
        }
        let mut transaction = self.spend(payer, asset, amount)?;
        let settlement = transaction.withdraw_to(asset, amount, recipient, token_program)?;
        self.prove(transaction, vec![settlement], payer)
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
        // A wire v2 prover runs in an AWS Nitro Enclave; a v1 prover names its platform.
        let (platform, image_id) = match &attested {
            AttestedProver::V1(prover) => (prover.platform, &prover.image_id),
            AttestedProver::V2(prover) => (Platform::AwsNitro, &prover.image_id),
        };
        Ok(ProverAttestation {
            platform: platform.as_str().to_string(),
            image: image_id.iter().map(|byte| format!("{byte:02x}")).collect(),
        })
    }
}

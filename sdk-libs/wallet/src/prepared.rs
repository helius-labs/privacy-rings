//! A transaction the wallet built, until it is signed and sent.

use solana_instruction::Instruction;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{compile_message, ClientError, ComputeBudgetConfig, Rpc, UnsignedMessage};

use crate::{
    asset::parse_pubkey,
    cache::CachedOutput,
    error::{invalid, WalletError},
    operation::{Operation, OutputOpening},
    submission::checked_signature,
    wallet::Wallet,
};

/// A transaction the wallet built and, where needed, proved, awaiting
/// signatures.
///
/// Each of [`Self::signers`] signs [`Self::message`] with Ed25519, in order.
/// [`Self::operation`] and [`Self::fee_payer`] are what to show the user
/// before signing.
pub struct PreparedTransaction {
    /// Unique per wallet: the key of the UTXOs a spend reserves.
    pub(crate) id: u64,
    pub(crate) operation: Operation,
    pub(crate) message: VersionedMessage,
    pub(crate) last_valid_block_height: u64,
    /// Nullifiers of the UTXOs it spends; empty unless it is a spend.
    pub(crate) spends: Vec<[u8; 32]>,
    /// Output slots of a spend, in proof order. Empty for any other transaction.
    pub(crate) openings: Vec<OutputOpening>,
    pub(crate) cached_output: Option<CachedOutput>,
    pub(crate) cache_inputs: Vec<CachedOutput>,
}

impl PreparedTransaction {
    /// What it does, with what it moves and to whom.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn operation(&self) -> Operation {
        self.operation.clone()
    }

    /// The base58 account that pays the network fee: the first signer.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn fee_payer(&self) -> String {
        self.signer_keys()[0].to_string()
    }

    /// The last block height at which the message can still land. Past it,
    /// `refresh` gives it a new blockhash without a new proof.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn last_valid_block_height(&self) -> u64 {
        self.last_valid_block_height
    }

    /// The serialized Solana message every signer signs with Ed25519.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn message(&self) -> Vec<u8> {
        self.message.serialize()
    }

    /// Total priority fee in lamports, added to the base transaction fee.
    /// Read from the prepared message header; zero when unset.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn priority_fee_lamports(&self) -> u64 {
        match &self.message {
            VersionedMessage::V1(message) => message.config.priority_fee.unwrap_or(0),
            _ => 0,
        }
    }

    /// Base58 public keys that must sign, in signature order. The first is
    /// the fee payer, whose signature is the transaction signature.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn signers(&self) -> Vec<String> {
        self.signer_keys().iter().map(ToString::to_string).collect()
    }

    /// The accounts that sign, the fee payer first.
    pub(crate) fn signer_keys(&self) -> &[Pubkey] {
        let required = usize::from(self.message.header().num_required_signatures);
        &self.message.static_account_keys()[..required]
    }

    /// Predicted output of a cache-targeted merge; persist with the transaction.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn cached_output(&self) -> Option<CachedOutput> {
        self.cached_output.clone()
    }

    /// Output slots of a spend, in proof order, including padding. Empty
    /// unless this is a spend. Do not log them.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(sync, getter))]
    pub fn output_openings(&self) -> Vec<OutputOpening> {
        self.openings.clone()
    }

    /// The transaction with `signatures` in their signers' slots: the bytes
    /// an RPC or a sponsor takes, for an application that sends it itself.
    ///
    /// A signer without a signature keeps an empty slot for whoever signs
    /// next, as a sponsor does. Fails on a signature of an account that does
    /// not sign the message, and on one that does not verify.
    #[cfg_attr(feature = "frb", flutter_rust_bridge::frb(ignore))]
    pub fn signed_transaction(
        &self,
        signatures: Vec<TransactionSignature>,
    ) -> Result<Vec<u8>, WalletError> {
        let message = self.message();
        let signers = self.signer_keys();
        let mut slots = vec![Signature::default(); signers.len()];
        for given in &signatures {
            let signer = parse_pubkey(&given.signer)?;
            let slot = signers
                .iter()
                .position(|key| *key == signer)
                .ok_or_else(|| invalid("a signature of an account that does not sign"))?;
            slots[slot] = checked_signature(&signer, &message, &given.signature)?;
        }
        let transaction = VersionedTransaction {
            signatures: slots,
            message: self.message.clone(),
        };
        wincode::serialize(&transaction).map_err(|_| invalid("the transaction does not serialize"))
    }
}

/// One signer's signature of a prepared transaction's message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "frb", flutter_rust_bridge::frb(ignore))]
pub struct TransactionSignature {
    /// The signer, one of [`PreparedTransaction::signers`], base58.
    pub signer: String,
    /// Its Ed25519 signature of [`PreparedTransaction::message`], 64 bytes.
    pub signature: Vec<u8>,
}

impl Wallet {
    /// Apply the call's fee or the wallet default before signing. The header
    /// is not part of the proof, so this also works after proving.
    pub(crate) fn with_priority_fee(
        &self,
        mut message: VersionedMessage,
        priority_fee_lamports: Option<u64>,
    ) -> Result<VersionedMessage, WalletError> {
        let Some(fee) = self.priority_fee(priority_fee_lamports) else {
            return Ok(message);
        };
        let VersionedMessage::V1(v1) = &mut message else {
            return Err(ClientError::UnsupportedTransactionVersion.into());
        };
        v1.config.priority_fee = Some(fee);
        Ok(message)
    }

    /// The call's priority fee, or the wallet's default.
    pub(crate) fn priority_fee(&self, given: Option<u64>) -> Option<u64> {
        given.or(self.settings.priority_fee)
    }

    /// A message with `instructions`, paid by this account. Its blockhash is
    /// set by [`Self::pending`].
    pub(crate) fn message(
        &self,
        instructions: &[Instruction],
    ) -> Result<VersionedMessage, WalletError> {
        Ok(compile_message(
            &self.owner,
            instructions,
            Default::default(),
            ComputeBudgetConfig::for_instruction_count(instructions.len()),
        )?)
    }

    /// `message` with the latest blockhash, set last so that it is as young
    /// as it can be when the application gets it.
    pub(crate) fn pending(
        &self,
        operation: Operation,
        mut message: VersionedMessage,
    ) -> Result<PreparedTransaction, WalletError> {
        let (blockhash, last_valid_block_height) = self.client.get_latest_blockhash()?;
        message.set_recent_blockhash(blockhash);
        Ok(self.proved(
            operation,
            UnsignedMessage {
                message,
                last_valid_block_height,
            },
        ))
    }

    /// A message the SDK proved and built with the latest blockhash, fetched
    /// after proving.
    pub(crate) fn proved(
        &self,
        operation: Operation,
        unsigned: UnsignedMessage,
    ) -> PreparedTransaction {
        PreparedTransaction {
            id: self.reservations().next_id(),
            operation,
            message: unsigned.message,
            last_valid_block_height: unsigned.last_valid_block_height,
            spends: Vec::new(),
            openings: Vec::new(),
            cached_output: None,
            cache_inputs: Vec::new(),
        }
    }

    /// `pending` with a new blockhash and the same proof, for an approval that
    /// outlived [`PreparedTransaction::last_valid_block_height`]. Signatures
    /// over the old message do not apply to the new one.
    ///
    /// The proof stays valid while the trees still hold the roots it was built
    /// on: a state tree keeps its last 500 roots, about its last 500
    /// transactions, and a nullifier tree its last 100 batch roots. After that
    /// the program rejects the proof as stale, and the spend is prepared again.
    ///
    /// A refreshed spend reserves its UTXOs again until its new last valid
    /// block height, and fails when a spend prepared since holds one.
    pub fn refresh(
        &self,
        pending: &PreparedTransaction,
    ) -> Result<PreparedTransaction, WalletError> {
        self.check_cached_transaction(pending)?;
        if self.held_by_another(pending)? {
            return Err(invalid(
                "another prepared transaction holds this one's UTXOs; prepare it again",
            ));
        }
        let mut refreshed = self.pending(pending.operation.clone(), pending.message.clone())?;
        refreshed.cached_output = pending.cached_output.clone();
        refreshed.cache_inputs = pending.cache_inputs.clone();
        refreshed.openings = pending.openings.clone();
        if !pending.spends.is_empty() {
            refreshed = self.reserve(refreshed, pending.spends.clone())?;
        }
        if refreshed.id != pending.id {
            self.release(pending);
        }
        Ok(refreshed)
    }
}

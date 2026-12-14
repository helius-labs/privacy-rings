//! A transaction the wallet built, until it is signed and sent.

use sha2::{Digest, Sha256};
use solana_instruction::Instruction;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use spr_client::{compile_message, ComputeBudgetConfig, Rpc, UnsignedMessage};

use crate::{
    asset::parse_pubkey,
    cache::CachedOutput,
    error::{invalid, WalletError},
    operation::{Operation, OutputOpening},
    submission::{checked_signature, Sent},
    wallet::{lock, Origin, Wallet},
};

/// A transaction the wallet built and, where needed, proved, awaiting
/// signatures.
///
/// Each of [`Self::signers`] signs [`Self::message`] with Ed25519, in order.
/// [`Self::operation`] and [`Self::fee_payer`] are what to show the user
/// before signing.
pub struct PreparedTransaction {
    /// The wallet that prepared it.
    pub(crate) origin: Origin,
    pub(crate) operation: Operation,
    pub(crate) message: VersionedMessage,
    pub(crate) last_valid_block_height: u64,
    /// Nullifiers of the UTXOs it reserves: the inputs of a spend or a merge.
    pub(crate) spends: Vec<[u8; 32]>,
    /// Output slots of a spend, in proof order. Empty for any other transaction.
    pub(crate) openings: Vec<OutputOpening>,
    pub(crate) cached_output: Option<CachedOutput>,
    pub(crate) cache_inputs: Vec<CachedOutput>,
    /// Whether it may have gone out before: sent without an outcome, signed
    /// for the application to send, or restored.
    pub(crate) sent: Sent,
}

impl PreparedTransaction {
    /// What it does, with what it moves and to whom.
    pub fn operation(&self) -> Operation {
        self.operation.clone()
    }

    /// The base58 account that pays the network fee: the first signer.
    pub fn fee_payer(&self) -> String {
        self.signer_keys()[0].to_string()
    }

    /// The last block height at which the message can still land. Past it,
    /// `refresh` gives it a new blockhash without a new proof.
    pub fn last_valid_block_height(&self) -> u64 {
        self.last_valid_block_height
    }

    /// The serialized Solana message every signer signs with Ed25519.
    pub fn message(&self) -> Vec<u8> {
        self.message.serialize()
    }

    /// Total priority fee in lamports, added to the base transaction fee.
    /// Read from the prepared message header; zero when unset.
    pub fn priority_fee_lamports(&self) -> u64 {
        match &self.message {
            VersionedMessage::V1(message) => message.config.priority_fee.unwrap_or(0),
            _ => 0,
        }
    }

    /// Base58 public keys that must sign, in signature order. The first is
    /// the fee payer, whose signature is the transaction signature.
    pub fn signers(&self) -> Vec<String> {
        self.signer_keys().iter().map(ToString::to_string).collect()
    }

    /// What it is whatever its blockhash, which a refresh changes: the key
    /// of the UTXOs it reserves.
    pub(crate) fn key(&self) -> [u8; 32] {
        let mut message = self.message.clone();
        message.set_recent_blockhash(Default::default());
        Sha256::digest(message.serialize()).into()
    }

    /// The accounts that sign, the fee payer first.
    pub(crate) fn signer_keys(&self) -> &[Pubkey] {
        let required = usize::from(self.message.header().num_required_signatures);
        &self.message.static_account_keys()[..required]
    }

    /// Predicted output of a cache-targeted merge; persist with the transaction.
    pub fn cached_output(&self) -> Option<CachedOutput> {
        self.cached_output.clone()
    }

    /// Output slots of a spend, in proof order, including padding. Empty
    /// unless this is a spend. Do not log them.
    pub fn output_openings(&self) -> Vec<OutputOpening> {
        self.openings.clone()
    }

    /// The transaction with `signatures` in their signers' slots: the bytes
    /// an RPC or a sponsor takes, for an application that sends it itself.
    ///
    /// A signer without a signature keeps an empty slot for whoever signs
    /// next, as a sponsor does. Fails on a signature of an account that does
    /// not sign the message, and on one that does not verify.
    ///
    /// The transaction may go out from here on: when the chain refuses a
    /// later [`Wallet::submit`] of it, only its history tells its outcome.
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
        let bytes = wincode::serialize(&transaction)
            .map_err(|_| invalid("the transaction does not serialize"))?;
        *lock(&self.sent) = true;
        Ok(bytes)
    }
}

/// A message with `instructions`, paid by `payer`. Its blockhash is set by
/// [`Wallet::pending`].
pub(crate) fn message(
    payer: &Pubkey,
    instructions: &[Instruction],
) -> Result<VersionedMessage, WalletError> {
    Ok(compile_message(
        payer,
        instructions,
        Default::default(),
        ComputeBudgetConfig::for_instruction_count(instructions.len()),
    )?)
}

/// One signer's signature of a prepared transaction's message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionSignature {
    /// The signer, one of [`PreparedTransaction::signers`], base58.
    pub signer: String,
    /// Its Ed25519 signature of [`PreparedTransaction::message`], 64 bytes.
    pub signature: Vec<u8>,
}

impl Wallet {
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

    /// `unsigned` as a prepared transaction that has not been sent.
    pub(crate) fn proved(
        &self,
        operation: Operation,
        unsigned: UnsignedMessage,
    ) -> PreparedTransaction {
        self.prepared(operation, unsigned, false)
    }

    /// `unsigned` as a prepared transaction, which may have gone out if
    /// `sent`.
    pub(crate) fn prepared(
        &self,
        operation: Operation,
        unsigned: UnsignedMessage,
        sent: bool,
    ) -> PreparedTransaction {
        let state = lock(&self.sent).of(&unsigned.message);
        if sent {
            *lock(&state) = true;
        }
        PreparedTransaction {
            origin: self.origin,
            operation,
            sent: state,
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
    /// A refreshed spend holds the UTXOs of `pending`, as `pending` still
    /// does: until its new last valid block height, and no shorter than
    /// before. An outcome or a release of either frees them for both. It
    /// fails when a spend prepared since holds one.
    ///
    /// A refresh to the same blockhash returns the same transaction. To
    /// another one it returns another transaction: one sent of `pending`
    /// keeps its own outcome, which [`Self::confirm`] reads.
    pub fn refresh(
        &self,
        pending: &PreparedTransaction,
    ) -> Result<PreparedTransaction, WalletError> {
        self.own(pending)?;
        pending.check_unexpired()?;
        if !pending.cache_inputs.is_empty() {
            self.cached_utxos(&pending.cache_inputs)?;
        }
        let mut refreshed = self.pending(pending.operation.clone(), pending.message.clone())?;
        refreshed.cached_output = pending.cached_output.clone();
        refreshed.cache_inputs = pending.cache_inputs.clone();
        refreshed.openings = pending.openings.clone();
        if !pending.spends.is_empty() {
            refreshed = self.reserve_again(pending, refreshed)?;
        }
        Ok(refreshed)
    }
}

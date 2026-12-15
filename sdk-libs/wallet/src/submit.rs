use std::{thread::sleep, time::Duration};

use solana_commitment_config::CommitmentConfig;
use solana_signature::Signature;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_status_client_types::TransactionStatus;
use spr_client::{BlockingIndexer, BlockingRpc, ClientError, IndexerPollConfig, Rpc};

use crate::{
    error::{client_message, settles_the_send, WalletError},
    pending::{
        signer_keys, verify_all_signatures, verify_ed25519, PendingId, PendingState,
        ReconcileTarget, SubmittingGuard, TransactionOutcome,
    },
    wallet::Wallet,
};

enum RpcCheck {
    Settled(Result<u64, WalletError>),
    NotConfirmed(String),
}

enum ReconcileStep {
    PollRpc {
        signature: Signature,
        last_valid_block_height: Option<u64>,
    },
    PollIndexer {
        signature: Signature,
        slot: u64,
    },
}

impl<R: BlockingRpc, I: BlockingIndexer> Wallet<R, I> {
    /// Verify `signatures`, broadcast through the configured RPC, and reconcile
    /// the outcome. Invalid signatures leave the entry in `Prepared`.
    pub fn submit(
        &self,
        id: PendingId,
        signatures: &[Signature],
    ) -> Result<TransactionOutcome, WalletError> {
        let (transaction, signature, last_valid_block_height, needs_indexing) = {
            let mut state = self.state();
            let entry = state
                .pending
                .get_mut(&id)
                .ok_or(WalletError::UnknownPendingTransaction)?;
            let PendingState::Prepared {
                message,
                last_valid_block_height,
            } = &entry.state
            else {
                return Err(WalletError::InvalidPendingState(
                    "transaction has already been submitted or exported",
                ));
            };
            let checked = verify_all_signatures(message, signatures)?;
            let signature = checked[0];
            let height = *last_valid_block_height;
            let transaction = VersionedTransaction {
                signatures: checked,
                message: message.clone(),
            };
            let needs_indexing = entry.needs_indexing;
            entry.state = PendingState::Submitting;
            (transaction, signature, height, needs_indexing)
        };
        let guard = SubmittingGuard::new(self, id, signature, last_valid_block_height);

        match self.client.send_and_confirm(transaction) {
            Ok((_, status)) if status.satisfies_commitment(CommitmentConfig::confirmed()) => {
                guard.disarm();
                match confirmed_slot(status) {
                    Ok(slot) => self.finish_confirmed(Some(id), signature, slot, needs_indexing),
                    Err(chain_err) => {
                        self.state().settle(id);
                        Err(chain_err)
                    }
                }
            }
            Err(failure) if settles_the_send(&failure) => {
                guard.disarm();
                let err: WalletError = failure.into();
                if err == WalletError::UtxosAlreadySpent {
                    self.state().settle(id);
                } else {
                    self.state().pending.remove(&id);
                }
                Err(err)
            }
            Ok(_) | Err(_) => {
                drop(guard);
                self.reconcile_submitted(
                    Some(id),
                    signature,
                    Some(last_valid_block_height),
                    needs_indexing,
                )
            }
        }
    }

    /// Reconcile a pending transaction, externally broadcast transaction, or
    /// raw signature against RPC history and the indexer. Blockhash expiry
    /// alone never establishes failure or releases reserved inputs.
    pub fn reconcile(
        &self,
        target: impl Into<ReconcileTarget>,
    ) -> Result<TransactionOutcome, WalletError> {
        let (id, step, needs_indexing) = match target.into() {
            ReconcileTarget::Pending(id) => {
                let state = self.state();
                let entry = state
                    .pending
                    .get(&id)
                    .ok_or(WalletError::UnknownPendingTransaction)?;
                let step = match entry.state {
                    PendingState::Submitted {
                        signature,
                        last_valid_block_height,
                    } => ReconcileStep::PollRpc {
                        signature,
                        last_valid_block_height: Some(last_valid_block_height),
                    },
                    PendingState::Confirmed { signature, slot } => {
                        ReconcileStep::PollIndexer { signature, slot }
                    }
                    _ => {
                        return Err(WalletError::InvalidPendingState(
                            "transaction is not in Submitted or Confirmed state",
                        ));
                    }
                };
                (Some(id), step, entry.needs_indexing)
            }
            ReconcileTarget::External { id, signature } => {
                let mut state = self.state();
                let entry = state
                    .pending
                    .get_mut(&id)
                    .ok_or(WalletError::UnknownPendingTransaction)?;
                let step = match &entry.state {
                    PendingState::Prepared {
                        message,
                        last_valid_block_height,
                    }
                    | PendingState::External {
                        message,
                        last_valid_block_height,
                    } => {
                        if !verify_ed25519(
                            &signer_keys(message)[0],
                            &message.serialize(),
                            &signature,
                        ) {
                            return Err(WalletError::SignatureInvalid);
                        }
                        let height = *last_valid_block_height;
                        entry.state = PendingState::Submitted {
                            signature,
                            last_valid_block_height: height,
                        };
                        ReconcileStep::PollRpc {
                            signature,
                            last_valid_block_height: Some(height),
                        }
                    }
                    PendingState::Submitted {
                        signature: existing,
                        last_valid_block_height,
                    } if *existing == signature => ReconcileStep::PollRpc {
                        signature,
                        last_valid_block_height: Some(*last_valid_block_height),
                    },
                    PendingState::Confirmed {
                        signature: existing,
                        slot,
                    } if *existing == signature => ReconcileStep::PollIndexer {
                        signature,
                        slot: *slot,
                    },
                    PendingState::Submitted { .. } | PendingState::Confirmed { .. } => {
                        return Err(WalletError::SignatureInvalid);
                    }
                    PendingState::Preparing | PendingState::Submitting => {
                        return Err(WalletError::InvalidPendingState(
                            "transaction cannot be reconciled externally in its current state",
                        ));
                    }
                };
                (Some(id), step, entry.needs_indexing)
            }
            ReconcileTarget::Signature {
                signature,
                last_valid_block_height,
                needs_indexing,
            } => (
                None,
                ReconcileStep::PollRpc {
                    signature,
                    last_valid_block_height,
                },
                needs_indexing,
            ),
        };
        match step {
            ReconcileStep::PollRpc {
                signature,
                last_valid_block_height,
            } => self.reconcile_submitted(id, signature, last_valid_block_height, needs_indexing),
            ReconcileStep::PollIndexer { signature, slot } => {
                self.finish_confirmed(id, signature, slot, needs_indexing)
            }
        }
    }

    fn reconcile_submitted(
        &self,
        id: Option<PendingId>,
        signature: Signature,
        last_valid_block_height: Option<u64>,
        needs_indexing: bool,
    ) -> Result<TransactionOutcome, WalletError> {
        let poll = self.client.indexer_config().poll;
        let mut last_reason = String::new();
        for delay in attempts(&poll) {
            if !delay.is_zero() {
                sleep(delay);
            }
            match self.check_rpc_history(signature) {
                RpcCheck::Settled(Ok(slot)) => {
                    return self.finish_confirmed(id, signature, slot, needs_indexing);
                }
                RpcCheck::Settled(Err(chain_err)) => {
                    if let Some(id) = id {
                        self.state().settle(id);
                    }
                    return Err(chain_err);
                }
                RpcCheck::NotConfirmed(reason) => last_reason = reason,
            }
            if last_valid_block_height.is_some_and(|height| {
                self.client
                    .get_block_height()
                    .is_ok_and(|current| current > height)
            }) {
                break;
            }
        }
        Ok(TransactionOutcome::Unknown {
            signature,
            reason: last_reason,
        })
    }

    fn finish_confirmed(
        &self,
        id: Option<PendingId>,
        signature: Signature,
        slot: u64,
        needs_indexing: bool,
    ) -> Result<TransactionOutcome, WalletError> {
        if !needs_indexing {
            if let Some(id) = id {
                self.state().settle(id);
            }
            return Ok(TransactionOutcome::Confirmed { signature, slot });
        }
        if let Some(id) = id {
            if let Some(entry) = self.state().pending.get_mut(&id) {
                entry.state = PendingState::Confirmed { signature, slot };
            }
        }
        let poll = self.client.indexer_config().poll;
        for delay in attempts(&poll) {
            if !delay.is_zero() {
                sleep(delay);
            }
            match self.is_indexed_in_slot(signature, slot) {
                Ok(true) => {
                    if let Some(id) = id {
                        self.state().settle(id);
                    }
                    return Ok(TransactionOutcome::Indexed { signature, slot });
                }
                Ok(false) => {}
                Err(failure) if self.client.indexer().should_retry(&failure) => {}
                Err(_) => break,
            }
        }
        Ok(TransactionOutcome::PendingIndexing { signature, slot })
    }

    fn check_rpc_history(&self, signature: Signature) -> RpcCheck {
        let status = self
            .client
            .get_signature_statuses_with_history(vec![signature])
            .map(|statuses| statuses.into_iter().next().flatten());
        match status {
            Ok(Some(status)) if status.satisfies_commitment(CommitmentConfig::confirmed()) => {
                RpcCheck::Settled(confirmed_slot(status))
            }
            Ok(Some(_)) => RpcCheck::NotConfirmed("landed but not confirmed".to_string()),
            Ok(None) => RpcCheck::NotConfirmed("transaction not found in RPC history".to_string()),
            Err(failure) => RpcCheck::NotConfirmed(client_message(&failure)),
        }
    }

    fn is_indexed_in_slot(&self, signature: Signature, slot: u64) -> Result<bool, ClientError> {
        let response = self
            .client
            .get_shielded_transactions_by_signature(signature, None)?;
        Ok(response.transactions.iter().any(|event| {
            let tx = &event.transaction;
            tx.tx_signature == signature && tx.slot == slot && slot <= response.context.slot
        }))
    }
}

fn confirmed_slot(status: TransactionStatus) -> Result<u64, WalletError> {
    match status.err {
        None => Ok(status.slot),
        Some(failure) => Err(ClientError::SolanaRpcTransaction {
            operation: "process_transaction",
            source: failure.into(),
        }
        .into()),
    }
}

fn attempts(poll: &IndexerPollConfig) -> impl Iterator<Item = Duration> + '_ {
    std::iter::once(Duration::ZERO).chain(poll.backoff())
}

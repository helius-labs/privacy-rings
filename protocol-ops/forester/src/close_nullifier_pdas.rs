use std::{
    sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
    time::Duration,
};

use crate::config::ForesterConfig;
use crate::photon::{NullifierQueueElement, PhotonClient, PAGE_LIMIT};
use crate::transaction::{
    compile_message, sign_transaction, transaction_size, ComputeBudgetConfig, TransactionSize,
};
use anyhow::{anyhow, bail, Result};
use solana_account::Account;
use solana_commitment_config::CommitmentConfig;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signature::Signature;
use solana_signer::Signer;
use spr_interface::{pda, NullifierPda};
use spr_protocol_instructions::{CloseNullifierPdas, CLOSE_NULLIFIER_PDAS_HEAP_SIZE};
use spr_smart_account_client::{execute_sync_ix, smart_account_pda};
use spr_tree::TreeAccount;

/// Header budget used both when sizing and submitting `close_nullifier_pdas`
/// transactions so capacity measurement matches the exact wire transaction
/// (Squads `execute_sync` exceeds the default 32 KiB heap above 54 PDAs; 64 KiB
/// fits a full 57-PDA batch cleanly).
pub const CLOSE_COMPUTE_BUDGET: ComputeBudgetConfig =
    ComputeBudgetConfig::for_instruction_count(1).with_heap_size(CLOSE_NULLIFIER_PDAS_HEAP_SIZE);

pub const MULTIPLE_ACCOUNTS_CHUNK: usize = 100;

/// Canonical number of nullifier PDAs packed into one v1 close transaction
/// (64-address ceiling minus 7 fixed Squads + SPP accounts).
pub const CLOSES_PER_TRANSACTION: u64 = 57;

/// Largest multiple of [`CLOSES_PER_TRANSACTION`] within Photon's page limit
/// (`17 * 57 = 969`) so dense windows emit only full 57-PDA transactions and
/// preserve the protocol's at-cost reimbursement schedule.
pub const SCAN_WINDOW_SIZE: u64 = (PAGE_LIMIT / CLOSES_PER_TRANSACTION) * CLOSES_PER_TRANSACTION;

const _: () = assert!(
    SCAN_WINDOW_SIZE == 969
        && SCAN_WINDOW_SIZE <= PAGE_LIMIT
        && SCAN_WINDOW_SIZE.is_multiple_of(CLOSES_PER_TRANSACTION)
);

/// Consecutive completely failed windows after which a pass yields early and
/// saves a resume cursor so an RPC or Photon outage does not walk every
/// remaining window while still allowing good windows behind a bad head to run.
const MAX_CONSECUTIVE_FAILED_WINDOWS: usize = 3;

/// Upper bound on exponential backoff between failed watch passes.
pub const MAX_ERROR_BACKOFF_SECS: u64 = 300;

pub struct CloseNullifierPdasOptions {
    pub tree: Pubkey,
    pub settings: Pubkey,
    pub account_index: u8,
    /// Optional explicit starting Photon queue sequence (1-based). Bypasses
    /// the `live_nullifier_pdas` shortcut so trees with older undercounted
    /// PDAs can be repaired.
    pub from_seq: Option<u64>,
}

/// On-chain tree fields needed to plan and bound nullifier PDA cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseTreeState {
    pub close_before_index: u64,
    pub queue_next_index: u64,
    pub live_nullifier_pdas: u64,
    pub paused: bool,
}

impl CloseTreeState {
    pub fn from_tree(account: &mut TreeAccount<'_>) -> Self {
        let paused = account.is_paused();
        let live_nullifier_pdas = account.live_nullifier_pdas();
        let close_before_index = account.close_before_index();
        let queue_next_index = account.nullifier_tree().queue_next_index;
        Self {
            close_before_index,
            queue_next_index,
            live_nullifier_pdas,
            paused,
        }
    }

    /// Exact count of open nullifier PDAs below `close_before_index`.
    ///
    /// Queue sequences start at 1 and the program rejects closing any PDA with
    /// `queue_index >= close_before_index`, so every queued nullifier at or
    /// above `close_before_index.max(1)` is still open. Subtracting those
    /// unclosable PDAs from `live_nullifier_pdas` leaves the exact count of
    /// open PDAs currently eligible for closing.
    pub fn closable_open_pdas(self) -> u64 {
        let first_unclosable = self.close_before_index.max(1);
        let unclosable_open = self.queue_next_index.saturating_sub(first_unclosable);
        self.live_nullifier_pdas.saturating_sub(unclosable_open)
    }
}

/// Starting sequence for one pass over `[start, end)`.
///
/// Closing oldest-first keeps open closable PDAs in `[end - closable, end)`.
/// When holes exist earlier in history, `lookback` widens the span; when the
/// previous pass yielded early after consecutive failures, `resume_from`
/// resumes past the failing range instead of retrying the same head forever.
pub fn scan_start(end: u64, closable: u64, lookback: u64, resume_from: Option<u64>) -> u64 {
    let natural = end.saturating_sub(lookback.max(closable)).max(1);
    resume_from
        .filter(|&seq| seq >= natural && seq < end)
        .unwrap_or(natural)
}

/// Lookback span to retain after a pass over `[start, end)`.
///
/// Doubles whenever no PDAs were closed and the span has not yet covered
/// `[1, end)` — including after a failed pass, so a failing window near
/// `close_before_index` cannot prevent widening backward to discover older open
/// PDAs.
/// Resets to 0 once PDAs are closed or the entire `[1, end)` range was covered.
pub fn next_lookback(end: u64, closable: u64, lookback: u64, closed: u64) -> u64 {
    let span = lookback.max(closable);
    if closed > 0 || span >= end.saturating_sub(1) {
        0
    } else {
        span.saturating_mul(2)
    }
}

/// Exponential backoff between failed watch passes, capped at
/// [`MAX_ERROR_BACKOFF_SECS`].
pub fn error_backoff(poll_interval: Duration, consecutive_error_passes: u32) -> Duration {
    if consecutive_error_passes == 0 {
        return poll_interval;
    }
    let shift = consecutive_error_passes.saturating_sub(1).min(5);
    let ceiling = poll_interval.max(Duration::from_secs(MAX_ERROR_BACKOFF_SECS));
    poll_interval.saturating_mul(1u32 << shift).min(ceiling)
}

/// Outcome of one cleanup pass used to choose the watch loop's next sleep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PassSummary {
    pub closed: u64,
    pub failed: bool,
    pub paused: bool,
    pub full_range_scanned: bool,
    pub scanned_before_index: u64,
}

/// Decide whether one-shot cleanup should run another pass (`Ok(true)`), finish
/// cleanly (`Ok(false)`), or fail (`Err`).
pub fn oneshot_should_continue(
    summary: PassSummary,
    next_state: CloseTreeState,
    lookback: u64,
) -> Result<bool> {
    if lookback > 0 {
        return Ok(true);
    }
    let remaining = next_state.closable_open_pdas();
    if remaining == 0 {
        return Ok(false);
    }
    // If `close_before_index` advanced while this pass ran, newly eligible PDAs
    // above `scanned_before_index` were not covered yet — keep going.
    if next_state.close_before_index > summary.scanned_before_index {
        return Ok(true);
    }
    if summary.full_range_scanned && summary.closed == 0 {
        bail!(
            "nullifier PDA cleanup scanned all sequences below close_before_index {} with {remaining} closable PDAs still open",
            summary.scanned_before_index
        );
    }
    Ok(true)
}

/// Compute the sleep duration after one watch pass and update the consecutive
/// `stuck` counter. Empty widening passes (`lookback > 0`) continue immediately
/// without resetting `stuck`, so backoff still escalates when a failing old
/// batch is reached again on the next widening cycle.
pub fn watch_delay(
    summary: PassSummary,
    lookback: u64,
    poll_interval: Duration,
    stuck: &mut u32,
) -> Duration {
    if summary.closed > 0 {
        *stuck = 0;
        if summary.failed {
            poll_interval
        } else {
            Duration::ZERO
        }
    } else if summary.failed || summary.full_range_scanned {
        *stuck = stuck.saturating_add(1);
        error_backoff(poll_interval, *stuck)
    } else if lookback > 0 {
        Duration::ZERO
    } else {
        *stuck = 0;
        poll_interval
    }
}

/// The forester smart account: the vault at `account_index` is the tree's
/// `forester_authority`, and `member` signs the outer transaction, pays its
/// fee, and receives the close reimbursement.
#[derive(Clone, Copy, Debug)]
pub struct ForesterSmartAccount {
    pub settings: Pubkey,
    pub account_index: u8,
    pub member: Pubkey,
}

impl ForesterSmartAccount {
    pub fn vault(&self) -> Pubkey {
        smart_account_pda(&self.settings, self.account_index).0
    }
}

pub struct CloseNullifierPdasBatch {
    pub tree: Pubkey,
    pub forester: ForesterSmartAccount,
    pub nullifiers: Vec<[u8; 32]>,
}

impl CloseNullifierPdasBatch {
    pub fn inner_instruction(&self) -> Instruction {
        CloseNullifierPdas {
            authority: self.forester.vault(),
            tree: self.tree,
            reimbursement_recipient: self.forester.member,
            nullifiers: self.nullifiers.clone(),
        }
        .instruction()
    }

    pub fn instruction(&self) -> Instruction {
        execute_sync_ix(
            &self.forester.settings,
            self.forester.account_index,
            &[self.forester.member],
            &[self.inner_instruction()],
        )
    }

    /// Compile the v1 close message with the exact header budget (including the
    /// 64 KiB heap request Squads needs for full 57-PDA batches) used on chain.
    pub fn compile_message(&self, blockhash: Hash) -> Result<VersionedMessage> {
        compile_message(
            &self.forester.member,
            &[self.instruction()],
            blockhash,
            CLOSE_COMPUTE_BUDGET,
        )
        .map_err(|err| anyhow!("compile close-nullifier-pdas message: {err}"))
    }

    /// Wire bytes and account count with the same header budget used to submit.
    pub fn size(&self) -> Result<TransactionSize> {
        transaction_size(
            &self.forester.member,
            &[self.instruction()],
            CLOSE_COMPUTE_BUDGET,
        )
        .map_err(|err| anyhow!("measure close-nullifier-pdas transaction: {err}"))
    }

    pub fn fits(&self) -> Result<bool> {
        Ok(self.size()?.fits())
    }

    fn submit(&self, rpc: &RpcClient, member: &Keypair) -> Result<Signature> {
        let blockhash = rpc
            .get_latest_blockhash()
            .map_err(|err| anyhow!("fetch latest blockhash: {err}"))?;
        let message = self.compile_message(blockhash)?;
        let signers: Vec<&dyn Signer> = vec![member];
        let transaction = sign_transaction(message, &signers)
            .map_err(|err| anyhow!("sign close-nullifier-pdas transaction: {err}"))?;
        rpc.send_and_confirm_transaction(&transaction)
            .map_err(|err| anyhow!("close {} nullifier PDAs: {err}", self.nullifiers.len()))
    }
}

pub fn plan_batches(
    tree: Pubkey,
    forester: ForesterSmartAccount,
    nullifiers: &[[u8; 32]],
) -> Result<Vec<CloseNullifierPdasBatch>> {
    if nullifiers.is_empty() {
        return Ok(Vec::new());
    }

    let capacity = nullifier_pda_capacity(tree, forester)?;
    Ok(nullifiers
        .chunks(capacity)
        .map(|chunk| CloseNullifierPdasBatch {
            tree,
            forester,
            nullifiers: chunk.to_vec(),
        })
        .collect())
}

/// Compute the worst-case nullifier PDA capacity once per plan. Message size depends
/// on the number of unique accounts, not their key bytes, so deterministic
/// unique nullifier PDA PDAs avoid re-deriving and re-serializing the growing batch
/// for every queued nullifier.
fn nullifier_pda_capacity(tree: Pubkey, forester: ForesterSmartAccount) -> Result<usize> {
    let mut nullifiers = Vec::new();
    for sequence in 0..=u8::MAX as u64 {
        let mut nullifier = [0u8; 32];
        nullifier[24..].copy_from_slice(&sequence.to_be_bytes());
        nullifiers.push(nullifier);
        let candidate = CloseNullifierPdasBatch {
            tree,
            forester,
            nullifiers: nullifiers.clone(),
        };
        if candidate.fits()? {
            continue;
        }
        let capacity = nullifiers.len().saturating_sub(1);
        if capacity == 0 {
            bail!("a single nullifier PDA does not fit in one transaction");
        }
        return Ok(capacity);
    }
    bail!("transaction limits did not bound nullifier PDA account count")
}

pub fn retain_open_accounts(
    nullifiers: &[[u8; 32]],
    accounts: &[Option<Account>],
) -> Result<Vec<[u8; 32]>> {
    if nullifiers.len() != accounts.len() {
        bail!(
            "rpc returned {} accounts for {} nullifier PDAs",
            accounts.len(),
            nullifiers.len()
        );
    }
    let program_id = pda::shielded_pool_program_id();
    Ok(nullifiers
        .iter()
        .zip(accounts)
        .filter(|(_, account)| {
            account.as_ref().is_some_and(|account| {
                account.owner == program_id && NullifierPda::read_from(&account.data).is_some()
            })
        })
        .map(|(nullifier, _)| *nullifier)
        .collect())
}

pub fn collect_queued_pages(
    start_seq: u64,
    end_seq: u64,
    mut fetch_page: impl FnMut(u64, u64) -> Result<Vec<NullifierQueueElement>>,
) -> Result<Vec<NullifierQueueElement>> {
    let mut elements = Vec::new();
    let mut next_seq = start_seq;
    while next_seq < end_seq {
        let limit = (end_seq - next_seq).min(PAGE_LIMIT);
        let page = fetch_page(next_seq, limit)?;
        let returned =
            u64::try_from(page.len()).map_err(|_| anyhow!("photon page length exceeds u64"))?;
        if returned > limit {
            bail!("photon returned {returned} queued nullifiers after sequence {next_seq}, requested at most {limit}");
        }
        for element in page {
            if element.seq != next_seq {
                bail!(
                    "queued nullifier sequence gap: expected {next_seq}, photon returned {}",
                    element.seq
                );
            }
            elements.push(element);
            next_seq = next_seq
                .checked_add(1)
                .ok_or_else(|| anyhow!("queued nullifier sequence overflow"))?;
        }
        if returned < limit {
            break;
        }
    }
    Ok(elements)
}

pub(crate) fn stopped(stop: &Receiver<()>) -> bool {
    !matches!(stop.try_recv(), Err(TryRecvError::Empty))
}

pub(crate) fn wait_stop(stop: &Receiver<()>, duration: Duration) -> bool {
    !matches!(stop.recv_timeout(duration), Err(RecvTimeoutError::Timeout))
}

/// Shared nullifier-PDA closer driven by `forester run` and
/// `forester close-nullifier-pdas`.
pub struct CloseRunner<'a> {
    pub rpc_url: &'a str,
    pub photon: &'a PhotonClient,
    pub member: &'a Keypair,
    pub forester: ForesterSmartAccount,
    pub tree: Pubkey,
    pub poll_secs: u64,
}

impl CloseRunner<'_> {
    /// Watch and close reclaimable nullifier PDAs until the `stop` channel
    /// disconnects (used by the background thread inside `forester run --watch`).
    pub fn watch(&self, stop: &Receiver<()>) {
        let rpc =
            RpcClient::new_with_commitment(self.rpc_url.to_string(), CommitmentConfig::confirmed());
        let poll_interval = Duration::from_secs(self.poll_secs);
        let mut lookback = 0u64;
        let mut resume_from = None;
        let mut stuck = 0u32;

        while !stopped(stop) {
            let wait = self.watch_step(
                &rpc,
                stop,
                poll_interval,
                &mut lookback,
                &mut resume_from,
                &mut stuck,
            );
            if wait_stop(stop, wait) {
                break;
            }
        }
    }

    fn watch_step(
        &self,
        rpc: &RpcClient,
        stop: &Receiver<()>,
        poll_interval: Duration,
        lookback: &mut u64,
        resume_from: &mut Option<u64>,
        stuck: &mut u32,
    ) -> Duration {
        match self.pass(rpc, stop, lookback, resume_from, None) {
            Ok(summary) => watch_delay(summary, *lookback, poll_interval, stuck),
            Err(error) => {
                *stuck = stuck.saturating_add(1);
                crate::metrics::count_failure("close_nullifier_pdas");
                tracing::warn!(
                    err = %format_args!("{error:#}"),
                    "close-nullifier-pdas pass failed; backing off"
                );
                error_backoff(poll_interval, *stuck)
            }
        }
    }

    /// Run cleanup to completion in one-shot mode, stopping early if `stop`
    /// disconnects. Returns an error if cleanup was incomplete due to a paused
    /// tree, window/batch failure, Photon lag, or unresolved closable PDAs
    /// after scanning the entire history below an unchanged `close_before_index`.
    pub fn run_once(&self, from_seq: Option<u64>, stop: &Receiver<()>) -> Result<u64> {
        let rpc =
            RpcClient::new_with_commitment(self.rpc_url.to_string(), CommitmentConfig::confirmed());
        let mut lookback = 0u64;
        let mut resume_from = None;
        let mut total_closed = 0u64;

        loop {
            if stopped(stop) {
                break;
            }
            let summary = self.pass(&rpc, stop, &mut lookback, &mut resume_from, from_seq)?;
            total_closed += summary.closed;

            if stopped(stop) {
                break;
            }
            if summary.paused {
                bail!("tree {} is paused; cannot close nullifier PDAs", self.tree);
            }
            if summary.failed {
                bail!("nullifier PDA cleanup encountered errors after closing {total_closed} PDAs");
            }
            if from_seq.is_some() {
                break;
            }
            let next_state = read_close_tree_state(&rpc, self.tree)?;
            if !oneshot_should_continue(summary, next_state, lookback)? {
                break;
            }
        }

        Ok(total_closed)
    }

    fn pass(
        &self,
        rpc: &RpcClient,
        stop: &Receiver<()>,
        lookback: &mut u64,
        resume_from: &mut Option<u64>,
        from_seq: Option<u64>,
    ) -> Result<PassSummary> {
        let state = read_close_tree_state(rpc, self.tree)?;
        let closable = state.closable_open_pdas();
        if from_seq.is_none() && closable == 0 {
            *lookback = 0;
            *resume_from = None;
            return Ok(PassSummary {
                scanned_before_index: state.close_before_index,
                ..Default::default()
            });
        }
        if state.paused {
            *lookback = 0;
            *resume_from = None;
            tracing::info!(tree = %self.tree, "tree is paused; skipping nullifier PDA cleanup");
            return Ok(PassSummary {
                paused: true,
                scanned_before_index: state.close_before_index,
                ..Default::default()
            });
        }

        let end = state.close_before_index;
        let (mut start, covers_history) = match from_seq {
            Some(seq) => {
                let start = seq.max(1);
                (start, start == 1)
            }
            None => (
                scan_start(end, closable, *lookback, *resume_from),
                scan_start(end, closable, *lookback, None) == 1,
            ),
        };
        let (mut closed, mut failed) = (0u64, false);
        let mut failed_windows = 0usize;
        let mut stopped_early = false;

        while start < end && !stopped(stop) {
            let next = start.saturating_add(SCAN_WINDOW_SIZE).min(end);
            let (window_closed, window_failed) = self
                .close_window(rpc, start, next, stop)
                .unwrap_or_else(|err| {
                    crate::metrics::count_failure("close_nullifier_pdas");
                    tracing::warn!(start, end = next, "close window failed: {err:#}");
                    (0, true)
                });
            closed += window_closed;
            failed |= window_failed;
            failed_windows = if window_failed && window_closed == 0 {
                failed_windows + 1
            } else {
                0
            };
            start = next;
            if failed_windows >= MAX_CONSECUTIVE_FAILED_WINDOWS {
                stopped_early = true;
                break;
            }
        }

        *resume_from = if stopped_early && start < end {
            Some(start)
        } else {
            None
        };
        if from_seq.is_none() && resume_from.is_none() {
            *lookback = next_lookback(end, closable, *lookback, closed);
        }

        Ok(PassSummary {
            closed,
            failed,
            paused: false,
            full_range_scanned: covers_history && resume_from.is_none() && !stopped(stop),
            scanned_before_index: end,
        })
    }

    fn close_window(
        &self,
        rpc: &RpcClient,
        start: u64,
        end: u64,
        stop: &Receiver<()>,
    ) -> Result<(u64, bool)> {
        let expected = usize::try_from(end.saturating_sub(start))
            .map_err(|_| anyhow!("window length exceeds usize"))?;
        let elements = collect_queued_pages(start, end, |start_seq, limit| {
            self.photon
                .get_nullifier_queue_elements(self.tree, Some(start_seq), limit)
                .map(|response| response.elements)
                .map_err(|err| {
                    anyhow!("fetch queued nullifiers from photon at sequence {start_seq}: {err}")
                })
        })?;
        if elements.len() < expected {
            bail!(
                "photon has not indexed queued nullifiers through {end} (got {} of {expected} from {start})",
                elements.len()
            );
        }

        let candidates: Vec<[u8; 32]> = elements.into_iter().map(|el| el.value.0).collect();
        let open = retain_open_nullifier_pdas(rpc, self.tree, &candidates)?;
        if open.is_empty() {
            return Ok((0, false));
        }

        let batches = plan_batches(self.tree, self.forester, &open)?;
        let tree_label = self.tree.to_string();
        let (mut closed, mut failed) = (0u64, false);

        for batch in &batches {
            if stopped(stop) {
                break;
            }
            match submit_race_tolerant(rpc, self.member, batch) {
                Ok(count) => {
                    let count = count as u64;
                    closed += count;
                    crate::metrics::count_nullifier_pdas_closed(&tree_label, count);
                }
                Err(err) => {
                    failed = true;
                    crate::metrics::count_failure("close_nullifier_pdas");
                    tracing::warn!(start, end, "close batch failed: {err:#}");
                }
            }
        }

        Ok((closed, failed))
    }
}

pub fn run(config: &ForesterConfig, opts: CloseNullifierPdasOptions) -> Result<()> {
    let photon = PhotonClient::new(config.photon_url.clone())?;
    let member = config.signer()?;
    let forester = ForesterSmartAccount {
        settings: opts.settings,
        account_index: opts.account_index,
        member: member.pubkey(),
    };

    tracing::info!(
        tree = %opts.tree,
        member = %forester.member,
        vault = %forester.vault(),
        "forester close-nullifier-pdas"
    );

    let runner = CloseRunner {
        rpc_url: &config.rpc_url,
        photon: &photon,
        member: &member,
        forester,
        tree: opts.tree,
        poll_secs: 0,
    };
    let (_stop_tx, stop_rx) = mpsc::channel::<()>();
    let closed_total = runner.run_once(opts.from_seq, &stop_rx)?;
    tracing::info!(closed_total, "forester close-nullifier-pdas complete");
    Ok(())
}

/// Submit a planned batch, replanning if some or all PDAs are already closed
/// when a submission error occurs.
fn submit_race_tolerant(
    rpc: &RpcClient,
    member: &Keypair,
    planned: &CloseNullifierPdasBatch,
) -> Result<usize> {
    let mut batch = CloseNullifierPdasBatch {
        tree: planned.tree,
        forester: planned.forester,
        nullifiers: planned.nullifiers.clone(),
    };
    loop {
        let err = match batch.submit(rpc, member) {
            Ok(signature) => {
                let closed = batch.nullifiers.len();
                tracing::info!(%signature, nullifier_pdas = closed, "closed nullifier PDAs");
                return Ok(closed);
            }
            Err(err) => err,
        };
        let open = retain_open_nullifier_pdas(rpc, batch.tree, &batch.nullifiers)?;
        if open.len() == batch.nullifiers.len() {
            return Err(err);
        }
        tracing::info!(
            already_closed = batch.nullifiers.len() - open.len(),
            remaining = open.len(),
            "nullifier PDAs already closed; replanning batch"
        );
        if open.is_empty() {
            return Ok(0);
        }
        batch.nullifiers = open;
    }
}

fn read_close_tree_state(rpc: &RpcClient, tree: Pubkey) -> Result<CloseTreeState> {
    let mut data = rpc
        .get_account_with_commitment(&tree, CommitmentConfig::confirmed())
        .map_err(|err| anyhow!("fetch tree account {tree}: {err}"))?
        .value
        .ok_or_else(|| anyhow!("tree account not found: {tree}"))?
        .data;
    let mut account = TreeAccount::from_bytes(&mut data, tree.to_bytes())
        .map_err(|err| anyhow!("parse tree account {tree}: {err:?}"))?;
    Ok(CloseTreeState::from_tree(&mut account))
}

fn retain_open_nullifier_pdas(
    rpc: &RpcClient,
    tree: Pubkey,
    nullifiers: &[[u8; 32]],
) -> Result<Vec<[u8; 32]>> {
    let mut open = Vec::with_capacity(nullifiers.len());
    for chunk in nullifiers.chunks(MULTIPLE_ACCOUNTS_CHUNK) {
        let addresses: Vec<Pubkey> = chunk
            .iter()
            .map(|nullifier| pda::nullifier_pda(&tree, nullifier).0)
            .collect();
        let accounts = rpc
            .get_multiple_accounts(&addresses)
            .map_err(|err| anyhow!("fetch nullifier PDA accounts: {err}"))?;
        open.extend(retain_open_accounts(chunk, &accounts)?);
    }
    Ok(open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::{json, Value};
    use spr_interface::state::{
        default_tree_fees, discriminator::TREE_ACCOUNT_DISCRIMINATOR, nullifier_tree_params,
    };
    use spr_tree::UTXO_TREE_HEIGHT;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
    };

    #[test]
    fn resumed_scan_preserves_backoff_to_cap() {
        let payer = Keypair::new();
        let tree = Pubkey::new_unique();
        let settings = Pubkey::new_unique();
        let pool = pda::shielded_pool_program_id();
        // Four 969-element windows over [1, 3877): the first three windows
        // ([1, 2908)) always fail short in Photon while the fourth ([2908, 3877))
        // is already closed, leaving `closable = 2907`.
        let close_before_index = 1 + 4 * SCAN_WINDOW_SIZE;
        let failing_end = 1 + 3 * SCAN_WINDOW_SIZE;
        let live_pdas = 3 * SCAN_WINDOW_SIZE;

        let mut tree_data = vec![0u8; TreeAccount::account_size()];
        {
            let mut parsed = TreeAccount::init(
                &mut tree_data,
                TREE_ACCOUNT_DISCRIMINATOR,
                UTXO_TREE_HEIGHT as u8,
                tree.to_bytes(),
                0,
                nullifier_tree_params(),
                default_tree_fees(),
            )
            .unwrap();
            parsed.nullifier_tree().close_before_index = close_before_index;
            parsed.nullifier_tree().queue_next_index = close_before_index;
            parsed.record_nullifier_pdas_created(live_pdas);
        }
        let encoded_tree = STANDARD.encode(&tree_data);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let server_done = Arc::clone(&done);
        let server = thread::spawn(move || {
            while !server_done.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                        content_length = size.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; content_length];
                reader.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let method = req["method"].as_str().unwrap();
                let params = &req["params"];

                let resp = match method {
                    "getAccountInfo" => json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "context": { "slot": 1 },
                            "value": {
                                "lamports": 10_000_000_000u64,
                                "owner": pool.to_string(),
                                "executable": false,
                                "rentEpoch": 0,
                                "data": [&encoded_tree, "base64"],
                                "space": tree_data.len(),
                            }
                        }
                    }),
                    "getNullifierQueueElements" => {
                        let start_seq = params["startSeq"].as_u64().unwrap();
                        let limit = params["limit"].as_u64().unwrap();
                        let elements: Vec<Value> = if start_seq < failing_end {
                            // Short page: forces each of the first three windows to fail.
                            Vec::new()
                        } else {
                            let end = start_seq.saturating_add(limit).min(close_before_index);
                            (start_seq..end)
                                .map(|seq| {
                                    let mut nf = [0u8; 32];
                                    nf[24..].copy_from_slice(&seq.to_be_bytes());
                                    json!({
                                        "seq": seq,
                                        "value": bs58::encode(nf).into_string(),
                                    })
                                })
                                .collect()
                        };
                        json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": { "context": { "slot": 1 }, "elements": elements }
                        })
                    }
                    "getMultipleAccounts" => {
                        // Fourth window is already closed.
                        let count = params[0].as_array().unwrap().len();
                        json!({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": { "context": { "slot": 1 }, "value": vec![Value::Null; count] }
                        })
                    }
                    other => panic!("unexpected RPC method: {other}"),
                };

                let body = resp.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });

        let rpc = RpcClient::new_with_commitment(url.clone(), CommitmentConfig::confirmed());
        let photon = PhotonClient::new(url.clone()).unwrap();
        let runner = CloseRunner {
            rpc_url: &url,
            photon: &photon,
            member: &payer,
            forester: ForesterSmartAccount {
                settings,
                account_index: 0,
                member: payer.pubkey(),
            },
            tree,
            poll_secs: 10,
        };
        let (_stop_tx, stop_rx) = mpsc::channel::<()>();
        let poll_interval = Duration::from_secs(10);
        let mut lookback = 0u64;
        let mut resume_from = None;
        let mut stuck = 0u32;

        let mut waits = Vec::new();
        for _ in 0..6 {
            waits.push(runner.watch_step(
                &rpc,
                &stop_rx,
                poll_interval,
                &mut lookback,
                &mut resume_from,
                &mut stuck,
            ));
        }
        done.store(true, Ordering::Relaxed);
        server.join().unwrap();

        assert_eq!(
            waits,
            vec![
                Duration::from_secs(10),
                Duration::from_secs(20),
                Duration::from_secs(40),
                Duration::from_secs(80),
                Duration::from_secs(160),
                Duration::from_secs(MAX_ERROR_BACKOFF_SECS),
            ]
        );
        assert_eq!(stuck, 6);
        assert_eq!(lookback, 0);
        assert_eq!(resume_from, None);
    }
}

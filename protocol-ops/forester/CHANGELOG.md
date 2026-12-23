# Changelog

## [Unreleased]

- Integrate reclaimable nullifier PDA cleanup into `forester run` (dedicated
  worker thread in `--watch` mode independent of batch-prover availability,
  one-shot pass otherwise, opt-out via `--no-close-pdas`).
- **Breaking (`close-nullifier-pdas` CLI):** `close-nullifier-pdas` is now a
  one-shot repair command; removed `--watch`, `--poll-secs`, and
  `--max-transactions` (`forester run --watch` covers daemon operation), and
  `--from-seq` no longer defaults to `1` (when omitted, cleanup starts from
  on-chain `live_nullifier_pdas` lookback arithmetic).
- Request a 64 KiB v1 heap for `close_nullifier_pdas` transactions so full
  57-PDA batches execute within Squads `execute_sync`, scan in 969-element
  (`17 × 57`) windows using `live_nullifier_pdas` lookback arithmetic, and
  expose nullifier PDA metrics and `forester info` counts.
- Nullifier PDAs are eleven bytes and start with a discriminator;
  `close-nullifier-pdas` skips accounts without it.
- Document that one cascade's append reimbursement goes to the triggering
  call's recipient.

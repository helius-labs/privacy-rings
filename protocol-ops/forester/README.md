# Forester

Forester drains the shielded-pool nullifier queue, proves batch tree updates,
submits them through the forester smart-account vault, and closes reclaimable
nullifier PDAs. Batch input construction and local gnark proving live in
[`forester-prover`](../forester-prover); reference trees and authority helpers
are shared with the other tools under [`protocol-ops`](../README.md).

## Development

```bash
cargo check -p forester --all-targets
cargo test -p forester
```

## Commands

All commands read `RPC_URL` and `PHOTON_URL` from the environment (a local
`.env` is loaded). `run` additionally needs `PAYER` and either
`FORESTER_KEYS_DIR` (local gnark keys) or `PROVER_URL` (remote prover);
`close-nullifier-pdas` needs `PAYER` and `--settings`; `info` uses `PAYER` only to
report the forester balance when it is set.

```bash
cargo run -p forester -- info [--tree <PUBKEY>] [--json]
cargo run -p forester -- run --settings <PUBKEY> [--tree <PUBKEY>] [--watch] [--no-close-pdas] [--dry-run] ...
cargo run -p forester -- close-nullifier-pdas --settings <PUBKEY> [--account-index N] [--tree <PUBKEY>] [--from-seq N]
```

### Reimbursements across workers

`batch_update_nullifier_tree` caches proofs that arrive out of order and pays
the append reimbursement for the whole applied cascade to the recipient of the
call that triggers it, including updates other workers cached earlier: the cache
records no submitter. Workers that share the forester authority but pay their
own transaction fees should split reimbursements among themselves or submit
in queue order.

### Nullifier PDA cleanup (`run` and `close-nullifier-pdas`)

Every queued nullifier owns an eleven-byte PDA funded from the tree; only
accounts that start with the nullifier PDA discriminator count as open. Once a
successor queue batch is fully appended, the tree's `close_before_index`
advances past the preceding batch and its PDAs become closable by the
forester; closing returns the PDA rent to the tree. Like batch updates, the
close is gated to `protocol_config.forester_authority`, so it is submitted
through the forester smart-account vault (`--settings`, `--account-index`) with
`PAYER` signing as a member. Batch storage may be reused before that point.

`forester run` runs nullifier PDA cleanup automatically alongside batch updates
unless `--no-close-pdas` is passed: in `--watch` mode it runs on a dedicated
thread independent of batch-prover availability, and in one-shot mode it runs a
cleanup pass after draining. `forester close-nullifier-pdas` is a one-shot
repair command using the same engine without requiring `PROVER_URL`; pass
`--from-seq N` to bypass the `live_nullifier_pdas` shortcut on trees with
undercounted historical PDAs.

Cleanup works oldest-first in bounded 969-element windows (`17 × 57`, the
largest multiple of one close transaction's capacity within Photon's
1,000-element page limit, avoiding runt transactions so reimbursement stays at
cost):

1. reads `close_before_index` (`w`), `queue_next_index`, `live_nullifier_pdas`,
   and the pause flag from the tree account;
2. derives the exact open closable PDA count
   `closable = live_nullifier_pdas - (queue_next_index - max(w, 1))`, scanning
   `[w - closable, w)` and doubling lookback if older holes exist;
3. for each window, fetches queued nullifiers from Photon
   (`getNullifierQueueElements`), filters open PDAs (`getMultipleAccounts`, 100
   per call), packs up to 57 closes per v1 transaction with a 64 KiB heap
   request (required by Squads `execute_sync` above 54 PDAs), and submits with
   `PAYER` as fee payer and reimbursement recipient, replanning on peer races
   and skipping bad windows with exponential backoff.

`info` prints `queue_next_index`, `close_before_index`, `live_nullifier_pdas`,
`closable_nullifier_pdas`, and a per-batch `reclaimable` flag without requiring
a payer key.

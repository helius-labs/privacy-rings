# spr-wallet

A minimal stateful private wallet over [`spr-client`](../client) and [`spr-transaction`](../transaction).

`spr-client` is stateless. `Wallet<R, I>` holds only what genuinely survives across calls:

- the wallet's owner identity and derived shielded keys (`LocalShieldedKeys`);
- a configured `SprClient<R, I>`;
- the discovered `AssetRegistry`;
- pending transactions and their UTXO input reservations.

It holds no Solana signing key, signs nothing, and proves nothing locally.

## API

| Area | Calls |
| --- | --- |
| Construction & keys | `derivation_message`, `Wallet::from_derivation_signature`, `Wallet::from_keys`, `Wallet::with_max_spend_inputs`, `owner`, `shielded_address`, `export_keys`, `client`, `asset_registry` |
| Registration | `registration_status`, `prepare_registration`, `prepare_merging` |
| Scan | `scan` -> `ScanResult` (`balances`, `balance`, `activity`, `outgoing_recipients`, `spendable_utxos`, `max_spendable`, `unresolved_asset_ids`, `unresolved_mints`) |
| Prepare | `prepare_deposit`, `prepare_spend`, `prepare_merge` -> `PreparedTransaction` |
| Lifecycle | `submit`, `signed_transaction`, `reconcile` (`Pending` / `External` / `Signature`), `cancel` |

Every `prepare_*` call returns an immutable `PreparedTransaction` (an unsigned v1 Solana message, its required signers, operation summary, and `last_valid_block_height`) and reserves any spent UTXOs locally under a wallet-scoped `PendingId`.

```rust
let message = derivation_message(&owner);
let wallet = Wallet::from_derivation_signature(owner, sign(&message).as_ref(), client)?;

let scan = wallet.scan()?;
let pending = wallet.prepare_spend(
    None, // SOL
    vec![Payment::Private { recipient, amount: 1_000_000 }],
    None, // wallet owner pays the fee
    None, // use client's default priority fee
)?;
let sig = sign(&pending.message_bytes());
let outcome = wallet.submit(pending.id(), &[sig])?;
```

## Transaction lifecycle

Pending entries follow an explicit state machine:

`Preparing -> Prepared -> Submitting | External -> Submitted -> Confirmed -> removed`

- Reserved inputs are never double-selected by concurrent or sequential prepares.
- `cancel(id)` is allowed only while `Prepared`, releasing reserved inputs and invalidating the handle.
- `submit(id, sigs)` verifies all signatures before leaving `Prepared` and prevents duplicate sends.
- Unknown submission outcomes keep inputs reserved until reconciled; blockhash expiry alone does not release inputs.
- Confirmed shielded pool transactions are distinguished from indexed ones (`TransactionOutcome::PendingIndexing` vs `Indexed`).
- External / sponsored signing is supported via `signed_transaction(id, pairs)` and `reconcile(ReconcileTarget::External { id, signature })`.

## Bindings

`spr-wallet` exposes typed Rust APIs (`Pubkey`, `Signature`, `SprClient<R, I>`) and names no binding generator or HTTP transport. Mobile string/byte conversions, async worker offloading, and `SprTransport` live in [`spr-uniffi`](../uniffi).

## Tests

```sh
cargo nextest run -p spr-wallet
```

Unit tests live in `src/tests.rs` using an in-memory `Rpc` + `WitnessReader` + `Prover` harness. Live cluster flows live in `tests/wallet_flow/` (ignored by default).

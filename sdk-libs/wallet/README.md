# spr-wallet

A private wallet over `spr-client`, for an application or a binding to wrap.

`spr-client` is generic over its RPC, indexer and keys and holds nothing
between calls. `Wallet` fixes those choices (`SprClient<SolanaRpc>`,
`LocalShieldedKeys`) and holds what a wallet keeps while it is open:

- its nullifier and viewing keys, derived from one signature or imported;
- the asset registry its reads learned;
- the UTXOs its prepared transactions reserve.

It holds no Solana key, signs nothing and proves nothing on the device.

## Calls

| Area | Calls |
| --- | --- |
| Keys | `derivation_message`, `Wallet::open`, `open_with_keys`, `export_keys`, `shielded_address` |
| Registration | `registration_status`, `prepare_registration`, `merging_enabled`, `prepare_merging` |
| Reads | `balances`, `private_balance`, `overview`, `activity`, `spendable_utxos`, `transaction` |
| Transactions | `prepare_deposit`, `prepare_spend`, `prepare_merge`, `prepare_cached_merge`, `prepare_cached_spend`, `verify_cached_outputs` |
| Sending | `submit`, `confirm`, `wait_for_transaction`, `refresh`, `release`, `PreparedTransaction::signed_transaction` |
| Persistence | `export_prepared_transaction`, `restore_prepared_transaction` |

Every `prepare_*` call returns a `PreparedTransaction`: a proved, unsigned v1
message with its signers and expiry. The application signs `message()` and
hands the signatures to `submit`.

```rust
let transport = Transport::new(move |request| Box::pin(send(request)));
let message = derivation_message(owner.clone())?;
let mut wallet = Wallet::open(config, owner, sign(&message), transport)?;

let payment = wallet.prepare_spend(
    vec![Payment::Private { recipient, amount: 1_000_000 }],
    None, // SOL
    None, // the wallet's account pays the fee
    None, // the configured priority fee
)?;
let signature = wallet.submit(&payment, vec![sign(&payment.message())])?;
```

## Transport

The wallet opens no connection. Solana RPC and indexer calls and proof
requests all become a `TransportRequest` that the application answers with a
`TransportResponse`, or with the `TransportFailure` that left none. Calls
block until it answers, so a binding runs them off the application's event
loop.

Every request carries `timeout_ms`, 599 seconds for a proof request and 29
for any other. The wallet fails the request a second after that, whatever the
transport does. A Solana RPC or indexer read that the transport fails without
a response in the first half of its bound is sent once more, within the same
bound; the send of a transaction is not.

## Bindings

The API takes and returns strings, bytes and integers, and the crate names no
binding generator by default.

`spr-uniffi` (`sdk-libs/uniffi`) exports it to Swift and Kotlin: it declares
the records and enums again with `#[uniffi::remote]`, so this crate carries
nothing of UniFFI's.

The `frb` feature adds the `flutter_rust_bridge` annotations that make the
data enums and records plain Dart values and the accessors of
`PreparedTransaction` and `CachedOutput` synchronous getters. A Flutter
package lists `spr-wallet` in its generator's `rust_input` and adds only the
transport's constructor, which takes a Dart callback.

## Tests

```sh
cargo nextest run -p spr-wallet
```

The unit tests are in `src/tests/` and answer every request from memory.
`tests/wallet_flow/` holds the live flows, one file per scenario, ignored by
default; `main.rs` lists the environment they read.

# spr-uniffi

Swift and Kotlin bindings for a Zolana private wallet, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/).

The wallet core is [`spr-wallet`](../wallet). This crate adapts it for Swift and Kotlin:

- `SprWallet`, exposing `async` (`suspend`) methods run on dedicated worker threads;
- `SprTransport`, adapting the application's HTTP client (`URLSession`, `OkHttp`, etc.) into `SprClient<SolanaRpc>`;
- string/byte UniFFI records, enums and `WalletError` mapped at the boundary.

The library holds no Solana signing key, signs nothing, and proves nothing locally.

## What it exports

- `SprWallet`: `open`, `open_with_keys`, `discard`, `shielded_address`, `export_keys`,
  `registration_status`, `scan`, `prepare_registration`, `prepare_merging`,
  `prepare_deposit`, `prepare_spend`, `prepare_merge`, `submit`, `signed_transaction`,
  `reconcile`, `reconcile_external`, `reconcile_signature`, `cancel`.
- `PreparedTransaction`: immutable handle exposing `operation`, `fee_payer`,
  `last_valid_block_height`, `message`, `priority_fee_lamports`, `signers`.
- `SprTransport`: foreign async trait with one `send(request)` method.
- `WalletError`, and free functions `derivation_message` and `sdk_version`.

The Swift module is `SprSdk`, the Kotlin package `dev.helius.spr` (`uniffi.toml`).

```swift
let wallet = try await SprWallet.open(
    config: WalletConfig(
        rpcUrl: rpcUrl,
        indexerUrl: indexerUrl,
        proverUrl: proverUrl,
        proverTeeNetwork: .mainnet
    ),
    solanaPubkey: account,
    derivationSignature: signature,
    transport: UrlSessionTransport()
)
let scan = try await wallet.scan() // balances, activity and spendable UTXOs
```

## Transactions

Every `prepare_*` call returns an immutable `PreparedTransaction`: a proved, unsigned
v1 Solana message, its required signers, and the last block height it can land at.

```swift
let payment = try await wallet.prepareSpend(
    payments: [.private(recipient: friend, amount: 1_000_000)],
    mint: nil,
    feePayer: nil,
    priorityFeeLamports: nil
)
let signature = try signer.sign(payment.message())
let outcome = try await wallet.submit(pending: payment, signatures: [signature])
```

With an external `feePayer`, sign the owner's slot and export wire bytes with
`wallet.signedTransaction(pending:signatures:)`, let the sponsor co-sign and broadcast,
then settle via `wallet.reconcileExternal(pending:signature:)`.

- **A prepared spend or merge reserves its UTXOs** until it settles on-chain (and is
  indexed) or is explicitly cancelled with `wallet.cancel(pending:)`.
- **Outcomes distinguish confirmed vs indexed**: `submit` and `reconcile*` return
  `TransactionOutcome` (`Confirmed`, `Indexed`, `PendingIndexing`, or `Unknown`).
- **Unknown outcomes keep UTXOs reserved** until reconciled; blockhash expiry alone
  does not prove failure.
- **`discard()`** refuses new calls with `WalletClosed` immediately, lets in-flight
  calls finish, and drops keys.
- **Unclaimed prepares are cancelled**: if a Kotlin coroutine is cancelled before
  receiving a newly prepared transaction, its `PendingId` is cancelled automatically.

## Signing the derivation message

`derivationMessage(solanaPubkey:)` is signed once with Ed25519 by the Solana key.
Use deterministic RFC 8032 Ed25519, or sign once, persist `exportKeys()` in secure
storage (Keychain / Keystore), and reopen with `openWithKeys`.

## Building & Precompiled Binaries

```sh
scripts/generate.sh out            # Swift and Kotlin sources
scripts/build-ios.sh out           # iOS XCFramework + SprSdk.swift (iOS 15+)
ANDROID_NDK_HOME=... scripts/build-android.sh out # Android jniLibs + Kotlin (API 24+, 16 KB pages)
```

Precompiled releases are built by `.github/workflows/uniffi-precompile.yml` on manual
dispatch from `main` and tagged with `scripts/release-tag.sh`.

## Tests

```sh
cargo test -p spr-uniffi     # Rust binding tests
scripts/test-swift.sh        # Generated Swift compiled and run on macOS
scripts/test-kotlin.sh       # Generated Kotlin compiled and run on the JVM
```

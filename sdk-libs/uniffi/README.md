# spr-uniffi

Swift and Kotlin bindings for a Zolana private wallet, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). For a native iOS or Android
app, or for a React Native or Kotlin Multiplatform module on top of them.

The wallet is [`spr-wallet`](../wallet): its reads, its prepared transactions,
its reservations and its submission, with the same names. This crate adds
what a binding needs and no wallet behaviour:

- `SprWallet`, whose calls are `async` and run on a thread of the library's
  own;
- `SprTransport`, the application's HTTP client;
- `spr-wallet`'s records, enums and `WalletError`, declared again for the
  generator (`#[uniffi::remote]`) and checked against the originals by the
  compiler.

The library holds no Solana key and signs nothing. A spend is proved by the
prover the wallet was opened with, never on the device.

## What it exports

- `SprWallet`: every call of `spr-wallet`'s `Wallet`, in camel case, and
  `discard`.
- `PreparedTransaction` and `CachedOutput`: objects with the same accessors.
  `transaction(signature, prepared)` takes the prepared transaction where the
  wallet's `transaction` takes its output openings.
- `SprTransport`: one `send(request)` the application implements. The library
  opens no connection of its own.
- `WalletError`, and the free functions `derivationMessage`, `sdkVersion`,
  `cacheAddress` and `poseidonHash`.

The Swift module is `SprSdk`, the Kotlin package `dev.helius.spr`
(`uniffi.toml`).

```swift
final class UrlSessionTransport: SprTransport {
    func send(request: TransportRequest) async throws -> TransportResponse {
        var urlRequest = URLRequest(url: URL(string: request.url)!)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for (name, value) in request.headers { urlRequest.setValue(value, forHTTPHeaderField: name) }
        do {
            let (data, response) = try await URLSession.shared.data(for: urlRequest)
            let http = response as! HTTPURLResponse
            // A prover inside a TEE answers in its headers: pass them on.
            var headers: [String: String] = [:]
            for (name, value) in http.allHeaderFields { headers["\(name)".lowercased()] = "\(value)" }
            return TransportResponse(status: UInt16(http.statusCode), headers: headers, body: data)
        } catch {
            throw TransportError.Failed(reason: "no response", status: nil)
        }
    }
}

let wallet = try await SprWallet.open(
    config: WalletConfig(
        rpcUrl: rpcUrl,
        indexerUrl: indexerUrl,
        proverUrl: proverUrl,
        proverTeeNetwork: .mainnet
    ),
    solanaPubkey: account,
    derivationSignature: signature,  // the account's Ed25519 signature over derivationMessage(account)
    transport: UrlSessionTransport()
)
let overview = try await wallet.overview()   // balances and history, from one read
```

## Transactions

Every `prepare` call returns a `PreparedTransaction`: a proved, unsigned
version 1 message, its signers and the block height it can land until. The
application signs the message and hands the signatures to `submit`.

```swift
let payment = try await wallet.prepareSpend(
    payments: [.private(recipient: friend, amount: 1_000_000)],
    mint: nil,                  // SOL
    feePayer: nil,              // the wallet's account pays
    priorityFeeLamports: nil    // the configured one
)
let message = payment.message()
let signature = try signer.sign(message)   // Ed25519 over the bytes as they are
let sent = try await wallet.submit(pending: payment, signatures: [signature])
```

With a `feePayer` the transaction has two signers, the fee payer first, and
the wallet's account needs no SOL. `signedTransaction` then makes the bytes a
sponsor takes, with the sponsor's slot empty, and `confirm` waits for what the
sponsor sent:

```swift
let transaction = try payment.signedTransaction(
    signatures: [TransactionSignature(signer: account, signature: signature)]
)
// ... the sponsor signs and sends it ...
try await wallet.confirm(pending: payment, signature: sentSignature)
```

- **A prepared spend reserves its UTXOs** until it is submitted, confirmed
  or given to `release`. `exportPreparedTransaction` and
  `restorePreparedTransaction` carry one across a restart.
- **A later `submit` or `confirm` holds released UTXOs again.** `submit`
  fails with nothing sent when another prepared transaction holds one by
  now, unless the spend may have gone out before.
- **Past `lastValidBlockHeight` it can no longer land.** `refresh` gives it a
  new blockhash with the same proof. Both hold the same UTXOs: a `release`
  of either frees them, and so does an outcome of either, except the chain's
  refusal of the first one before the refreshed one's, and that of the
  refreshed one while the first is being sent or may have gone out.
- **`signedTransaction` checks each signature** before it makes the
  transaction: one of the transaction's signers, over its message.
- **A prepared transaction is an object.** In Kotlin, `close()` or `use` it
  when done; Swift frees it with its last reference.

`examples/build_transactions.rs` reads a wallet and prepares its registration
against real endpoints, and a private transfer for an account that holds
something, and prints them, for a check outside this crate.

## What the bindings add

- **Every call of `SprWallet` but `shieldedAddress` is `async` (`suspend` in
  Kotlin)** and runs on a thread of the library's own. No caller's thread is held, and the transport may
  answer on any thread.
- **Calls run side by side.** Calls that prepare a spend or a merge at the
  same time take different UTXOs.
- **A call cannot be cancelled.** Cancelling a Swift task does nothing;
  cancelling a Kotlin coroutine stops the wait and the call goes on.
  A transaction prepared for a wait that stopped releases its UTXOs. A
  restored or refreshed one keeps them, as the snapshot and the transaction
  it came from still hold them.
- **`discard()`** refuses every later call with `WalletClosed` at once, lets
  the running ones answer, and returns once the keys are dropped. It is not
  named `close`: a generated Kotlin object already has one.
- **Every request has a bound.** Each carries `timeoutMs`, 599 seconds for a
  proof request and 29 for any other, and the wallet fails it a second after
  that whatever `send` does: a `send` that never returns holds up no call and
  no `discard`.
- **A failed read is sent once more.** A Solana RPC or indexer read that
  `send` fails without a response in the first half of its bound is sent
  again within the same bound. The send of a transaction is not, and the
  prover client resends its own requests.
- **No URL is checked.** A plaintext `http://` endpoint reaches `send` as it
  is.
- **`WalletError` is `spr-wallet`'s**, with one field renamed: the text of
  `Client`, `TransactionOutcomeUnknown` and `TransactionNotIndexed` is
  `reason`, because a Kotlin exception already has a `message`.
- **The `reason` a transport throws is passed on as it is.** Keep the URL
  out of it: `api-key=` values are masked and nothing else is.

## Signing the derivation message

`derivationMessage(account)` is signed once, with Ed25519, by the Solana key;
the signature is the seed of the wallet's nullifier and viewing keys. It has to
be the same signature every time, which RFC 8032 Ed25519 gives. Apple's
CryptoKit (`Curve25519.Signing`) does not: it adds randomness, so two
signatures over the same message differ, both valid, and each would open a
different wallet. Sign with a deterministic implementation, or sign once, save
`exportKeys()` in the Keychain and open with `openWithKeys` afterwards.

## Secrets

The bindings add no logging and no `Debug` output of a key, of the
configuration or of a request (whose URL holds the API key). They do add
copies: UniFFI carries every byte string across the boundary through buffers
it does not clear, so the derivation signature and `WalletKeys` each exist at
least once more in freed memory than in the SDK alone, beside the copies
Swift and Kotlin keep. The keys cannot move funds; they show the wallet's
balances and history.

## Building

Rust (the workspace's toolchain), and per platform Xcode or the Android NDK.

```sh
# Swift and Kotlin sources from the library built for this machine
scripts/generate.sh out

# iOS: out/SprSdkFFI.xcframework and out/SprSdk.swift
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
scripts/build-ios.sh out

# Android: out/jniLibs/<abi>/libspr_uniffi.so and out/kotlin/
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
ANDROID_NDK_HOME=... scripts/build-android.sh out
```

- **iOS**: add the XCFramework and `SprSdk.swift` to the app or to a module of
  its own. Built for iOS 15.
- **Android**: `jniLibs` and the Kotlin source go into a Gradle module that
  depends on `net.java.dev.jna:jna:<version>@aar` and on kotlinx-coroutines.
  API 24, 16 KB pages.

The scripts build with the workspace's release profile as it is.

## Precompiled binaries

The `uniffi-precompile` workflow runs both build scripts and, when someone
asks for a release, uploads what they make to the GitHub release
`uniffi_<hash>`:

| File | Holds |
| --- | --- |
| `spr-uniffi-ios.zip` | `SprSdkFFI.xcframework` (device, and the simulator for arm64 and x86_64) and `SprSdk.swift` |
| `spr-uniffi-android.zip` | `jniLibs/<abi>/libspr_uniffi.so` for arm64-v8a, armeabi-v7a and x86_64, and `kotlin/` |

Each has its SHA-256 beside it, `<file>.sha256`.

**A release is made on request, not by every merge.** A maintainer runs the
workflow by hand on `main` (Actions, `uniffi-precompile`, Run workflow, or
`gh workflow run uniffi-precompile.yml --ref main`), and it releases the head
of `main`. Pushes to `main` and pull requests run the same builds as a check
and upload nothing. So most commits have no release: `scripts/release-tag.sh`
prints the name a commit's release would have, whether or not it exists.

The hash in the release's name is of what the library is built from, as
committed: the workspace crates it depends on, the workspace's `Cargo.toml`
and `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, the workflow
itself (which names the NDK, the macOS image and the Xcode) and the action
that installs the toolchain. Commits that leave those alone share a release,
and an archive in it is never replaced: a second run for the same sources
finds the first one's archives and leaves them. The release's title gives
the crate's version and the commit it was built from.

A release can hold one platform only, when the other's build failed. Running
the failed job again in the same run builds it from the same commit and adds
it. Once `main` has moved on, a new run releases the new head, and the older
commit keeps the release it has.

An app pins a release and the checksum of its archive. Before pinning,
check where the archive was built: every archive a run uploads is attested
by GitHub, and the attestation is kept outside the release, where the
checksum beside the zip is not.

```sh
tag=uniffi_...   # from the repository's releases
curl -fsSLO "https://github.com/helius-labs/privacy-rings/releases/download/$tag/spr-uniffi-ios.zip"
gh attestation verify spr-uniffi-ios.zip --repo helius-labs/privacy-rings
shasum -a 256 spr-uniffi-ios.zip   # the checksum to pin
```

and after every later download:

```sh
echo "<the pinned sha256>  spr-uniffi-ios.zip" | shasum -a 256 -c
```

Not published yet: a Swift package and a Maven artifact.

## Tests

```sh
cargo test -p spr-uniffi     # the boundary, driven from Rust
scripts/test-swift.sh        # the generated Swift, compiled and run on this Mac
scripts/test-kotlin.sh       # the generated Kotlin, compiled and run on the JVM
```

Each implements a transport in its language, opens a wallet, reads through
it, prepares a registration and a deposit, makes calls at once and catches
each kind of failure. What the wallet reads, proves and reserves is tested in
`spr-wallet`. They need no network, no simulator and no emulator.
`test-kotlin.sh` needs `kotlinc` 2.0 or newer and a JDK 17 or newer, and
downloads two pinned jars once.

# spr-uniffi

Swift and Kotlin bindings for a Zolana private wallet, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). For a native iOS or Android
app, or for a React Native or Kotlin Multiplatform module on top of them.

Note decryption is the SDK's own Rust (`spr-client`, `spr-transaction`): in a
React Native app it runs at native speed and off the one JavaScript thread,
where the TypeScript SDK holds that thread while it decrypts.

It reads (balances, history, what the user registry says of an account) and
it builds the wallet's transactions: registration, deposits, private
transfers and withdrawals. Each is returned unsigned. The library holds no
Solana key: it signs nothing and sends nothing. A spend is proved by the
prover the application names, which must attest first, never on the device.

## What it exports

- `SprWallet`: `open` (from the account's signature over `derivationMessage`),
  `openWithKeys` and `exportKeys`, `shieldedAddress`, `registrationStatus`,
  `mergingEnabled`, `balances`, `activity`, `overview` (the two from one read
  of the indexer) and `discard`.
- `ReadFrom`: what the application kept of the wallet, which a read starts
  from. The wallet itself keeps nothing of the chain.
- Its transactions: `registrationStep`, `assetRegistered`, `deposit`,
  `depositInstruction`, `transfer`, `withdraw`, and for what follows them
  `outputViewTags` and `attestProver`.
- `SprTransport`: the application's HTTP client, one `send(request)` it
  implements. The library opens no connection of its own.
- `WalletError`, and the free functions `derivationMessage`, `sdkVersion`,
  `signedTransaction` and `assetRegistryAddress`.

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
            return TransportResponse(status: UInt16(http.statusCode), headers: [:], body: data)
        } catch {
            throw TransportError.Failed(reason: "no response", status: nil)
        }
    }
}

let wallet = try await SprWallet.open(
    config: WalletConfig(rpcUrl: rpcUrl, indexerUrl: indexerUrl),
    solanaPubkey: account,
    derivationSignature: signature,  // the account's Ed25519 signature over derivationMessage(account)
    transport: UrlSessionTransport()
)
// The first read, of the whole history.
let overview = try await wallet.overview(from: ReadFrom())
try store(overview.state)                 // as the keys are stored
// Every read after it, in this run or the next, asks only for what is new.
let next = try await wallet.overview(from: ReadFrom(state: try stored(), landedSlot: nil))
```

## How it behaves

- **Every call that reads, or handles the keys, is `async` (`suspend` in
  Kotlin) and runs on a thread of the library's own.** The SDK's blocking
  calls are used; no caller's thread is held, and the transport may answer on
  any thread. Calls run side by side. `shieldedAddress`, `derivationMessage`
  and `sdkVersion` answer at once.
- **A call cannot be cancelled.** Cancelling a Swift task does nothing;
  cancelling a Kotlin coroutine stops the wait and the read goes on.
- **The wallet keeps nothing of the chain; the application does.** `overview`
  returns `state`: the transactions the read returned and the slot they are
  complete through, as bytes. The application stores them (as it stores the
  keys: they name the wallet's transactions) and gives them to the next read
  as `ReadFrom.state`, in the same run or the next. That read asks the
  indexer only for what is above the slot the state is complete through,
  which is 64 slots below the one it was read at: a confirmed block that is
  dropped after all is dropped here too. Notes are decrypted again from the
  state on every read. A read given no state, or bytes of another wallet,
  another version or a damaged copy, reads the whole history, which is
  always right; `resumed` says which it was. `transactions` says when there
  is something new to store, and `through` which of two reads that ran side
  by side went further.
- **A read says where its time went**: `timing` has the RPC's slot, the
  indexer's answers and how many pages were asked for, the RPC's listing of
  the pool's registrations when the read needed one, and the rest, which
  ran on the device.
- **An entry of the history has its slot and no time.** The application asks
  the RPC for the times it shows (`getBlockTime`) and keeps them.
- **A read waits for the indexer** to reach the Solana RPC's confirmed slot,
  about ten seconds at most, and fails with `IndexerBehind` after that.
- **Every mint the shielded pool registered is read**, with no list to
  configure (`with_asset_discovery`). The first read that meets an SPL note
  lists the pool's registrations with one `getProgramAccounts`, at the slot
  the read started from: an RPC node behind that slot fails the read. Notes
  in assets that stay unresolved are left out of the balances and the
  history; `overview` names them, and every read while they exist repeats
  that listing.
- **`discard()`** refuses every later call with `WalletClosed` at once, lets
  the running ones answer, and returns once the keys are dropped. It is not
  named `close`: a generated Kotlin object already has one.
- **No URL is checked.** A plaintext `http://` endpoint reaches `send` as it
  is.
- **`send` must always end.** An indexer request carries a 30 second bound
  (`timeoutMs`) and its call fails after it. A Solana RPC request carries
  none: the wallet waits for it without a limit of its own, and so does
  `discard`. A rate-limited RPC (429) is asked again five times, half a
  second apart, whatever its `Retry-After` says.
- **Errors name no URL.** A failed RPC answer is reported without its URL,
  and `api-key=` values are masked in every message. The `reason` a transport
  throws is passed on as it is: keep the URL out of it.

## Transactions

Every transaction is a version 1 message whose fee payer is the account the
application names. That can be a sponsor: the wallet's own account then signs
beside it and needs no SOL.

```swift
let built = try await wallet.transfer(
    from: ReadFrom(state: try stored(), landedSlot: nil),
    feePayer: sponsor,
    recipient: .account(address: friend),
    mint: nil,          // SOL
    amount: 1_000_000
)
// built.signers: the fee payer first, then the wallet's account.
let signature = try signer.sign(built.message)   // Ed25519 over the bytes as they are
let transaction = try signedTransaction(
    message: built.message,
    signatures: [TransactionSignature(signer: account, signature: signature)]
)
// The fee payer's slot is empty: a sponsor fills it, or pass both signatures.
```

- **The wallet holds no Solana key.** A spend needs of it only the nullifier
  and viewing keys it reads with: they pick the notes, encrypt the outputs
  and complete the proof's inputs. The account authorizes by signing the
  transaction, outside the library.
- **A spend is proved remotely.** Open the wallet with a `ProverConfig`: every
  prover request then goes only to a prover that attests to the network's
  signed policy, encrypted to the key its quote binds, through `SprTransport`.
  A wallet opened without one reads, registers and deposits, and fails a
  spend with `NoProver`.
- **`transfer` and `withdraw` read the wallet first**, from the `ReadFrom`
  they are given, so they spend what is there now. After a transaction of
  the application's lands, `ReadFrom.landedSlot` makes a read wait for the
  indexer to hold it: read without it, the notes it spent look unspent.
- **A token withdrawal** is the recipient's associated token account creation,
  paid by the fee payer and a no-op when it exists, then the pool's
  instruction.
- **`signedTransaction` checks each signature** against the message before it
  makes the transaction.

`examples/build_transactions.rs` builds the proofless ones against real
endpoints and prints them, for a check outside this crate.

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

The `uniffi-precompile` workflow runs both build scripts on every push to
`main` that changes what the library is built from, and uploads what they
make to the GitHub release `uniffi_<hash>`:

| File | Holds |
| --- | --- |
| `spr-uniffi-ios.zip` | `SprSdkFFI.xcframework` (device, and the simulator for arm64 and x86_64) and `SprSdk.swift` |
| `spr-uniffi-android.zip` | `jniLibs/<abi>/libspr_uniffi.so` for arm64-v8a, armeabi-v7a and x86_64, and `kotlin/` |

Each has its SHA-256 beside it, `<file>.sha256`. The hash in the release's
name is of what the library is built from, as committed: the workspace crates
it depends on, the workspace's `Cargo.toml` and `Cargo.lock`,
`rust-toolchain.toml`, `.cargo/config.toml` and the workflow itself.
`scripts/release-tag.sh` prints the name for the checked-out commit. Commits
that leave those alone share a release, and an archive in it is never
replaced. A release can hold one platform only, when the other's build
failed.

An app pins a release and the checksum of its archive, and checks it after
the download:

```sh
tag=uniffi_...   # scripts/release-tag.sh, or the repository's releases
curl -fsSLO "https://github.com/helius-labs/privacy-rings/releases/download/$tag/spr-uniffi-ios.zip"
echo "<the pinned sha256>  spr-uniffi-ios.zip" | shasum -a 256 -c
```

The archives are not signed: the pinned checksum is what ties an app to one
build. Not published yet: a Swift package and a Maven artifact.

## Tests

```sh
cargo test -p spr-uniffi     # the boundary, driven from Rust
scripts/test-swift.sh        # the generated Swift, compiled and run on this Mac
scripts/test-kotlin.sh       # the generated Kotlin, compiled and run on the JVM
```

Each implements a transport in its language, opens a wallet, reads through
it, makes calls at once and catches each kind of failure. They need no
network, no simulator and no emulator. `test-kotlin.sh` needs `kotlinc` 2.0 or
newer and a JDK 17 or newer, and downloads two pinned jars once.

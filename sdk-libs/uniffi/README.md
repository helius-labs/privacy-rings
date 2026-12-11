# spr-uniffi

Swift and Kotlin bindings for a Zolana private wallet, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). For a native iOS or Android
app, or for a React Native or Kotlin Multiplatform module on top of them.

Decryption is the SDK's own Rust (`spr-client`, `spr-transaction`): in a
React Native app it runs at native speed and off the one JavaScript thread,
where the TypeScript SDK holds that thread while it decrypts.

It reads (balances, history, what the user registry says of an account) and
it builds the wallet's registration, private transfers and withdrawals. Each
is returned unsigned. The library holds no Solana key: it signs nothing and
sends nothing. A spend is proved by the prover the application names, which
must attest first, never on the device.

It adds no wallet behaviour of its own. A read is the SDK's `UtxoScan`; a
spend is the SDK's selection, encryption and `Submission`. What the SDK does
not build, these bindings do not either: a deposit, a read that resumes from
saved state, a token account for a withdrawal's recipient.

## What it exports

- `SprWallet`: `open` (from the account's signature over `derivationMessage`),
  `openWithKeys` and `exportKeys`, `shieldedAddress`, `registrationStatus`,
  `mergingEnabled`, `balances`, `activity`, `overview` (the two from one read
  of the indexer) and `discard`.
- Its transactions: `registrationStep`, `transfer`, `withdraw`, and for what
  follows them `outputViewTags` and `attestProver`.
- `SprTransport`: the application's HTTP client, one `send(request)` it
  implements. The library opens no connection of its own.
- `WalletError`, and the free functions `derivationMessage`, `sdkVersion`
  and `signedTransaction`.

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
let overview = try await wallet.overview()   // balances and history, from one read
```

## How it behaves

- **Every call that reads, or handles the keys, is `async` (`suspend` in
  Kotlin) and runs on a thread of the library's own.** The SDK's blocking
  calls are used; no caller's thread is held, and the transport may answer on
  any thread. Calls run side by side. `shieldedAddress`, `derivationMessage`
  and `sdkVersion` answer at once.
- **A call cannot be cancelled.** Cancelling a Swift task does nothing;
  cancelling a Kotlin coroutine stops the wait and the read goes on.
- **Every read is the SDK's scan of the wallet's whole history.** Nothing is
  saved between reads but the asset registry the last one decrypted with,
  while the wallet is open. The requests grow with the history.
- **An entry of the history has its slot and no time.** The application asks
  the RPC for the times it shows (`getBlockTime`) and keeps them.
- **A read waits for the indexer** to reach the Solana RPC's confirmed slot,
  about ten seconds at most, and fails with `IndexerBehind` after that.
- **Every mint the shielded pool registered is read**, with no list to
  configure (`with_asset_discovery`). A read that meets a UTXO in an asset
  the wallet's registry does not name lists the pool's registrations with
  one `getProgramAccounts`, at the slot the read started from: an RPC node
  behind that slot fails the read. UTXOs in assets that stay unresolved are
  left out of the balances and the history; `overview` names them, and every
  read while they exist repeats that listing. An asset id is the sender's
  to write, so one output with an id the pool never registered does that to
  a wallet: the SDK's scan with discovery on has this, and here discovery is
  always on.
- **`discard()`** refuses every later call with `WalletClosed` at once, lets
  the running ones answer, and returns once the keys are dropped. It is not
  named `close`: a generated Kotlin object already has one.
- **No URL is checked.** A plaintext `http://` endpoint reaches `send` as it
  is.
- **Every request has a bound, and the wallet keeps it.** Each carries
  `timeoutMs`, 30 seconds for the indexer and for the Solana RPC, and its
  call fails once that has passed whatever `send` does: a `send` that never
  returns holds up no call and no `discard`. A rate-limited RPC (429) is
  asked again five times, half a second apart, whatever its `Retry-After`
  says.
- **A failure the application acts on has a case of its own**:
  `InsufficientBalance` with what was asked and what is held,
  `SpendNeedsMerge`, `RegistrationConflict`, `RecipientNotRegistered`,
  `IndexerBehind`, `NoProver`. `Client` is the rest, as text.
- **Errors name no URL.** A failed RPC answer is reported without its URL,
  and `api-key=` values are masked in every message. The `reason` a transport
  throws is passed on as it is: keep the URL out of it.

## Transactions

Every transaction is a version 1 message whose fee payer is the account the
application names. That can be a sponsor: the wallet's own account then signs
beside it and needs no SOL.

```swift
let built = try await wallet.transfer(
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
// Past built.lastValidBlockHeight it can no longer land: build another.
```

- **The wallet holds no Solana key.** A spend needs of it only the nullifier
  and viewing keys it reads with: they pick the UTXOs, encrypt the outputs
  and complete the proof's inputs. The account authorizes by signing the
  transaction, outside the library.
- **A spend is proved remotely.** Open the wallet with a `ProverConfig`: every
  prover request then goes only to a prover that attests to the network's
  signed policy, encrypted to the key its quote binds, through `SprTransport`.
  A wallet opened without one reads and registers, and fails a spend with
  `NoProver`.
- **`transfer` and `withdraw` read the wallet first**, so they spend what is
  there now: a read waits for the indexer to hold the RPC's confirmed slot.
- **A transaction says when it expires.** `lastValidBlockHeight` is the last
  block height at which its blockhash lets it land, from the same answer as
  the blockhash.
- **The priority fee is set when the wallet is opened**
  (`WalletConfig.priorityFeeLamports`), for its transfers and withdrawals: a
  version 1 message carries it in its header, which cannot be changed once
  the spend is proved. A registration step carries none.
- **A private transfer to a shielded address takes it as given.** The user
  registry is asked only for a recipient named by its account.
- **A token withdrawal goes to the recipient's associated token account,
  which must exist.** The wallet neither creates it nor checks for it.
- **`signedTransaction` checks the message and each signature** before it
  makes the transaction: one well-formed version 1 message with nothing
  after it, and signatures of its own signers over those bytes.

`examples/build_transactions.rs` reads a wallet and builds its registration
against real endpoints, and a private transfer for an account that holds
something, and prints them, for a check outside this crate.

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
it, makes calls at once and catches each kind of failure. The Rust tests
also take a transfer and a token withdrawal as far as their proof, with a
prover of the test's own (`src/spend_tests.rs`): the SDK's client checks
every proof before it builds the message, so no test here has one built.
They need no network, no simulator and no emulator. `test-kotlin.sh` needs `kotlinc` 2.0 or
newer and a JDK 17 or newer, and downloads two pinned jars once.

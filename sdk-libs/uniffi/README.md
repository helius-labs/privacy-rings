# spr-uniffi

Swift and Kotlin bindings for reading a Zolana private wallet, generated with
[UniFFI](https://mozilla.github.io/uniffi-rs/). For a native iOS or Android
app, or for a React Native or Kotlin Multiplatform module on top of them.

Note decryption is the SDK's own Rust (`spr-client`, `spr-transaction`): in a
React Native app it runs at native speed and off the one JavaScript thread,
where the TypeScript SDK holds that thread while it decrypts.

It reads only: balances, history and what the user registry says of an
account. It builds no transaction and holds no prover.

## What it exports

- `SprWallet`: `open` (from the account's signature over `derivationMessage`),
  `openWithKeys` and `exportKeys`, `shieldedAddress`, `registrationStatus`,
  `mergingEnabled`, `balances`, `activity`, `overview` (the two from one read
  of the indexer) and `discard`.
- `SprTransport`: the application's HTTP client, one `send(request)` it
  implements. The library opens no connection of its own.
- `WalletError`, and the free functions `derivationMessage` and `sdkVersion`.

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
let overview = try await wallet.overview()
```

## How it behaves

- **Every call that reads, or handles the keys, is `async` (`suspend` in
  Kotlin) and runs on a thread of the library's own.** The SDK's blocking
  calls are used; no caller's thread is held, and the transport may answer on
  any thread. Calls run side by side. `shieldedAddress`, `derivationMessage`
  and `sdkVersion` answer at once.
- **A call cannot be cancelled.** Cancelling a Swift task does nothing;
  cancelling a Kotlin coroutine stops the wait and the read goes on.
- **No state between calls.** Every read asks the indexer for the wallet's
  transactions and decrypts them again (`UtxoScan`). The asset ids and block
  times the reads learned are kept while the wallet is open.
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

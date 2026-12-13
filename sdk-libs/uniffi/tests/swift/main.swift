// The generated Swift bindings, compiled and run against the library on this
// Mac (scripts/test-swift.sh): a transport written in Swift answers the
// wallet, calls are awaited, and failures are caught as `WalletError`.
// No network: the transport answers every request itself.

import CryptoKit
import Foundation

/// What an application implements over `URLSession`. This one is a Solana
/// RPC at slot 5 with no account at any address and an indexer with no
/// transactions, or it fails every request.
final class CannedTransport: SprTransport, @unchecked Sendable {
    private let fails: Bool
    private let lock = NSLock()
    private var asked: [String] = []
    /// What `getLatestBlockhash` answers.
    var blockhash = "11111111111111111111111111111111"

    init(fails: Bool = false) { self.fails = fails }

    var methods: [String] { lock.withLock { asked } }

    func send(request: TransportRequest) async throws -> TransportResponse {
        let call = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any] ?? [:]
        let method = call["method"] as? String ?? ""
        lock.withLock { asked.append(method) }
        if fails { throw TransportError.Failed(reason: "connection refused", status: nil) }
        let result: Any
        if request.url.hasPrefix("https://indexer.example/") {
            result = ["context": ["blockTime": 0, "slot": 5], "data": [Any](), "paginationToken": NSNull()]
        } else if method == "getSlot" {
            result = 5
        } else if method == "getLatestBlockhash" {
            // Any 32 bytes in base58: the first request's fee payer.
            result = ["context": ["slot": 5], "value": ["blockhash": blockhash, "lastValidBlockHeight": 100]]
        } else {
            result = ["context": ["slot": 5], "value": NSNull()]
        }
        let answer: [String: Any] = ["jsonrpc": "2.0", "id": call["id"] ?? 0, "result": result]
        return TransportResponse(
            status: 200,
            headers: ["content-type": "application/json"],
            body: try JSONSerialization.data(withJSONObject: answer)
        )
    }
}

func base58(_ bytes: Data) -> String {
    let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    var digits: [UInt8] = []
    for byte in bytes {
        var carry = Int(byte)
        for index in digits.indices {
            carry += Int(digits[index]) << 8
            digits[index] = UInt8(carry % 58)
            carry /= 58
        }
        while carry > 0 {
            digits.append(UInt8(carry % 58))
            carry /= 58
        }
    }
    let zeros = bytes.prefix { $0 == 0 }.count
    return String(repeating: "1", count: zeros) + String(digits.reversed().map { alphabet[Int($0)] })
}

func check(_ condition: @autoclosure () -> Bool, _ what: String) {
    guard condition() else {
        FileHandle.standardError.write(Data("FAILED: \(what)\n".utf8))
        exit(1)
    }
    print("ok: \(what)")
}

// A loopback prover needs no signed policy. Nothing here reaches it.
let config = WalletConfig(
    rpcUrl: "https://rpc.example",
    indexerUrl: "https://indexer.example/v1/spr",
    proverUrl: "http://127.0.0.1:3001"
)

let signer = Curve25519.Signing.PrivateKey()
let account = base58(signer.publicKey.rawRepresentation)
let message = try derivationMessage(solanaPubkey: account)
let signature = try signer.signature(for: message)

check(sdkVersion().isEmpty == false, "the library answers a plain call")

let transport = CannedTransport()
let wallet = try await SprWallet.open(
    config: config,
    solanaPubkey: account,
    derivationSignature: signature,
    transport: transport
)
check(transport.methods.isEmpty, "opening a wallet asks nothing")

let status = try await wallet.registrationStatus()
check(status == .notRegistered, "a call reaches the chain through a Swift transport")
check(transport.methods == ["getAccountInfo"], "the transport saw the wallet's one request")

let overview = try await wallet.overview()
check(
    overview.balances.isEmpty && overview.activity.isEmpty && overview.unresolvedAssets.assetIds.isEmpty,
    "an empty wallet reads as empty"
)
check(
    transport.methods.contains("getSlot") && transport.methods.contains("getShieldedTransactionsByTags"),
    "an overview asks the RPC for its slot and the indexer for the wallet's transactions"
)

async let first = wallet.registrationStatus()
async let second = wallet.mergingEnabled()
let (firstStatus, merging) = try await (first, second)
check(firstStatus == .notRegistered && merging == false, "two calls made at once both resolve")

do {
    let refused = try await SprWallet.open(
        config: config,
        solanaPubkey: account,
        derivationSignature: try signer.signature(for: Data("another message".utf8)),
        transport: transport
    )
    _ = refused
    check(false, "a signature of another message is refused")
} catch WalletError.InvalidDerivationSignature {
    check(true, "a signature of another message is refused, as WalletError")
}

do {
    _ = try derivationMessage(solanaPubkey: "not an address")
    check(false, "a malformed address is refused")
} catch WalletError.InvalidPubkey(let value) {
    check(value == "not an address", "a malformed address is refused, with the address")
}

let offline = try await SprWallet.open(
    config: config,
    solanaPubkey: account,
    derivationSignature: signature,
    transport: CannedTransport(fails: true)
)
do {
    _ = try await offline.overview()
    check(false, "a transport that throws fails the call")
} catch WalletError.Client(let reason) {
    check(reason.contains("connection refused"), "a transport that throws fails the call with its reason")
}

// A transaction comes back proved and unsigned: the application's signer
// signs the message as it is, and `submit` sends it.
guard let registration = try await wallet.prepareRegistration(priorityFeeLamports: nil, enableMerging: true) else {
    check(false, "an unregistered wallet has a registration to send")
    exit(1)
}
check(
    registration.operation() == .registration && registration.signers() == [account],
    "an unregistered wallet's registration is signed by its account"
)
check(registration.lastValidBlockHeight() == 100, "a transaction says the last block height it can land at")
let registrationMessage = registration.message()
let signedRegistration = try signedTransaction(
    message: registrationMessage,
    signatures: [
        TransactionSignature(signer: account, signature: try signer.signature(for: registrationMessage))
    ]
)
check(
    signedRegistration.count == registrationMessage.count + 64,
    "the signed transaction holds a slot for its signer"
)
do {
    _ = try signedTransaction(
        message: registrationMessage,
        signatures: [TransactionSignature(signer: account, signature: try signer.signature(for: Data("other".utf8)))]
    )
    check(false, "a signature of other bytes is refused")
} catch WalletError.SignatureInvalid {
    check(true, "a signature of other bytes is refused, as WalletError")
}
do {
    _ = try signedTransaction(message: registrationMessage + Data([0]), signatures: [])
    check(false, "bytes after the message are refused")
} catch WalletError.Client {
    check(true, "bytes after the message are refused, as WalletError")
}
do {
    _ = try await wallet.submit(pending: registration, signatures: [Data(repeating: 7, count: 64)])
    check(false, "a signature that does not verify is not sent")
} catch WalletError.SignatureInvalid {
    check(transport.methods.contains("sendTransaction") == false, "a signature that does not verify is not sent")
}

let deposit = try await wallet.prepareDeposit(mint: nil, amount: 1_000, priorityFeeLamports: nil)
check(
    deposit.operation() == .deposit(mint: nil, amount: 1_000, createsSplInterface: false),
    "a prepared transaction says what it does"
)
let snapshot = try await wallet.exportPreparedTransaction(pending: deposit)
let restored = try await wallet.restorePreparedTransaction(snapshot: snapshot)
check(restored.message() == deposit.message(), "a prepared transaction is restored from its snapshot")
try await wallet.release(pending: deposit)

let stranger = base58(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
do {
    _ = try await wallet.prepareSpend(
        outputs: [.private(recipient: stranger, amount: 1)],
        mint: nil,
        feePayer: nil,
        priorityFeeLamports: nil
    )
    check(false, "an unregistered recipient is refused")
} catch WalletError.RecipientNotRegistered(let recipient) {
    check(recipient == stranger, "an unregistered recipient is refused before anything is proved")
}

let saved = try await wallet.exportKeys()
let reopened = try await SprWallet.openWithKeys(
    config: config,
    solanaPubkey: account,
    keys: saved,
    transport: transport
)
check(wallet.shieldedAddress() == reopened.shieldedAddress(), "the exported keys open the same wallet")

await wallet.discard()
do {
    _ = try await wallet.balances()
    check(false, "a closed wallet refuses")
} catch WalletError.WalletClosed {
    check(true, "a closed wallet refuses, as WalletError")
}

print("swift bindings: all checks passed")

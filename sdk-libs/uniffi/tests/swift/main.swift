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
        } else if method == "getGenesisHash" {
            // Any 32 bytes in base58: which cluster the RPC is of.
            result = "11111111111111111111111111111111"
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

let config = WalletConfig(rpcUrl: "https://rpc.example", indexerUrl: "https://indexer.example/v1/spr")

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

let overview = try await wallet.overview(from: ReadFrom())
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
} catch WalletError.InvalidAddress(let address) {
    check(address == "not an address", "a malformed address is refused, with the address")
}

let offline = try await SprWallet.open(
    config: config,
    solanaPubkey: account,
    derivationSignature: signature,
    transport: CannedTransport(fails: true)
)
do {
    _ = try await offline.overview(from: ReadFrom())
    check(false, "a transport that throws fails the call")
} catch WalletError.Client(let reason) {
    check(reason.contains("connection refused"), "a transport that throws fails the call with its reason")
}

// A transaction comes back unsigned: the application's signer signs the
// message as it is, and `signedTransaction` leaves the fee payer's slot for
// the fee payer.
let sponsor = base58(Curve25519.Signing.PrivateKey().publicKey.rawRepresentation)
let deposit = try await wallet.deposit(
    feePayer: sponsor,
    depositor: nil,
    deposits: [DepositRequest(mint: nil, tokenProgram: nil, amount: 1_000, createInterface: false)]
)
check(deposit.signers == [sponsor, account], "a deposit is built for a fee payer, and the account signs beside it")
let rotated = try await wallet.deposit(
    feePayer: sponsor,
    depositor: nil,
    deposits: [DepositRequest(mint: nil, tokenProgram: nil, amount: 1_000, createInterface: false)],
    treeId: 2
)
check(rotated.message != deposit.message, "a deposit goes to the tree it is told")
let signedDeposit = try signedTransaction(
    message: deposit.message,
    signatures: [TransactionSignature(signer: account, signature: try signer.signature(for: deposit.message))]
)
check(signedDeposit.count == deposit.message.count + 2 * 64, "the signed transaction holds a slot for each signer")
do {
    _ = try signedTransaction(
        message: deposit.message,
        signatures: [TransactionSignature(signer: account, signature: try signer.signature(for: Data("other".utf8)))]
    )
    check(false, "a signature of other bytes is refused")
} catch WalletError.InvalidRequest {
    check(true, "a signature of other bytes is refused, as WalletError")
}

let step = try await wallet.registrationStep(feePayer: sponsor)
check(step?.step == .register && step?.transaction.signers.count == 2, "an unregistered wallet's first step is its record")

do {
    _ = try await wallet.transfer(
        from: ReadFrom(), feePayer: sponsor, recipient: .account(address: sponsor), mint: nil, amount: 1
    )
    check(false, "an unregistered recipient is refused")
} catch WalletError.RecipientNotRegistered {
    check(true, "an unregistered recipient is refused before anything is built")
}

let registry = try assetRegistryAddress(mint: sponsor)
check(registry.isEmpty == false, "the pool's entry for a mint has an address")

// What a read learned is the application's to keep: the wallet keeps none of
// it, and a read given it back starts from there.
check(overview.resumed == false && overview.state.isEmpty == false, "a read returns the state to store")
let restarted = try await SprWallet.open(
    config: config,
    solanaPubkey: account,
    derivationSignature: signature,
    transport: transport
)
let resumed = try await restarted.overview(from: ReadFrom(state: overview.state, landedSlot: nil))
check(resumed.resumed, "a new wallet of the same account reads from the stored state")
let other = try await restarted.overview(from: ReadFrom(state: Data([9, 9]), landedSlot: nil))
check(other.resumed == false, "and from no other bytes")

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

// The generated Kotlin bindings, compiled and run on the JVM against the
// library on this machine (scripts/test-kotlin.sh): a transport written in
// Kotlin answers the wallet, calls are suspended, and failures are caught as
// `WalletException`. No network: the transport answers every request itself.

import dev.helius.spr.DepositRequest
import dev.helius.spr.ReadFrom
import dev.helius.spr.RegistrationStatus
import dev.helius.spr.RegistrationStep
import dev.helius.spr.SprTransport
import dev.helius.spr.SprWallet
import dev.helius.spr.TransactionSignature
import dev.helius.spr.TransferRecipient
import dev.helius.spr.TransportException
import dev.helius.spr.TransportRequest
import dev.helius.spr.TransportResponse
import dev.helius.spr.WalletConfig
import dev.helius.spr.WalletException
import dev.helius.spr.assetRegistryAddress
import dev.helius.spr.derivationMessage
import dev.helius.spr.sdkVersion
import dev.helius.spr.signedTransaction
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Collections
import kotlin.system.exitProcess
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

/**
 * What an application implements over OkHttp. This one is a Solana RPC at
 * slot 5 with no account at any address and an indexer with no transactions,
 * or it fails every request.
 */
class CannedTransport(private val fails: Boolean = false) : SprTransport {
    val methods: MutableList<String> = Collections.synchronizedList(mutableListOf())

    override suspend fun send(request: TransportRequest): TransportResponse {
        val call = String(request.body)
        val method = Regex("\"method\":\"([^\"]+)\"").find(call)?.groupValues?.get(1) ?: ""
        methods += method
        if (fails) throw TransportException.Failed("connection refused", null)
        val id = Regex("\"id\":(\"[^\"]*\"|\\d+)").find(call)?.groupValues?.get(1) ?: "0"
        val result = when {
            request.url.startsWith("https://indexer.example/") ->
                """{"context":{"blockTime":0,"slot":5},"data":[],"paginationToken":null}"""
            method == "getSlot" -> "5"
            // Any 32 bytes in base58: which cluster the RPC is of.
            method == "getGenesisHash" -> "\"11111111111111111111111111111111\""
            // Any 32 bytes in base58.
            method == "getLatestBlockhash" ->
                """{"context":{"slot":5},"value":{"blockhash":"11111111111111111111111111111111","lastValidBlockHeight":100}}"""
            else -> """{"context":{"slot":5},"value":null}"""
        }
        return TransportResponse(
            status = 200u,
            headers = mapOf("content-type" to "application/json"),
            body = """{"jsonrpc":"2.0","id":$id,"result":$result}""".toByteArray(),
        )
    }
}

fun base58(bytes: ByteArray): String {
    val alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    var value = BigInteger(1, bytes)
    val text = StringBuilder()
    val base = BigInteger.valueOf(58)
    while (value.signum() > 0) {
        val (quotient, remainder) = value.divideAndRemainder(base)
        text.append(alphabet[remainder.toInt()])
        value = quotient
    }
    repeat(bytes.takeWhile { it == 0.toByte() }.size) { text.append('1') }
    return text.reverse().toString()
}

fun sign(keys: KeyPair, message: ByteArray): ByteArray =
    Signature.getInstance("Ed25519").run {
        initSign(keys.private)
        update(message)
        sign()
    }

fun check(condition: Boolean, what: String) {
    if (!condition) {
        System.err.println("FAILED: $what")
        exitProcess(1)
    }
    println("ok: $what")
}

fun main() = runBlocking {
    val config = WalletConfig(rpcUrl = "https://rpc.example", indexerUrl = "https://indexer.example/v1/spr")

    val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    // The last 32 bytes of the encoded key are the raw Ed25519 public key.
    val account = base58(keys.public.encoded.takeLast(32).toByteArray())
    val signature = sign(keys, derivationMessage(account))

    check(sdkVersion().isNotEmpty(), "the library answers a plain call")

    val transport = CannedTransport()
    val wallet = SprWallet.open(config, account, signature, transport)
    check(transport.methods.isEmpty(), "opening a wallet asks nothing")

    check(
        wallet.registrationStatus() == RegistrationStatus.NOT_REGISTERED,
        "a call reaches the chain through a Kotlin transport",
    )
    check(transport.methods == listOf("getAccountInfo"), "the transport saw the wallet's one request")

    val overview = wallet.overview(ReadFrom())
    check(
        overview.balances.isEmpty() && overview.activity.isEmpty() &&
            overview.unresolvedAssets.assetIds.isEmpty(),
        "an empty wallet reads as empty",
    )
    check(
        "getSlot" in transport.methods && "getShieldedTransactionsByTags" in transport.methods,
        "an overview asks the RPC for its slot and the indexer for the wallet's transactions",
    )

    val first = async { wallet.registrationStatus() }
    val second = async { wallet.mergingEnabled() }
    check(
        first.await() == RegistrationStatus.NOT_REGISTERED && !second.await(),
        "two calls made at once both resolve",
    )

    try {
        SprWallet.open(config, account, sign(keys, "another message".toByteArray()), transport)
        check(false, "a signature of another message is refused")
    } catch (failure: WalletException.InvalidDerivationSignature) {
        check(true, "a signature of another message is refused, as WalletException")
    }

    try {
        derivationMessage("not an address")
        check(false, "a malformed address is refused")
    } catch (failure: WalletException.InvalidAddress) {
        check(failure.address == "not an address", "a malformed address is refused, with the address")
    }

    // A transaction comes back unsigned: the application's signer signs the
    // message as it is, and `signedTransaction` leaves the fee payer's slot
    // for the fee payer.
    val sponsorKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val sponsor = base58(sponsorKeys.public.encoded.takeLast(32).toByteArray())
    val deposit = wallet.deposit(
        sponsor,
        null,
        listOf(DepositRequest(mint = null, tokenProgram = null, amount = 1_000u, createInterface = false)),
    )
    check(deposit.signers == listOf(sponsor, account), "a deposit is built for a fee payer, and the account signs beside it")
    val rotated = wallet.deposit(
        sponsor,
        null,
        listOf(DepositRequest(mint = null, tokenProgram = null, amount = 1_000u, createInterface = false)),
        treeId = 2u,
    )
    check(!rotated.message.contentEquals(deposit.message), "a deposit goes to the tree it is told")
    val signedDeposit = signedTransaction(
        deposit.message,
        listOf(TransactionSignature(signer = account, signature = sign(keys, deposit.message))),
    )
    check(signedDeposit.size == deposit.message.size + 2 * 64, "the signed transaction holds a slot for each signer")
    try {
        signedTransaction(
            deposit.message,
            listOf(TransactionSignature(signer = account, signature = sign(keys, "other".toByteArray()))),
        )
        check(false, "a signature of other bytes is refused")
    } catch (failure: WalletException.InvalidRequest) {
        check(true, "a signature of other bytes is refused, as WalletException")
    }

    val step = wallet.registrationStep(sponsor)
    check(
        step?.step == RegistrationStep.REGISTER && step.transaction.signers.size == 2,
        "an unregistered wallet's first step is its record",
    )

    try {
        wallet.transfer(ReadFrom(), sponsor, TransferRecipient.Account(sponsor), null, 1u)
        check(false, "an unregistered recipient is refused")
    } catch (failure: WalletException.RecipientNotRegistered) {
        check(true, "an unregistered recipient is refused before anything is built")
    }

    check(assetRegistryAddress(sponsor).isNotEmpty(), "the pool's entry for a mint has an address")

    // What a read learned is the application's to keep: the wallet keeps
    // none of it, and a read given it back starts from there.
    check(!overview.resumed && overview.state.isNotEmpty(), "a read returns the state to store")
    val restarted = SprWallet.open(config, account, signature, transport)
    check(
        restarted.overview(ReadFrom(state = overview.state)).resumed,
        "a new wallet of the same account reads from the stored state",
    )
    check(
        !restarted.overview(ReadFrom(state = byteArrayOf(9, 9))).resumed,
        "and from no other bytes",
    )

    val offline = SprWallet.open(config, account, signature, CannedTransport(fails = true))
    try {
        offline.overview(ReadFrom())
        check(false, "a transport that throws fails the call")
    } catch (failure: WalletException.Client) {
        check(
            "connection refused" in failure.reason,
            "a transport that throws fails the call with its reason",
        )
    }

    val reopened = SprWallet.openWithKeys(config, account, wallet.exportKeys(), transport)
    check(
        wallet.shieldedAddress() == reopened.shieldedAddress(),
        "the exported keys open the same wallet",
    )

    wallet.discard()
    try {
        wallet.balances()
        check(false, "a closed wallet refuses")
    } catch (failure: WalletException.WalletClosed) {
        check(true, "a closed wallet refuses, as WalletException")
    }

    println("kotlin bindings: all checks passed")
}

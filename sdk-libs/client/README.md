# Clients

A client owns the three services a private transaction needs: the Solana
RPC (`R`), the indexer (`I`) and the prover.

## Blocking and async

`AsyncSprClient<R, I>` is the client; `SprClient<R, I>` is the same
client for blocking callers, run on a Tokio runtime it owns, over a blocking
`R` and `I` lifted onto the blocking pool by `Blocking`. There is one
implementation of everything; the blocking client runs it to completion.

```rust
let policy = SignedTeePolicy::for_network(TeeNetwork::Mainnet);
let client = SprClient::from_urls(rpc, indexer_url, prover_url, Some(policy))?;
// AsyncSprClient::from_urls takes the same arguments.
```

or from the services: `SprClient::new(rpc, indexer, prover)` with a
`SprIndexer` and a `ProverClient`, `AsyncSprClient::new` with their
`async` counterparts. `from_urls` accepts https, or http to loopback only;
`check_service_url` is that check for a caller building its own services.
The fourth argument to both URL constructors (including
`from_urls_allowing_insecure_http`) is the prover's policy. Pass `None` for
loopback development; remote proving without a policy fails before HTTP.

Use the blocking client from plain threads or inside a multi-thread runtime,
as `solana_rpc_client`'s blocking client. Inside a `current_thread` runtime
(a default `#[tokio::main]` or `#[tokio::test]`) every call fails with
`ClientError::BlockingInsideRuntime`; use the `async` client there. A
generic helper over the blocking client bounds its RPC with `BlockingRpc`
and its indexer with `BlockingIndexer`.

## Your own HTTP client

`spr_api::HttpClient` and `BlockingHttpClient` carry one request and answer
with the server's response, nothing more: routes, retries, polling, timeouts
and TEE encryption stay with the client, so the transport is not trusted with
any of them. `SprApi::with_client`, `ProverClient::with_client` and
`AsyncProverClient::with_client` take an implementation; `HttpResponse`
carries the headers because a TEE prover answers with ciphertext. Give a
blocking client an HTTP client of its own rather than a clone shared with
another runtime.

Without the `reqwest` feature neither crate links reqwest and only
`with_client` builds a client; `solana-rpc` still links it through
`solana-rpc-client`, so a wallet that wants none brings its own `Rpc` too.

## Proving and submitting

```rust
let signature = Submission::new(&signed, fee_payer, &authority)
    .send_sync(&client, &[&fee_payer_keypair])?;   // async: .send(&client, ..).await
```

proves, signs, sends and waits until the transaction is confirmed and
indexed. `finish_unsigned_sync` / `finish_unsigned` stop at the unsigned
message, for a fee payer whose key lives elsewhere. The message carries a
blockhash fetched beside the proof. If that request is still pending when proving
succeeds, the client cancels it and fetches again immediately. A completed request
is reused only if it succeeded and began at most ten seconds ago, including RPC
response latency. A proof error returns immediately without waiting for the
blockhash request. Merge submissions use the same rule.
The ten-second limit controls prefetch reuse; blockhash expiration follows chain
state and the returned `last_valid_block_height`.

An unsigned message comes with what it was compiled from: its `instructions`
and its `compute_budget` (`UnsignedMessage`, which the registration and merge
builders return too). A caller that wants something else in the same
transaction, such as the token account a withdrawal pays into, adds its
instruction to them and compiles again for the same fee payer, blockhash and
budget:

```rust
let unsigned = Submission::new(&signed, fee_payer, &authority).finish_unsigned_sync(&client)?;
let mut instructions = unsigned.instructions.clone();
instructions.insert(0, CreateAssociatedTokenAccount { payer, owner, mint, token_program }.instruction());
let unsigned = unsigned.with_instructions(instructions)?;
```

A proof binds none of the message, so nothing is proved again.

`Submission::with_prover(Arc<dyn Prover>)` proves one submission with a
prover of the caller's, such as one on the device; `with_prover` on either
client builds one that proves every submission that way. Either prover only
proves what the client hands it, so the client fetches the proof data itself
and nothing reaches a prover server.

A remote prover requires a caller-supplied URL and policy. The SDK pins who
signs each network's prover policy, so a client follows new prover releases
without an SDK release. It downloads the signed policy again whenever it
attests again, every `max_age_secs` of the policy, and never uses it once its
release or its freshness part expires. The policy also names the wire version:
the client speaks `v2` to a network that publishes a `v2` policy and `v1` to one
that does not, and moves when the network does:

```rust
let prover = ProverClient::new(prover_url)
    .with_tee(SignedTeePolicy::for_network(TeeNetwork::Mainnet));
```

`SprClient::from_urls` takes the same policy as `Some(policy)`.

An application that reviews each release itself passes its own release
signers as `SignedTeePolicy::new(url, PolicySigners::new(network, keys, threshold)?)`.
It then proves through a prover redeployment only once it has signed and
published that release: `for_network` follows the network's releases, a policy
under other signers follows theirs.
Fixed pins from a policy file, `TeePolicy::from_file_json` passed to
`with_fixed_tee`, need the `fixed-tee-policy` feature, which is off by
default. They never expire and follow no release, so a client built on them
stops proving at the next prover redeployment. They are for operator tooling
that attests a prover before a signed policy covers it; applications use
`with_tee`.

The SDK embeds no prover URLs. The same policy parameter works
with a direct prover URL, a unified Helius API URL or a proxy path. Remote calls
without a policy fail before HTTP. Only loopback development without a proxy
permits plaintext. The explicit `for_tree_batches()` mode permits public
nullifier-tree batch proofs in plaintext and refuses every other proof.

The [TEE deployment guide](../../prover/tee/README.md) records the reviewed
policies and measured-build provenance. An older SDK can use a new deployment
policy when its schema, attestation protocol and circuits remain supported.
Image rebuilds and key rotations alone do not require an SDK release.

For readiness through the Helius API, use attestation and proving-key checks.
`check_indexed` and `check_setup(IndexerRequirement::Required)` also call the
operator `/health` route, which is not part of the public gateway API.

## Merging

A merge turns up to 51 plain UTXOs (`MAX_PLAIN_MERGE_INPUTS`) of one asset
on one tree into one. The owner enables it once by selecting the merge
encryption scheme with
`set_merge_encryption_instruction(owner, MergeEncryptionScheme::PoseidonCtrV1)`,
which the owner signs; after that a merge with that scheme needs no owner
signature.

```rust
let inputs = select_merge(spendable.utxos(), asset, MERGE_DEFAULT_INPUT_COUNT, &reserved)?;
let tree_id = inputs[0].tree_id();
let merge = MergeTransaction::new(inputs)?
    .with_output_tree_id(tree_id)
    .with_expiry(now + 600)
    .encrypt(&keys)?;
let submission = MergeSubmission::new(&merge, owner, &address, &nullifier_key);
let signature = submission.send_sync(&client, &fee_payer)?;
```

`with_output_tree_id` is required in practice: without it the merged UTXO is
appended to tree 0. Pass the inputs' tree, or the tree the indexer names for
new outputs when that one is full or paused.

`prove_sync` checks the owner's record (PoseidonCtrV1 selected, same keys), fetches
the witness, proves and verifies the proof. The proof binds no fee payer, so
the `ProvedMerge` it returns is for any payer: `proved.instruction(payer)` is
the `merge_transact` to put in any message, for example a relayer's.
`finish_unsigned_sync(&client, fee_payer)` builds the message the payer signs
alone; `send_sync` signs, sends and waits as `Submission` does. As for
`Submission`, the generics and the blocking or async choice sit on these
methods, so `MergeSubmission` itself is a plain borrow. Set an expiry: until it passes,
anyone holding the proof can submit it. The proof request carries the
owner's nullifier secret, so a prover other than this process learns it and
every merged amount; `MergeSubmission::with_prover` keeps it in process.

## In process: litesvm

Any indexer serves a client. A blocking one answers the indexer half of
`Rpc` and implements `WitnessReader`, which has a default over `Rpc`:
`impl WitnessReader for MyIndexer {}`. `spr_program_test::SprProgramTest`
is one: `harness.into_client(ProverClient::local())
.with_proof_data_source(ProofDataSource::Client)` is a client whose RPC and
indexer are the litesvm harness, so a transfer proves, sends and confirms in
one process beside a prover server.

# Prover data source

`ProverClient` and `AsyncProverClient` use prover fetching by default.
Configure `PROVER_INDEXER_URL` and, when needed, `PROVER_INDEXER_API_KEY` on
the prover. The indexer must serve the same network. A prover without an
indexer refuses indexed requests with `ClientError::ProverIndexerUnconfigured`.

Opt into client fetching with
`with_proof_data_source(ProofDataSource::Client)`. Every prover URL, including
the Helius API, submits to `/prove/<key>`, polls `/prove/<key>/status`, and
uses `/prove/<key>/indexed` for prover-fetched data. Prover fetching remains
the default for every host. The Helius deployment must activate these REST
routes, pools and TEE header forwarding; the SDK does not infer capabilities
from the hostname. The setting lives on
`ProverClient` and `AsyncProverClient`. The `SprClient` method sets it on
the prover client it holds; a prover given with `with_prover` is handed the
data by the client. Custom-ring proof environments read it from the prover
client they are given.
Both modes support cached spends and merge outputs. The forester selects
client fetching with `--client-proof-data`.

The cache and its selected slots are public, so a one-input spend that reads
one slot, publishes no UTXO root and withdraws publicly reveals which cached
output it spends. Use the cache for short-lived batch work such as merges that
feed dependent proofs.
When a spend needs unlinkability, wait for tree inclusion and select no cache
slot. See "Cache privacy" in `docs/spec.md`.

Prover fetching sends locally prepared inputs to `/prove/<key>/indexed`. The prover
resolves Merkle paths and root contexts. The SDK binds the returned roots to
its original public statement and verifies the proof before returning
transaction data. `IndexerRpcConfig.require_slot` sets the minimum indexer
context slot for `SprClient` transactions; `UtxoScan::with_indexer_config`
applies it to wallet discovery, so a spend another client just made is read.
Wallet discovery and chain account reads still use the SDK's configured services.

`UtxoScan` scans the assets in the supplied `AssetRegistry` by default and
reports other asset ids and mints as unknown. Opt into on-chain SPL asset
discovery when the wallet should hold every registered asset:

```rust
let scan = UtxoScan::new(&keys, &assets)
    .with_indexer_config(IndexerRpcConfig::at_slot(confirmed_slot))
    .with_asset_discovery()
    .fetch(&client)?;
assets = scan.asset_registry;
```

A scan reads the wallet's whole history. To read only what is new, keep the
last result and resume from it. Tagged reads then ask the indexer for slots
after the result's checkpoint, and the outcome equals a full scan's. Pass the
result's asset registry: the checkpoint remembers the registry it decrypted
with, so a larger one rebuilds decryption of the transactions already read.
Notes that registry newly makes readable have their earlier spends read in
full, including outputs reached through those spends. Editing the result's
`asset_registry` does not change the checkpoint.

```rust
let next = UtxoScan::new(&keys, &scan.asset_registry)
    .with_indexer_config(IndexerRpcConfig::at_slot(confirmed_slot))
    .resume(&scan)
    .fetch(&client)?;
```

An unknown asset triggers one filtered `getProgramAccounts` read of the
pool's SPL registrations, validated by owner, layout and mint PDA. The lookup
requires the greater of `require_slot` and every transaction slot fetched so
far. A lagging Solana RPC fails the scan. Registry validation and merging use
indexed mint lookups, so loading registrations takes linear time.

The scan decrypts its already fetched transactions again and follows newly resolved
nullifiers without repeating tag queries. `fetch_spl_asset_registrations`
exposes the same validated lookup separately with an optional minimum context
slot. Reuse the returned registry to cache mappings across scans; the input
registry is unchanged, including
on failure. Outputs in assets still unresolved after discovery are skipped;
the scan continues following known assets' nullifiers and reports the remaining
ids and mints through `unknown_asset_ids` and `unknown_mints` in both `spendable`
and `history`. These fields indicate outputs omitted from the balances and
history; an unknown id is sender-provided and is not evidence of a valid asset
or balance. RPC failures and invalid or conflicting registrations still fail
the scan. Leave discovery disabled for an explicit asset allowlist.
Custom `Rpc` implementations must support
`get_program_accounts_filtered`, including its minimum context slot; discovery
never falls back to an unfiltered or stale program listing.

`IndexedTransferPreparation` selects confidential, ring, ring-authority or
anonymous EdDSA authorization. `IndexedMergePreparation` supports both merge rails and
cache outputs. Pass the prepared request to `prove_indexed`, which checks the
returned roots, verifies the proof and returns transaction data. A ring merge
returns `ProvenIndexedMerge::Ring`.

Transfer, merge and indexed ring policy requests prefer a proof in the HTTP
response. A capacity rejection can retry through the queue when Redis is
available. Indexed deposit audits use synchronous delivery. Forester batch
proofs use queued delivery.

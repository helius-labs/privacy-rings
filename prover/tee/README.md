# TEE prover

No audit report is checked in.

The TEE prover is the Go prover in an Intel TDX confidential VM on Phala Cloud. Proof requests are encrypted to a key that only the measured prover holds.
`prover/server/tee` serves the attestation and decrypts encrypted requests. The Rust and TypeScript SDKs verify the attestation and encrypt every call. `testdata` holds the vectors the three implementations share.
A client that requires a TEE sends a request only after an Intel-signed quote proves which image runs. Only the process that quote measures can read the request.

The same server also runs on the CPU in an AWS Nitro Enclave. `prover/server/Dockerfile.nitro` is its image, the `publish-nitro` workflow builds and measures the enclave image file with `prover/server/nitro/build-eif.sh`, and the deployment's infrastructure runs it.
The Go server speaks wire version v1. The Rust prover server of [`docs/prover-server.md`](../../docs/prover-server.md) speaks v2, from a Nitro Enclave alone. Both SDKs speak the version of the policy they are given: a policy that names its `platform` is v1, and a v2 policy names Nitro measurements alone. A network publishes one signed policy file per version, and a client follows the v2 file once it is published and the v1 file until then. A v1 enclave holds no attester key and signs no proof. The SDKs send its proofs without an attestation, and a shielded-pool program takes those only while it is built with `unattested-proofs`. A v2 enclave signs every proof.
This guide covers the Phala dstack deployment.

## Threat

A prover request carries the secret inputs of a proof, and the host operator and the Phala gateway handle every request byte outside the CVM.
The design denies them the plaintext request and the plaintext answer.
The guarantee should hold provided that

a) Intel TDX isolates the CVM memory and the DCAP collateral reflects the current TCB,
b) the measured image never writes a request body to logs or storage,
c) the holder of the Phala API key deploys only reviewed compose files and trusted database snapshots under the app, and
d) the Phala KMS releases the app key only to CVMs of the app.

The HPKE key derives from the app key, so precondition c is the trust root.
Any compose the API key holder deploys under the same app derives the same key and can open captured traffic.

## Building on it

Rust and TypeScript clients require a signed policy for every remote prover,
the Helius gateway included, and encrypt every call to the attested key. The
SDK pins each network's signed policy URL and release signers, and no prover
URL and no enclave measurement. Supply the prover URL and the network's policy
together; selecting a different hostname or path never selects or changes the
policy.

In Rust, pass a `SignedTeePolicy` to `ProverClient::with_tee` or
`AsyncProverClient::with_tee`, or as `Some(policy)` to `SprClient::from_urls`.
A `TeePolicy` of fixed pins, of either wire version, goes to `with_fixed_tee`, which exists only under
the `spr-client` feature `fixed-tee-policy`. The feature is off by default:
fixed pins never expire and follow no release, so a client built on them
stops proving at the next prover redeployment. They are for operator tooling
that attests a prover before a signed policy covers it. In TypeScript,
pass a `SignedTeePolicy` as `tee` to `ProverClient` or `proverTee` to
`SprClient`; the TypeScript SDK takes no fixed pins. A
missing policy fails before any remote HTTP request. Only a loopback prover
permits plaintext development; a Rust client using a proxy requires a policy
even for loopback. The forester's explicit `for_tree_batches` mode permits
plaintext nullifier-tree batch proofs, which carry only public tree data, and
refuses every other proof.

`sdk-libs/client/examples/tee_prove.rs` is the whole flow in one file: it
attests a prover under the network's signed policy, checks its proving keys
over the encrypted channel and gets one proof.

```sh
PROVER_API_KEY=<key> cargo run -p spr-client --example tee_prove -- \
    https://devnet.helius-rpc.com/v1/spr devnet \
    prover/prover-server/tests/fixtures/transfer_confidential_2_2.request.json \
    transfer_confidential_2_2.key
```

The CLI takes `--prover-tee-network <mainnet|devnet>` for that network's
signed policy and no fixed pins. `--prover-tee` also requires it. Each flag
has a variable, `ZOLANA_PROVER_TEE_NETWORK` and `ZOLANA_PROVER_TEE`; a typed
network wins over its variable, and only a command that contacts a prover
reads them. The operator tools in `xtask` also take fixed pins of either wire
version, as a bare policy or its `{ "deployment": ... }` file wrapper:
`xtask loadtest` accepts `--prover-tee-network <network>` or
`--prover-tee-policy <file>`, and refuses a remote prover without one before
loading wallets or starting workers.
`xtask tee-check <url> (--signed-policy <mainnet|devnet> | --policy <file>)`
attests and checks encrypted proving-key digests; `--signed-policy` downloads
the served policy and verifies it against the release keys the SDK pins, as a
wallet does. With `--prove <request.json> <key name>` it also returns
one encrypted proof and requires its signature to recover to the attester
the prover names, over the digest the program checks; it fails on a prover
that names none.
`--header <name>=<value>` goes on every request, the policy download
included, so it carries no secret. It reaches an enclave
generation that is served but not active (`spr-tee-generation=<name>`), and
`--resolve <host>=<ip>` reaches the prover through a tunnel into a network
its edge admits. For a unified Helius API, callers may supply the same
`/v1/spr` base URL for Photon and the prover, with the appropriate policy;
the SDK keeps its query authentication on the attestation and encrypted calls.

A server started with `--tee` rejects a plaintext request before reading its body, except on the attestation, `/auth`, `/ready`, `/health` and `/proving-keys` routes.

### Updating pins

Each deployment policy pins the enclave measurements and HPKE public key.
A new image or key rotation requires a new reviewed policy, supplied by the
application. Never obtain trust pins from the prover's own response.
`xtask tee-policy <url> --policy <file>` creates or extends the specified
standalone policy file after attestation and encrypted proving-key checks.
It never rewrites SDK code. To measure a Nitro enclave independently before
pinning it, pull the image with `docker pull --platform linux/amd64 <image@sha256:digest>`,
run `prover/server/nitro/build-eif.sh <image@sha256:digest> <out-dir>`
and pass its `measurements.json` as `--expect-pcrs`.

Keep policies in `prover/tee/deployments` for code review. Publish reviewed
policies as versioned JSON assets on the corresponding GitHub release, together
with checksums and measured-build provenance, so operator tooling can verify a
release's pins or publish them into a signed policy. Applications use
`SignedTeePolicy`, which downloads the network's policy from a file whose
release enough of the release signers the SDK pins (or the application's own
release signers) have signed and whose freshness part the freshness keys that
release names have signed, reads it again every `max_age_secs` and after a
prover loses its key, keeps it through failed downloads until either part
expires, and never uses it after that; see the wire contract's signed policy
section. `prover/tee/policy` builds, signs and verifies that file and runs the
Lambda that keeps it fresh.
A deployment policy can be used by an older SDK when its policy schema,
attestation protocol, wire format and circuit set remain compatible; an image
rebuild or key rotation alone does not require an SDK release.

## Mainnet: v0.6.0-alpha

| Network | Photon RPC and Nitro prover |
| --- | --- |
| Mainnet | `https://mainnet.helius-rpc.com/v1/spr?api-key=<API_KEY>` |
| Devnet-e | `https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>` |

[mainnet-v0.6.0-alpha.json](deployments/mainnet-v0.6.0-alpha.json) contains the
mainnet PCR0–PCR2 and HPKE key. The measurements come from
[publisher run 40780091744](https://github.com/helius-labs/zolana/actions/runs/40780091744),
job `publish / mainnet-tee-2`, rather than the prover response. The exact
[measurement record](deployments/mainnet-v0.6.0-alpha-measurements.json) includes
the image digest, EIF SHA256, measured Photon endpoint and build settings.
The publisher also created
[build provenance](https://github.com/helius-labs/zolana/attestations/61035258)
for the EIF and measurement record. Its source and build-tooling commit is
`8ae430a154e22bafa819a570d383d04e2046e802` (`v0.6.0-alpha`), using Aeglos CPU
with concurrency 8. The EIF SHA256 is
`be011b1ec314abd5fa4838bc43bdda8abe03fae261e3ecb7259d1db05a2505f7`.

Verify the checked-in measurement file against the publisher's signed
provenance with:

```sh
gh attestation verify prover/tee/deployments/mainnet-v0.6.0-alpha-measurements.json \
  --repo helius-labs/zolana \
  --signer-workflow helius-labs/zolana/.github/workflows/publish-nitro.yml
```

The HPKE key was taken from AWS-signed attestation only after verifying the
certificate chain, fresh nonce, key binding and independently measured PCRs.
The recorded attestation in `testdata/mainnet_tee_2_attestation.json` lets both
SDKs check those bindings offline. Live tests also attest and generate an
encrypted synthetic transfer proof using caller-supplied URLs and policy files.

Applications supply the network's `SignedTeePolicy` as `proverTee` (or `tee`
on `ProverClient`), and `with_tee` in Rust. Operator tooling in Rust loads a
reviewed policy file through `TeePolicy::from_file_json` and `with_fixed_tee`,
under the `fixed-tee-policy` feature. These parameters work
with direct, unified API and proxy URLs. The SDK pins each network's signed
policy URL and release signers and no prover URL. The two published
policies reject each other's enclave measurements and keys.

For source pinning, the core program release artifacts are recorded by
[`v0.6.0-alpha`](https://github.com/helius-labs/zolana/releases/tag/v0.6.0-alpha)
at `8ae430a154e22bafa819a570d383d04e2046e802`; their sizes and SHA256 digests
are in that release's manifest. `ts-sdk-v0.6.0-alpha` at
`62e8a4ac11362d7af6c308eabb38d58baa9b3e3f` identifies the TypeScript SDK source.
Publishing either release does not establish which program binary is deployed;
that requires comparing the deployed program to the release artifact.

## devnet-e: v0.6.0-alpha

[devnet-e-v0.6.0-alpha.json](deployments/devnet-e-v0.6.0-alpha.json) records the
measurements and HPKE key of the enclave build this section describes. Devnet
has since moved to later builds, which the devnet signed policy lists, so the
file no longer attests the prover the gateway serves. The SDK tests keep it as
a fixture next to the attestations recorded from that build.
The prover uses the source pinned by
[v0.6.0-alpha](https://github.com/helius-labs/zolana/releases/tag/v0.6.0-alpha).
Its client prover runs Aeglos CPU in a Nitro Enclave and fetches indexed proof
data from Photon. Applications reach it under the devnet signed policy.

| Service | URL |
| --- | --- |
| Client TEE prover and Photon | `https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>` |

Supply the URL and the devnet signed policy. In Rust:

```rust
use spr_client::prover::{
    indexed::ProofDataSource,
    tee::{SignedTeePolicy, TeeNetwork},
    ProverClient,
};

let prover = ProverClient::new(prover_url)
    .with_tee(SignedTeePolicy::for_network(TeeNetwork::Devnet))
    .with_proof_data_source(ProofDataSource::Prover);
prover.attest()?;
```

In TypeScript:

```ts
import { SignedTeePolicy, SprClient } from "@heliuslabs/spr/client";

const client = new SprClient({
  solanaRpcUrl: "https://devnet.helius-rpc.com/?api-key=<API_KEY>",
  indexerUrl: "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>",
  proverUrl: "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>",
  proverTee: SignedTeePolicy.forNetwork("devnet"),
  proofDataSource: "prover",
});
await client.attestProver();
```

The prover proof-data setting uses `/indexed`, including
`/prove/transfer_confidential_1_2/indexed`, so the prover fetches Merkle proofs.
From the repository root, check attestation and encrypted proving-key digests
under the signed policy:

```sh
cargo run -p xtask -- tee-check "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>" \
  --signed-policy devnet
```

An operator checks one deployment's own pins with `--policy <file>` in place of
`--signed-policy devnet`. That passes only while the gateway serves the
deployment the file pins: the file recorded above now fails with `measurement`.

The policy matches the measured EIF from
[publisher run 40784786893](https://github.com/helius-labs/zolana/actions/runs/40784786893),
with EIF SHA256 `78355457ec0916ac00f6fd6c8f169997fccb5a3348613730d6cf3819511fc564`.
Live attestation, encrypted key checks and an encrypted indexed proof were
verified against it. A future enclave build requires newly measured and
reviewed deployment pins, published into the devnet signed policy.

## Roles

The prover operator holds the Phala API key and the prover API key.
The operator publishes the reviewed policy with the deployment release and in its signed policy file. Applications supply `SignedTeePolicy` to the SDK; operator tooling may pass the standalone policy file directly.
The client verifies the attestation against that policy and encrypts each call.
Intel signs the quote, and NVIDIA's NRAS signs the GPU verdict.

## How it works

`light-prover start --tee dstack` asks the dstack guest agent for a KMS-derived secret, and RFC 9180 `DeriveKeyPair` turns it into an X25519 HPKE key.
Every instance of the app derives the same key.
[The wire contract](WIRE_CONTRACT.md) gives the attestation endpoint, report_data, the client checks and encryption of v1.
A passed attestation caches the key for `max_age_secs`, and the next call after that attests again.
An encrypted body decrypts only on its own route, and an unencrypted failure still lets retries work.
TEE servers reject queue mode because job IDs do not authorize clients.

The GPU build, tag `aeglos` with `PROVER_BACKEND=aeglos`, collects GPU evidence through NVML for every attestation.
It refuses a GPU with confidential computing off or devtools on, then checks the NRAS signatures, nonce and overall result inside the TDX guest.
The client relies on that measured check and on the report_data digest.
A failed GPU check fails the attestation and never omits the evidence.

Photon runs in the same CVM by default, on its own Postgres, and the prover reaches it at `http://photon:8784` on the compose network.
No indexer outside the CVM learns the leaves a proof spends.
Photon resumes from the last slot in its database or indexes from an empty database.
A snapshot restore requires its SHA256 digest in the measured compose. The CVM checks the downloaded bytes before calling `pg_restore`.
A snapshot is executable code supplied by its source database administrators. Pin only a snapshot from a trusted source. A digest authenticates the bytes and does not make their code safe.
Each snapshot digest uses separate database and restore volumes. A changed digest requires a new compose pin.

## Limits

- A remote prover without a caller-supplied policy is refused before HTTP.
- An application using an old policy refuses an updated image or key. Supply the newly reviewed policy; upgrade the SDK only if its supported policy or protocol is incompatible.
- The HPKE key has no forward secrecy, because it derives from the app key. Rotate by releasing a new app and a matching reviewed policy.
- The verifiers accept only dstack runtime events of the version 1 digest format, which the 0.5 OS images emit. An OS image that emits the version 2 format fails attestation.
- A newly revoked TCB shows only after the prover refreshes its collateral cache, because the client verifies the collateral the prover relays. A TCB status the pin does not list fails at once.
- A GPU prover cannot attest while NRAS is unreachable, because each attestation asks NRAS for a fresh verdict.

## Pitfalls

- A setting in the CVM environment is not measured. An indexer URL in the environment lets the API key holder redirect the leaves a proof spends. The indexer URL lives in the compose, and the env holds only keys, the RPC URL and the dump link.
- A prover URL without `api-key` fails attestation, because the attestation route sits behind the prover API key like the proof routes.
- A client without a TEE policy sends its witness in plaintext, and a TEE prover refuses it only after the gateway in front has read the body, so point only attesting clients at a TEE deployment.

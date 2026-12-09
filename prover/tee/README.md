# TEE prover

No audit report is checked in.

The TEE prover is the Go prover running inside an AWS Nitro Enclave. Proof requests are encrypted to a key that only the measured enclave holds.
`prover/server/tee` serves the NSM attestation and decrypts encrypted requests. The Rust and TypeScript SDKs verify the AWS-signed attestation document and encrypt every call. `testdata` holds the vectors the three implementations share.
A client that requires a TEE sends a request only after an AWS Nitro Secure Module attestation document proves which enclave image runs. Only the measured enclave holds the HPKE key that can read the request.

## Threat

A prover request carries the secret inputs of a proof, and the parent EC2 host and gateway handle every request byte outside the enclave.
The design denies them the plaintext request and the plaintext answer.
The guarantee holds provided that

a) AWS Nitro Enclaves isolate the enclave memory and the NSM signs only the measured EIF PCRs,
b) the measured enclave image never writes a request body to logs or egress connections, and
c) the KMS key policy releases the enclave seed only to enclaves whose PCR0–PCR2 match the reviewed release.

The key that signs proof attestations rests on a different condition: its seed is released to every enclave image the release certificate signed, so it holds while only reviewed images are signed.

## Building on it

Rust and TypeScript clients require a caller-supplied policy for every remote
prover, the Helius gateway included, and encrypt every call to the attested key.
The SDK contains no deployed prover URLs or static deployment pins. Supply the
prover URL and a reviewed policy (or `SignedTeePolicy::for_network` /
`SignedTeePolicy.forNetwork`) together; selecting a different hostname or path
never selects or changes the policy.

In Rust, pass a `TeePolicy` to `ProverClient::with_tee` or
`AsyncProverClient::with_tee`, or a `SignedTeePolicy` to `with_signed_tee`. In
TypeScript, pass `tee` to `ProverClient` or `proverTee` to `SprClient`. A
missing policy fails before any remote HTTP request. Only a loopback prover
permits plaintext development; a Rust client using a proxy requires a policy
even for loopback. The forester's explicit `for_tree_batches` mode permits
plaintext nullifier-tree batch proofs, which carry only public tree data, and
refuses every other proof.

The CLI takes `--prover-tee-policy <file>`, accepting either a bare policy or
its `{ "deployment": ... }` file wrapper. `--prover-tee` also requires a supplied
policy. `xtask loadtest` accepts `--prover-tee-policy <file>` too, and refuses
a remote prover without one before loading wallets or starting workers.
`xtask tee-check <url> --policy <file>` attests and checks encrypted
proving-key digests. For a unified Helius API, callers may supply the same
`/v1/spr` base URL for Photon and the prover, with the appropriate policy;
the SDK keeps its query authentication on the attestation and encrypted calls.

A server started with `--tee nitro` rejects a plaintext request before reading its body, except on the attestation, `/auth`, `/ready`, `/health` and `/proving-keys` routes.

### Updating policies

Each deployment policy pins the enclave measurements (`PCR0`–`PCR2`) and
optionally the release's HPKE public key. A new enclave image or key rotation
requires a new reviewed policy. Never obtain trust pins from the prover's own
response without independently verifying the measured build provenance.

Use `prover/tee/policy` (`cargo run -p spr-tee-policy --bin tee-policy`) to
build, sign, and verify the two-part signed policy files served to
`SignedTeePolicy` clients (see `prover/tee/policy/README.md`). Static reviewed
policies in `prover/tee/deployments` are kept for offline verification and
reference. A deployment policy can be used by an older SDK when its policy
schema, attestation protocol, wire format and circuit set remain compatible; an
image rebuild or key rotation alone does not require an SDK release.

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

Load the reviewed policy JSON and pass it to `teePolicyFromJson`, then supply
the result as `proverTee` (or `tee` on `ProverClient`). Rust accepts the same
file through `TeePolicy::from_file_json` and `with_tee`. These parameters work
with direct, unified API and proxy URLs; no endpoint constants or
network-specific policy selectors are built into the SDK. The two published
policies reject each other's enclave measurements and keys.

For source pinning, the core program release artifacts are recorded by
[`v0.6.0-alpha`](https://github.com/helius-labs/zolana/releases/tag/v0.6.0-alpha)
at `8ae430a154e22bafa819a570d383d04e2046e802`; their sizes and SHA256 digests
are in that release's manifest. `ts-sdk-v0.6.0-alpha` at
`62e8a4ac11362d7af6c308eabb38d58baa9b3e3f` identifies the TypeScript SDK source.
Publishing either release does not establish which program binary is deployed;
that requires comparing the deployed program to the release artifact.

## devnet-e: v0.6.0-alpha

[devnet-e-v0.6.0-alpha.json](deployments/devnet-e-v0.6.0-alpha.json) carries the
deployment's measurements and HPKE key for callers to supply.
The prover uses the source pinned by
[v0.6.0-alpha](https://github.com/helius-labs/zolana/releases/tag/v0.6.0-alpha).
Its client prover runs Aeglos CPU in a Nitro Enclave and fetches indexed proof
data from Photon. Supply this reviewed policy explicitly when using this deployment.

| Service | URL |
| --- | --- |
| Client TEE prover and Photon | `https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>` |

Supply the URL and reviewed policy. In Rust:

```rust
use spr_client::prover::{
    indexed::ProofDataSource, tee::TeePolicy, ProverClient,
};

let policy = TeePolicy::from_file_json(&std::fs::read_to_string(policy_path)?)?;
let prover = ProverClient::new(prover_url)
    .with_tee(policy)
    .with_proof_data_source(ProofDataSource::Prover);
prover.attest()?;
```

In TypeScript:

```ts
import { SprClient, teePolicyFromJson } from "@heliuslabs/spr/client";
import policyFile from "./prover-policy.json" with { type: "json" };

const client = new SprClient({
  solanaRpcUrl: "https://devnet.helius-rpc.com/?api-key=<API_KEY>",
  indexerUrl: "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>",
  proverUrl: "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>",
  proverTee: teePolicyFromJson(policyFile),
  proofDataSource: "prover",
});
await client.attestProver();
```

The prover proof-data setting uses `/indexed`, including
`/prove/transfer_confidential_1_2/indexed`, so the prover fetches Merkle proofs.
From the repository root, check attestation and encrypted proving-key digests:

```sh
cargo run -p xtask -- tee-check "https://devnet.helius-rpc.com/v1/spr?api-key=<API_KEY>" \
  --policy prover/tee/deployments/devnet-e-v0.6.0-alpha.json
```

The policy matches the measured EIF from
[publisher run 40784786893](https://github.com/helius-labs/zolana/actions/runs/40784786893),
with EIF SHA256 `78355457ec0916ac00f6fd6c8f169997fccb5a3348613730d6cf3819511fc564`.
Live attestation, encrypted key checks and an encrypted indexed proof were
verified against it. A future enclave build requires newly measured and
reviewed deployment pins.

## How it works

`light-prover start --tee nitro` either generates an ephemeral X25519 HPKE key at
boot (`ephemeral`) or unlocks a shared release seed from AWS KMS (`kms-release`)
using an NSM attestation document containing an ephemeral RSA-2048 OAEP key, then
derives the X25519 HPKE key via RFC 9180 `DeriveKeyPair`.
[The wire contract](WIRE_CONTRACT.md) gives the attestation endpoint,
`report_data`, the client checks and encryption.
A passed attestation caches the key for `max_age_secs`, and the next call after
that attests again.
An encrypted body decrypts only on its own route, and an unencrypted failure
still lets retries work.
TEE servers reject queue mode because job IDs do not authorize clients.

### Attester key

An image built with `ATTESTER_KMS_KEY_ARN` also signs the proofs it returns
([Attested proofs](../server/README.md#attested-proofs)). It derives that
secp256k1 key from a second seed, which a second KMS key releases by the same
attested `Decrypt`. The parent relays that key's ciphertext and encryption
context (`zolana-attester-seed`) next to the HPKE ones.

The two keys differ in what their policy admits:

| Key | Policy admits | Lives for |
| --- | --- | --- |
| `kms_key_arn`, HPKE seed | PCR0–PCR2 of one image | one image |
| `attester_kms_key_arn`, attester seed | PCR8, the release signing certificate | the network |

The program names one attester, so its seed must reach the next prover image
without a program upgrade. `publish-nitro.yml` signs the EIF of an image that
names an attester key with a KMS held ECDSA key, in the `nitro-release`
environment, from a commit on `main` or a `release/*` branch.

## Limits and pitfalls

- A remote prover without a caller-supplied policy is refused before HTTP.
- A prover URL without `api-key` fails attestation, because the attestation route sits behind the prover API key like the proof routes.
- A client without a TEE policy sends its witness in plaintext, and a TEE prover refuses it only after the gateway in front has read the body, so point only attesting clients at a TEE deployment.
- In `kms-release` mode, the HPKE key has no forward secrecy across boots of the same release; rotate by building a new EIF with a new KMS release key and publishing a new signed policy.
- Every signed image can release the attester seed, an old one included: there is no revocation of one image. A new signing certificate has a new PCR8, which the attester key policy does not admit, so a lost or expired certificate means a new attester key and a program upgrade. An enclave does not start from an EIF whose certificate expired.
- A debug enclave attests zero PCRs and gets neither seed.

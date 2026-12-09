# Prover, Proving Keys And Verifying Keys

## SPP Transaction Proving Keys & Verifying Keys

### Compile-time circuit features

`feature-gate` (`program-libs/feature-gate`) owns circuit feature definitions
and their binary metadata format. `shielded-pool-program/confidential-eddsa`
forwards to `feature-gate/confidential-eddsa` and enables the new in-circuit
Ed25519 default-ring family, including cached selectors. It is off by default.
The same descriptor checks allowed proving-key hashes and supplies the exported
ELF marker. Existing VK setup markers describe linked keys, not active features.

`just build-programs` leaves the feature off. Test recipes use
`just build-test-programs`, which explicitly sets
`SHIELDED_POOL_FEATURES=confidential-eddsa`; the host test crate also explicitly
enables the program feature. Run `just test-feature-gate` to check both compile
configurations. Inspect a binary with
`cargo run -p spr-protocol-cli -- circuit-features --so <program.so>`, or a
deployment with `circuit-features --program-id <id> --rpc-url <url>`.

The runtime-authorized transfer and anonymous EdDSA ownership
circuits live in `prover/server/circuits/spp_transaction/`. Their proving
systems are per-shape (`<nInputs>x<nOutputs>`); the supported shape set is
duplicated in places that MUST stay in sync: Rust
`program-libs/interface/src/shape.rs` (`SPP_SUPPORTED_SHAPES`, cost-ordered,
which automatic selection walks), the verifying-key table in
`program-libs/interface/src/verifying_keys/circuit.rs` (`circuit_key_item!`),
TS `sdk-libs/ts/src/interface/shape.ts`, Go
`prover-test/spp/protocol/shape.go` (`SupportedShapes`), Go
`prover/common/lazy_key_manager.go` (`transferSupportedShapes`), and the
key-generation list in `prover/server/scripts/generate_keys_transfer.sh`. The
in-circuit EdDSA rail (`CircuitId::ConfidentialEddsa`, circuit type
`transfer-confidential-eddsa`) has its own key set with the same mirrors:
Rust `CONFIDENTIAL_EDDSA_SHAPES` (`shape.rs`), the `confidential_eddsa` block
of `circuit_key_item!`, TS `CONFIDENTIAL_EDDSA_SHAPES` (`shape.ts`), Go
`ConfidentialEddsaShapes` (`prover-test/spp/protocol/shape.go`), Go
`confidentialEddsaShapes` (`lazy_key_manager.go`), and
`generate_keys_transfer.sh`. The
merge widths (8, 24 and 52) live in `MERGE_SUPPORTED_INPUT_COUNTS`
(`merge_transact.rs`), Go `spp_merge/shared` `SupportedInputCounts` and
`lazy_key_manager.go` `mergeSupportedInputCounts`.

### Generate proving keys (`.key`)

```bash
# All supported shapes, every rail -> prover/server/proving-keys/<rail>_<in>_<out>.key
prover/server/scripts/generate_keys_transfer.sh

# One shape directly (--circuit flag = transfer-confidential | transfer-ring |
# transfer-eddsa-ring | transfer-ring-authority | transfer-confidential-eddsa).
# Key files mirror the vk modules.
cd prover/server && go build -o light-prover .
./light-prover setup-transfer --circuit transfer-eddsa-ring --n-inputs 2 --n-outputs 2 \
    --output proving-keys/transfer_eddsa_ring_2_2.key
```

`setup-transfer` runs `groth16.Setup` and writes the full `TransferProofSystem`
(pk+vk+ccs). Keys are gitignored. The server lazy-loads
`proving-keys/<rail>_<in>_<out>.key` on first proof request for that shape.

### Distribute proving keys via S3 + CloudFront

The gitignored proving keys (transfer, merge, and the forester's batch
address-append) are distributed from a private S3 bucket fronted by CloudFront;
reads are credential-free (the keys are PUBLIC setup parameters, not secrets).
Which keys, their `sha256`, and the version-hashed prefix
(`proving-keys/<hash>/<name>.key`) are pinned by the committed lockfile
`prover/server/prover/provingkeys/proving-keys.lock`, embedded into the prover by
the `provingkeys` package -- it IS the proving-key version and changes in the same
commit as the verifying keys, so pk<->vk<->code drift is impossible.

The downloader (`EnsureProvingKey` in `key_downloader.go`) is cache-first: verify
an on-disk key against the lockfile `sha256` (offline), else HTTPS-GET
`<base>/<prefix>/<name>` and hard-fail unless the bytes match the pinned `size` +
`sha256`. The base URL defaults to the CloudFront domain defined in
`key_downloader.go` and is overridable with `ZOLANA_PROVING_KEYS_URL`; no GitHub
token, release tag, or `CHECKSUM`. Version-hashed folders are immutable, so a
rotation writes a NEW folder and leaves old ones untouched (old CLI -> old keys,
new CLI -> new keys; no CloudFront invalidation). CI caches
`prover/server/proving-keys` keyed by the lockfile hash.

Rotate keys with (needs the aws CLI + bucket write access):

```bash
prover/server/scripts/rotate_proving_keys.sh   # regen keys + vkeys + lock; upload new version folder
```

It regenerates the proving keys, the interface + nullifier-tree verifying
keys, the circuit fingerprints, and `proving-keys.lock`, then uploads the full set
to the new `proving-keys/<version-hash>/` folder. Commit the regenerated lockfile
together with the vkeys in ONE PR.

### Regenerate Rust verifying keys (`program-libs/interface/src/verifying_keys/`)

```bash
# keys_dir: absolute, or relative to prover/server (default proving-keys)
prover/server/scripts/regenerate_all_vkeys.sh [keys_dir]
```

Pipeline: `light-prover export-vk` writes the gnark `WriteRawTo` (uncompressed)
vk binary, then `cargo run -p xtask -- bsb22-vk <vk_bin> <proving_key> <out_dir> <filename> [--insecure-test-setup]`
calls `groth16_solana::vk::gnark::generate_bsb22_vk_file` to emit a
`pub const VERIFYINGKEY: Groth16Verifyingkey` per circuit, and `mod.rs` is
regenerated. The codegen lives in the `xtask` crate, which depends on the
`groth16-solana` fork pinned by git rev in the root `Cargo.toml`.
`spr-interface` depends on the same fork only to compile the committed
`verifying_keys/*.rs` constants.

Next to each `VERIFYINGKEY` the generator writes `VERIFYINGKEY_PROVING_KEY_SHA256`
(sha256 of the `.key` file, the value `proving-keys.lock` pins),
`VERIFYINGKEY_INSECURE_TEST_SETUP`, and an exported `VERIFYINGKEY_SETUP_TXT`
marker that stays in the program `.so`. Protocol vks (interface, tree,
custom-rings) are `SetupKind::Production`. The sdk-tests example vks come from
the shared setup CLI (`sdk-libs/gnark-ffi-prover`, `just regen-*-keys`) run with
`--insecure-test-keys`, which emits `SetupKind::InsecureTest`: a `compile_error!`
unless the crate enables its `insecure-test-setup` feature (on by default in
those example programs only). Without that flag the CLI sets up from system
randomness and emits `SetupKind::Production`, the setup an example deployment
uses. Each crate exposes `PROVING_KEY_SHA256S` (key file name -> sha256), and
`vk_proving_key_lock` tests pin every entry to `proving-keys.lock`.

A vk regen that does not rotate keys exports from the keys the lockfile pins.
Use the pinned keys, not whatever sits in `prover/server/proving-keys`: diff
every local key against the lockfile first, and point the scripts at a
directory of pinned keys when they differ. A correct regen only appends
metadata; `vk_fingerprint` must pass without a re-pin.

### Proving key checks (deployed program <-> clients <-> prover)

The same sha256 is checked at every hop, so a prover or a deployment on another
key set fails before a transaction is built instead of on-chain:

- Every proof the prover returns carries `provingKeySha256`, the digest of the
  bytes it loaded. The Rust `ProverClient` (`ExpectedProvingKey`) and the TS
  `ProverClient` reject a mismatch or a missing field (fail closed): deploy the
  prover before clients.
- `GET /proving-keys` (auth-exempt) lists every key with `expectedSha256`
  (lockfile), `loadedSha256` (`null` until loaded), and `available`.
  `ProverClient::check_proving_keys` / TS `checkProvingKeys` compare it at
  startup; `spawn_prover`, the forester, and `zolana dev prover start` run it.
  The Rust startup check covers the interface and nullifier-tree keys; the
  custom-ring keys are checked per proof by the custom-rings SDK (the TS table
  covers every lockfile key).
- `zolana vks list|check [--so <path> | --program-id <id>] [--expect <manifest>] [--shielded-pool] [--prover-url <url>]`
  reads the markers from a local build or any deployed program (upgradeable
  loader, loader-v4, or the legacy BPF loaders). `check` fails on a binary
  without markers or with an insecure test setup. `--expect` takes a
  sha256sum-style manifest (an example's `*-keys.CHECKSUM`) and also fails when
  a listed proving key (`*pk.bin` / `*.key`) is not embedded; `list` uses it to
  name keys. `--shielded-pool`, implied when reading the shielded-pool program
  id without `--expect` and required by `--prover-url`, instead validates the
  exact shielded-pool key set: it fails on an unknown digest or a missing key. Every program that links
  `spr-interface` with default features embeds all interface markers (the
  markers are exported statics), used or not.
  `tools/deploy-devnet.sh` runs it on the local build before deploying
  shielded-pool and on the deployed program after.
- The TS SDK keeps its own table (`sdk-libs/ts/src/interface/proving-keys.ts`),
  pinned to the lockfile by `test/proving-keys.test.ts`; a key rotation updates
  it in the same PR.

### BSB22 commitments (the in-circuit signature rails differ on purpose)

- **transfer_eddsa_ring (`AnonymousRingEddsa`) and transfer_confidential_eddsa
  (`ConfidentialEddsa`):** the Ed25519 signature gadget adds one BSB22
  commitment over private wires. Their vks have `vk_commitment_g2: Some(..)`
  and `vk_ic.len() == public_inputs + 2`. Proofs include `proofCommitment` +
  `proofCommitmentPok`, carried in the `CircuitId` payload
  (`AnonymousRingEddsaProofData`, `EddsaProofData`). Verify with
  `Groth16Verifier::new_with_commitment`.
- **transfer_confidential (`ConfidentialSigner`), transfer_ring
  (`ConfidentialRingEddsa`) and transfer_ring_authority (`RingAuthority`):**
  the Solana runtime verifies every signer, so these are standard Groth16 with
  zero commitments. Their vks have `vk_commitment_g2: None` and `vk_ic.len()
  == public_inputs + 1`. Verify with `Groth16Verifier::new`.

All verify in one binary built with the `bsb22` feature: `verify_common` runs
the standard Groth16 pairing for every proof and only adds the Pedersen PoK
pairing when a commitment is present. Dispatch on `vk.vk_commitment_g2.is_some()`
(or `CircuitId::bsb22_commitment()`). The Go prover marshals `proofCommitment`
as `omitempty`, so it is absent for the runtime-authorized rails and present
for the two in-circuit signature rails.

NOTE: the parser/verifier support a single commitment over **private** wires
only (empty `committed_wires`). Committing a **public** input (e.g.
`committer.Commit(c.PublicInputHash)`) records that wire in
`PublicAndCommitmentCommitted` and the parser rejects it with
`Bsb22UnsupportedMultiCommitment`. The runtime-authorized rails must
therefore stay standard Groth16 (no explicit `Commit`), not force a public-wire
commitment.

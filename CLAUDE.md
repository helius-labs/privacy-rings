# Zolana Contributor Notes

## Source Of Truth

`docs/spec.md` is the protocol source of truth. Do not edit it as part of
implementation cleanup unless that is the explicit task. If code, tests, and the
spec disagree, treat the code or tests as suspect first.

Document CI changes in [`.github/CI.md`](.github/CI.md) in the same commit. Keep its
workflow triggers and run commands up to date.

## Repo Structure

program-libs
- libraries used in programs
- are published as crates

programs
- must not depend on sdk libs
- are not published as crates

program-tests
- integration tests for programs
- are not published as crates

sdk-libs
- libraries to interact with programs

sdk-tests
- integration test programs for sdks

prover
- go circuits
- go prover server
- rust prover client

Circuits are written in Xark. `xark`, `xark-groth16` and `xark-wasm` are
the crates.io release (0.3.1), so the published SDK crates depend only on
released crates. `xark-cli` alone comes from the Xark fork at one Git
revision: the Zolana CLI embeds its build, setup and TypeScript client
generation, which only the fork exposes as a library. The
protocol circuit types and operations live in `sdk-libs/circuit`
(`spr-circuit`). ZK programs use the `spr-program` re-exports; standalone
circuits use `xark` and `spr-circuit` directly. `just check-deps` keeps Xark
and `spr-circuit` out of on-chain crates and the wallet SDK crates, and
optional in `spr-program`.

Native circuit execution reports a failed `require`/`require_eq` as
`CircuitErrorKind::RequirementFailed` only inside `spr_circuit::checked`;
outside it the requirement panics. Client code that runs circuit logic to
build a transaction must go through `checked`. Checks inside Xark itself
(`xark::require_ne`, the `to_bits` range check, inversion or division by zero)
still panic, inside `checked` too, with the compared values in the message.

## Where The Rest Lives

These files load on their own only when you open files under their directory.
Read the one for an area before changing anything it covers.

- `programs/CLAUDE.md`: Pinocchio 0.11 API, instruction module pattern, PDA
  helpers, account rules.
- `program-libs/interface/CLAUDE.md`: state struct and error patterns. All
  program errors are defined in the interface crate.
- `sdk-libs/instruction/CLAUDE.md`: instruction builder pattern.
- `prover/CLAUDE.md`: compile-time circuit features, supported shapes, proving
  and verifying keys, BSB22 commitments. The shape lists are mirrored across
  Rust, TS and Go and MUST stay in sync; read it before touching a shape, a
  proving key, or `program-libs/interface/src/verifying_keys/`.
- `services/photon/CLAUDE.md`: Photon builds and releases. Release tags and
  images are immutable; never move or overwrite one.

## Common Commands

Use `just` recipes for normal workflows:

```bash
just check-all
just test-hermetic
just test-shielded-pool
just test-sdk-libs
just test-programs
just test-cli
just clippy
```

`just test-hermetic` is the whole suite that needs nothing running, and CI runs
these same suites on every push. `just test-all` adds the prover-backed suites,
and the validator suites stay in their own recipes. Those tiers sit behind the
`proofs` and `localnet` Cargo features, so a plain `cargo test -p <crate>` never
starts a prover.

Program tests that load real SBF binaries need the local builds:

```bash
just build-programs
```

### Per-clone port isolation (`ZOLANA_PORT_OFFSET`)

Localnet/prover-backed tests bind fixed ports (RPC 8899, photon 8784, prover
3001), so two clones running them at once contend. To isolate a clone, set a
single offset in a local `.env` (gitignored, auto-loaded by `just` via `set
dotenv-load`); the justfile shifts every service port by it and derives the
matching URLs:

```bash
cp .env.example .env        # then set e.g. ZOLANA_PORT_OFFSET=100
```

Offset 100 -> RPC 8999, photon 8884, prover 3101. Use 0 / 100 / 200 / ... per
clone (stay below ~900). The justfile exports `ZOLANA_PROVER_URL`, and the
tests read `ZOLANA_LOCALNET_URL` / `ZOLANA_INDEXER_URL` / `ZOLANA_PROVER_URL`,
so the offset flows into every `just test-*` recipe. Individual
`ZOLANA_LOCALNET_RPC_PORT` / `ZOLANA_LOCALNET_PHOTON_PORT` /
`ZOLANA_LOCALNET_PROVER_PORT` (and the URL vars) still override the derived
value when set explicitly.

`ZOLANA_PROVER_URL` is the single source of truth for the prover: the client
connects there and `spawn_prover()` starts the spawned server on that URL's
port. Running `cargo test` directly (not via `just`) does not auto-load `.env`
-- export the vars yourself (`set -a; source .env; set +a`) or use `direnv`.

### Parallel localnet tests (`LocalnetPorts::for_test`)

Suites that boot through `spr_program_test::localnet::FixtureLocalnet`
(swap, timelock escrow, dynamic swap, rfq, compression) run in parallel: each
test passes its own number to `setup(n)`, which binds
`LocalnetPorts::for_test(n)`, the default ports shifted by `ZOLANA_PORT_OFFSET +
1000 * n`. The tests share this checkout's prover. Give every new test a number
no other FixtureLocalnet test uses; `just test-examples-validator` runs all of
them at once. The validator's WebSocket always takes the port above its RPC
port, and each Photon keeps its database in a temp dir named by its port.
Services are stopped by the port they listen on, never by process name. A
localnet's accounts and logs stay in `target/localnet/<label>-<rpc port>` until
that port's next start.

## Transactions Are v1, 4 KB, With No Lookup Tables

Every transaction this repository sends is **transaction v1** (SIMD-0385).
There is no legacy sender left and no address lookup table anywhere; a proof
carrying transaction simply fits.

- **The ceiling is 4,096 bytes**, not the 1,232-byte legacy packet. One size
  constant per language: `solana_message::v1::MAX_TRANSACTION_SIZE` in Rust,
  `TRANSACTION_SIZE_LIMIT` in `sdk-libs/ts`. Do not hand-roll a third.
- **The budget lives in the message header**, not in compute-budget
  instructions. Build through `spr_client::compile_message` (SDKs) or the
  operator's local `transaction::compile_message` helper and
  `ComputeBudgetConfig`; never construct a `v1::TransactionConfig` at a call
  site.
- **An unset header field is zero, not a default.** Omitting either the
  compute-unit limit or the loaded-accounts-data-size limit produces a
  transaction that cannot execute at all. `ComputeBudgetConfig::transaction_config`
  always writes both, and a test pins that.
- **The priority fee is a flat lamport total.** `ComputeBudgetConfig::with_priority_fee`
  writes that total into the v1 header. It does not take micro-lamports per
  compute unit.
- **Signing rejects a repeated signer**, where legacy partial signing tolerated
  one. That bites whenever the fee payer also owns a shielded input, so sign
  through `spr_client::sign_transaction`, which deduplicates. Signing and
  sending refuse a message that is not version 1.
- **Read back at `max_supported_transaction_version: 1`.** A v1 transaction
  requested at 0 comes back as an error rather than as the transaction. The
  value is a maximum, not a filter: it is what lets a v1 transaction be
  returned at all.
- A non-empty `loaded_addresses` list is an error. Version 1 carries every
  account in the message. Photon still decodes a legacy transaction that has
  only static keys, and it skips a transaction that uses an address lookup
  table instead of failing the block.

There is a second ceiling that moves with the shape rather than the bytes:
**v1 allows 64 account addresses**, and a wide spend adds one nullifier PDA per
input. `spr_client::transaction_size` reports both, and `xtask tx-size`
prints them per shape.

### The localnet runtime is surfpool

`just` starts surfpool, not solana-test-validator, pinned to a `-light` release
of `Lightprotocol/surfpool` built on **litesvm 0.16 / agave 4.2.x**. The
in-process tests run **litesvm 0.18 / agave 4.3.x**, so the two SVM revisions
differ until a `-light` release on litesvm 0.18 is pinned here.

**litesvm 0.16 is a hard floor, not a preference.** litesvm 0.14 and 0.15
*accept* a v1 transaction and then execute it on the legacy per-instruction
default, because they derive the budget by scanning instructions and a v1
message carries its ceilings in the header. Nothing fails loudly: cheap
transactions confirm, the priority fee is silently never charged, and only a
transaction heavy enough to exceed 200,000 units breaks. Agave below 4.2 is a
separate floor again -- 4.0.2 cannot deserialize a v1 transaction at all.

`program-tests/spp-test-validator/tests/transaction_v1.rs` guards this. Two of
its three probes assert a refusal and a charge rather than a success, because a
plain v1 transfer confirms against a backend that ignores the header entirely.
Do not "simplify" them into a single happy-path test.

## Code Style

- Keep protocol math in one canonical implementation and reuse it from tests.
- Keep public SDK surface deliberate; test-only helpers belong under
  `program-tests` unless they are useful to external developers.
- Avoid compatibility shims for removed Light/legacy surfaces.
- Prefer small, explicit helpers over broad abstractions.
- Comments should explain invariants, security constraints, or non-obvious
  layout decisions. Remove comments that only narrate the code.
- Never add `#[allow(clippy::too_many_arguments)]`. Restructure with the
  method-patterns skill instead: an operation struct holding all inputs plus a
  consuming method that takes only the signer/context (e.g.
  `EscrowSettle { .. }.sign(keypair, assets)`).
- Do not leak prover/circuit-internal terminology ("field element(s)",
  "witness") into public API names (types, methods, fields, modules of
  sdk-libs and sdk crates). SDK users think in proofs and their inputs: name
  such surfaces in that vocabulary (`ProofInputUtxo`, `proof_inputs`,
  `to_proof_inputs()`). Internal prover code (prover crates, Go circuits,
  private helpers) may keep the ZK terms.

## Testing

- Do not add tests that only exercise derived serialization, e.g. a borsh or
  wincode `serialize` -> `deserialize` round-trip asserting equality. They test
  the derive macro, not our code. Test behavior we actually implement
  (validation, field mapping, encode/decode logic, state transitions) instead.

## Instruction data

1. use [instruction-decoder](https://github.com/helius-labs/privacy-program-libs/tree/main/crates/instruction-decoder)
2. default light-zero-copy
3. if not hot path can use borsh

## wincode length prefixes (spr-transaction)

When choosing the length encoding for a wincode `containers::Vec<T, FixIntLen<..>>`:
- `Vec<u8>` (byte vectors: ciphertexts, program/ring data, can exceed 255 bytes) use `FixIntLen<u16>`.
- every other vector (element counts: records, recipient slots, recipient viewing keys; always small) use `FixIntLen<u8>`.

## Crate hierarchy

1. the program must only depend on the interface crate and possibly other low level crates that pull in as few dependencies as possible; it must not depend on its own sdks
2. sdks must not depend on test-utils, neither in deps nor dev-deps

## Proof generation for tests

1. Loading proving keys for big circuits takes a lot of time
2. tests should start a prover server if not started yet
3. The prover server should be lazy: load no proving keys on startup, load a key when a proof for it is first requested, then keep it loaded

## Releasing The TypeScript SDK

`@heliuslabs/spr` publishes manually with `npm publish` from `sdk-libs/ts`
and documents through the `ts-sdk-v<version>` tag workflow. Every
published-surface change updates `sdk-libs/ts/CHANGELOG.md` in the same
branch, written under `sdk-libs/ts/CHANGELOG-RULES.md`. `prepublishOnly`
refuses an undated or missing entry.

## Git Hygiene

The worktree may contain user changes. Do not revert unrelated edits. Keep PRs
small when possible: protocol/program changes, tooling cleanup, and prover
renames should be split unless the task explicitly asks for a combined change.

Review fixes and cleanup must not change `programs/` or `program-libs/` unless
the finding is a correctness or security bug in that code or the task asks for
the change. Report other findings there instead of fixing them.

## Solana account deserialization
- never deserialize an account twice

1. use solana_address::Address NOT solana_pubkey::Pubkey which is an alias of Address

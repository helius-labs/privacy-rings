# CI

Current behavior in this branch. Links contain the exact path filters and command arguments. PR filters consider the whole PR; changes to shared Cargo files can select broader checks.

Changes under `programs/` run every validation workflow.

Most validation jobs skip draft PRs. TypeScript and deployment-script checks also run on drafts.

Cargo resolves Xark from crates.io (0.3.1), except `xark-cli`, which comes from
the Xark fork commit pinned in the workspace dependencies: the Zolana CLI embeds
its build, setup and client-generation APIs, which only the fork exposes. Shared Rust
setup uses Cargo caching; no source checkout preparation or patch application is
required.

Browser program fixtures compile deterministic Xark test keys before comparing
native transactions and artifact checksums. The standalone Node suite checks its
native fixture, compiles the circuit/client, builds the stock Xark WASM runtime,
and verifies real proofs and rejected witness/public-input mutations.

1. [Protocol operations](workflows/protocol-ops.yml)

    **Triggered by:** PR/main changes to:

    1. `programs/`.
    2. `protocol-ops/`.
    3. `program-libs/`.
    4. `prover/server/`.
    5. `services/photon/`.
    6. Shared Cargo, toolchain, or CI setup files.

    **Runs:**

    1. Rust formatting: `cargo fmt`.
    2. Rust linting: `cargo clippy`.
    3. Go bridge: `go test ./...`.
    4. Remote-only build: `cargo check --no-default-features`.
    5. `forester`: `cargo test`.
    6. `spr-forester-prover`: `cargo test`.
    7. `spr-protocol-cli`: `cargo test`.
    8. `spr-protocol-instructions`: `cargo test`.
    9. `spr-smart-account-client`: `cargo test`.
    10. `spr-merkle-tree`: `cargo test`.
    11. Dependency boundaries: `just check-deps`.
    12. `spr-cli` consumer: `cargo check`.
    13. `spr-client` consumer: `cargo check`.
    14. `spr-program-test` consumer: `cargo check`.
    15. `spr-test-utils` consumer: `cargo check`.
    16. `shielded-pool-tests` consumer: `cargo check`.
    17. `spp-test-validator` consumer: `cargo check`.
    18. `ring-test-program` consumer: `cargo check`.
    19. `tree-bench` consumer: `cargo check`.
    20. `client-example` consumer: `cargo check`.
    21. `dynamic-swap-test` consumer: `cargo check`.
    22. `rfq-test` consumer: `cargo check`.
    23. `swap-test-validator` consumer: `cargo check`.
    24. `xtask` consumer: `cargo check`.
    25. `spr-tree`: `just test-tree`.
    26. Batch prover binary: `just build-prover-server`.
    27. Pinned 40×10 key: `target/prover-server download`.
    28. `spr-forester-prover` local 40×10 proof: `cargo test --test local_batch_proof -- --ignored`.
    29. `spr-forester-prover` Redis 40×10 proof: `cargo test --no-default-features --test remote_batch_proof -- --ignored`.

2. [Rust workspace](workflows/rust.yml)

    **Triggered by:** PR/main changes outside these ignored paths; `programs/**` overrides the exclusions:

    1. `protocol-ops/**`.
    2. `.github/workflows/protocol-ops.yml`.
    3. `prover/server/**`.
    4. `**/*.md`.
    5. `LICENSE*`.
    6. `.gitignore`.
    7. `sdk-libs/ts/**`.
    8. `sdk-tests/client/typescript/**`.
    9. `package.json`.
    10. `package-lock.json`.

    `prover/server/prover/provingkeys/**`, `prover/server/tee/testdata/**` and
    `docs/prover-server.md` also trigger it: `spr-prover-server` embeds the key
    lockfiles, reads the CMS fixtures and pins its error table to the spec.

    **Runs:**

    1. Rust formatting: `cargo fmt`.
    2. Test hygiene: `tools/check-test-hygiene.sh`.
    3. Unused dependencies: `cargo machete`.
    4. Rust linting: `just clippy`.
    5. Workspace compilation: `just check-all`.
    6. `spr-cli`: `cargo nextest run`.
    7. `xtask`: `cargo nextest run`.
    8. `spr-interface`: `cargo nextest run`.
    9. `spr-instruction`: `cargo nextest run`.
    10. `spr-protocol-instructions`: `cargo nextest run`.
    11. `shielded-pool-program`: `cargo nextest run`.
    12. `shielded-pool-tests`: `cargo nextest run`.
    13. `spr-user-registry`: `cargo nextest run`.
    14. `user-registry-tests`: `cargo nextest run`.
    15. `swap-program`: `cargo nextest run`.
    16. `spr-program-test`: `cargo nextest run`.
    17. `spr-program`: `cargo nextest run`, `cargo test`.
    18. `spr-keypair`: `cargo nextest run`, `cargo test --doc`.
    19. `spr-event-parser`: `cargo nextest run`.
    20. `spr-transaction`: `cargo nextest run`.
    21. `spr-client`: `cargo nextest run`, `cargo test --doc`.
    22. `spr-test-utils`: `cargo nextest run`.
    23. `spr-rpc-http`: `cargo nextest run`.
    24. `spr-circuit`: `cargo nextest run`.
    25. `spr-circuit-xark-fixture`: `cargo test`, building its circuit with the pinned `xark` CLI.
    26. `spr-gnark-ffi-prover`: `cargo nextest run`.
    27. `swap-prover`: `cargo nextest run`.
    28. `dynamic-swap-program` and `dynamic-swap-sdk`: `cargo test --release`.
    29. `sdk-libs/gnark-sdk`: `go test`.
    30. `spr-zk-standalone-fixture`: `just test-zk-standalone` compiles the circuit and
        test keys, fails on a verifier module that differs from the committed one,
        then runs `cargo test`.
    31. `spr-macros`: `cargo test`.
    32. `timelock-escrow-program`: `cargo test`.
    33. `zk-tests`: `cargo nextest run`.
    34. Wasm compilation: `just check-wasm`.
    35. Photon binary: `cargo build`.
    36. `spr-prover-server`: `just test-spr-prover-server`, which runs `cargo nextest run`
        in the default build and with `insecure-local` (the tests that run a local
        server require that feature, so a workspace build skips them) and checks
        that the default build holds none of the local mode's settings,
        then `just test-spr-prover-server-proofs`, which proves with the published
        `transfer_confidential_2_2`, `transfer_confidential_eddsa_2_8`, and
        `transfer_eddsa_ring_2_2` keys. The `tests / prover server e2e` job runs
        `just test-spr-prover-server-e2e`: the server in local mode on the prover port,
        against the `spr-client` and `shielded-pool-tests` suites that prove
        `transfer_confidential` and `merge`.
    37. SBF test programs: `just build-test-programs`, enabling `confidential-eddsa`, `insecure-test-attester` and `public-withdraw`.
        The job also uploads the escrow circuits and test keys it compiled
        (`target/zk/timelock-escrow-program`), which the escrow suite proves with.
    38. Unattested proofs: `just test-unattested-proofs` builds the shielded pool
        with `unattested-proofs` into `target/deploy-unattested-proofs`, checks
        its marker, and runs the proof-backed transact and merge attestation
        tests against it.
    39. Localnet tools: `just build-localnet-tools`.
    40. Localnet test archives: `just build-localnet-archives`.
    41. Localnet e2e: `just test-localnet-e2e-photon`.
    42. SPP lifecycle/decode: `just test-spp-validator-lifecycle-decode`.
    43. SPP merge: `just test-spp-validator-merge`.
    44. SPP randomized: `just test-spp-validator-randomized`.
    45. SPP proof CU: `just test-spp-validator-proof-cu`.
    46. Ring lifecycle: `just test-ring-validator`.
    47. Maximum transaction shapes: `just test-max-shapes-validator`.
    48. Swap and escrow: `just test-swap-and-escrow-validator`.
    49. Dynamic swap: `just test-dynamic-swap`.
    50. Compression: `just test-compression-validator`.
    51. RFQ settlement: `just test-rfq-validator`.
    52. Coverage: `just coverage`.

    The `tests / sdk-libs` job runs `just test-sdk-libs`, which includes
    `just test-spr-circuit` (items 24 and 25) and `cargo nextest run -p
    spr-uniffi`, the Rust tests of the Swift and Kotlin bindings, and
    `release-tag.sh --check`. The generated Swift and Kotlin themselves are
    compiled and run by the uniffi-precompile workflow below, when it runs. The `tests / zk program` job
    runs `just test-spr-program-unit` (the `spr-program` client tests with
    `client,compression,serde`) and `just test-spr-program-release`.

    `just test-spr-program-release` generates native escrow and dynamic-swap
    proving keys, checks the committed verifier modules, and runs their Rust
    circuit tests. It also runs the dynamic-swap SDK's checked-key loading smoke
    test. The localnet tools job uploads each dynamic-swap circuit's
    `<circuit>/circuit.xbc` and `<circuit>/pk.bin` as
    `dynamic-swap-zk-keys-${{ github.sha }}`; lifecycle jobs download them to
    `target/zk/dynamic-swap-program`.

    `just test-feature-gate` checks the feature-gate crate and shielded-pool
    admission with `confidential-eddsa` disabled and explicitly enabled, the
    attestation policy with `unattested-proofs` disabled and enabled, the
    `public_withdraw` entrypoint gate with `public-withdraw` disabled and
    enabled, plus the protocol CLI's binary inspection. It is part of
    `test-hermetic`. Production `just build-programs` leaves these three features
    disabled.

    The same recipe runs the interface's `attester_vector` test for a default
    build, with `devnet-attester`, with `mainnet-attester` and with
    `insecure-test-attester`.

3. [TypeScript](workflows/typescript.yml)

    **Triggered by:**

    1. PR/main changes, except changes limited to `protocol-ops/` and its workflow file.

    **Runs:**

    1. `@heliuslabs/spr`: `npm run check:ts`.
    2. API documentation: `npm run docs:ts`.
    3. Package smoke test: `npm pack`, `tsc`, and `scripts/no-wasm-consumer.mjs`.
       With WebAssembly removed, the consumer builds a deposit transaction, syncs
       and restores an encrypted wallet snapshot, then runs `scripts/hermes-consumer.mjs`.
    4. SDK e2e: `just test-ts-e2e`.
    5. Escrow e2e: `just test-escrow-ts`.
    6. `spr-program-wasm-test-program`: `cargo test`.
    7. `sdk-libs/program/tests/wasm`: `npm test`.
    8. `spr-zk-standalone-fixture`: `cargo test`.
    9. Standalone Wasm: `just test-zk-wasm` builds Xark's runtime with
       `wasm-pack` on the toolchain `rust-toolchain.toml` pins, then runs
       `node --test`.

    The SDK e2e job requires the repository secret `HELIUS_API_KEY`. Its live
    TEE test reaches the devnet prover through the Helius gateway with that
    key and attests it against the signed devnet policy the SDK pins. It
    receives `ZOLANA_TEE_PROVER_URL` separately from `ZOLANA_PROVER_URL`,
    which the localnet runner sets to its local prover. A missing secret
    fails before builds.

4. [Photon](workflows/photon.yml)

    **Triggered by:** PR/main changes to:

    1. Photon.
    2. Program libraries.
    3. `programs/`.
    4. Ring fixtures.
    5. Selected SDK dependencies.
    6. Shared build configuration.

    **Runs:**

    1. PostgreSQL migrations: `cargo run --bin photon-migration`.
    2. OpenAPI generation: `cargo run --bin photon-openapi`.
    3. OpenAPI drift: `git diff --exit-code`.
    4. `spr-indexer-api`: `cargo test`.
    5. `photon-indexer`: `cargo test`.

    Protocol-ops changes do not select this workflow.

5. [Prover server](workflows/prover-server.yml)

    **Triggered by:** PR/main changes to:

    1. `programs/`.
    2. `prover/`.
    3. `test-vectors/public_withdraw_differential.json`.
    4. This workflow.

    **Runs:**

    1. `prover/server/circuits`: `go test`.
    2. `prover/server/prover`: `go test`.
    3. `prover/server/prover-test`: `go test`. Includes `TestDifferentialSingleInputCircuitMatchesPublicWithdraw`, which runs the `public_withdraw` cases on the `transfer_confidential_1_2` circuit and fails when `test-vectors/public_withdraw_differential.json` is stale; the Rust workflow runs the same cases through the program in `native_check_agrees_with_the_transfer_circuit`.
    4. `prover/server/server`: `go test`.
    5. `prover/server/tee`: `go test`.

6. [Async prover](workflows/async-prover.yml)

    **Triggered by:**

    1. Every PR.
    2. Merge queue (`merge_group`).
    3. Main pushes outside its ignore list.

    **Runs:**

    1. Changed-file filter: `git diff`.
    2. `spr-client` async transfer: `cargo nextest run`.

    The path gate skips the test for ops-only, TypeScript-only, and Markdown-only PRs outside `programs/`.

7. [Verifying-key smoke test](workflows/xtask-verifying-keys.yml)

    **Triggered by:** PR/main changes to:

    1. `programs/`.
    2. `xtask/`.
    3. `prover/`.
    4. Shared Rust setup.
    5. This workflow.

    **Runs:**

    1. `xtask` verifying-key smoke test: `just xtask-create-verifying-keys-smoke`.

8. [Formal verification](workflows/formal-verification.yml)

    **Triggered by:** PR/main changes to:

    1. `programs/`.
    2. `prover/server/`.
    3. This workflow.

    **Runs:**

    1. Prover binary: `go build`.
    2. Circuit extraction: `light-prover extract-circuit`.
    3. Lean definition drift: `git diff --exit-code`.
    4. Lean proofs: `lake build`.

9. [Ring compatibility](workflows/ring-compat.yml)

    **Triggered by:**

    1. PR changes to Photon or prover.
    2. PR changes to programs or SDKs.
    3. PR changes to CLI.
    4. PR changes to shared build inputs or ring CI.
    5. Main changes to `programs/`.
    6. PR/main changes to `tools/ci/custom-rings-protocol-ops.patch`.
    7. Main changes to this workflow.

    **Runs:**

    1. Protocol-ops import migration: `git apply`.
    2. Custom-ring compatibility: `just test-ring-compat`.

    Uses the pinned custom-ring fixture at `9b6a50dd` and requires the private checkout key.

10. [Deployment scripts](workflows/deploy-scripts.yml)

    **Triggered by:** PR/main changes to:

    1. `programs/`.
    2. Image tools.
    3. Selected prover build and release inputs.
    4. `justfile`.
    5. This workflow.

    **Runs:**

    1. Build and image shell scripts: `shellcheck`.
    2. `tools/images`: `python3 -m unittest discover`, which also checks the Nitro image's startup script and egress routes.

11. [Service images](workflows/publish-image.yml)

    **Triggered by:**

    1. PR/main changes to `programs/`.
    2. PR/main changes to Photon or image build inputs.
    3. `photon-zolana-*` tags.
    4. Manual dispatch.

    **Runs:**

    1. Photon image: `docker/build-push-action`.
    2. Photon smoke test: `tools/check-photon-image.sh`.
    3. Service publication: `uses: ./.github/workflows/publish-service-image.yml` (tags/manual only).

12. [Reusable service publisher](workflows/publish-service-image.yml)

    **Triggered by:**

    1. A workflow call selecting a service, channel, and tag.

    **Runs:**

    1. Service image: `docker/build-push-action`.
    2. Photon smoke test: `tools/check-photon-image.sh`.
    3. Prover smoke test: `docker run`.
    4. Forester smoke test: `docker run`.
    5. Image publication: `docker push`.
    6. Provenance: `actions/attest-build-provenance`.

13. [Nitro images](workflows/publish-nitro.yml)

    **Triggered by:**

    1. Manual dispatch selecting a deployment and prover configuration.
    2. A workflow call selecting the same inputs.

    **Runs:**

    1. Nitro image: `docker/build-push-action`, from `prover/server/Dockerfile.nitro`,
       or from `prover/prover-server/Dockerfile.nitro` for the backend `zopro`, the
       Rust server, which also takes the `attester_seed` input.
    2. Enclave build: `prover/server/nitro/build-eif.sh`.
    3. Measurement checks: `jq`.
    4. Enclave publication: `aws s3api put-object`.
    5. Provenance: `actions/attest-build-provenance`.

14. [Prover server image](workflows/prover-server-image.yml)

    **Triggered by:** PR/main changes to:

    1. `prover/prover-server/`.
    2. The workspace crates the server builds: `program-libs/event/`,
       `program-libs/hasher/`, `program-libs/interface/`, `program-libs/tree/`,
       `sdk-libs/indexer-api/` and `sdk-libs/prover-tee/`.
    3. The root `Cargo.toml` and `Cargo.lock`.
    4. `prover/server/nitro/build-eif.sh`.
    5. Its workflow.

    **Runs:**

    1. The Rust server's Nitro image with placeholder settings:
       `docker/build-push-action` into a registry on the runner.
    2. Enclave build and its measured settings: `prover/server/nitro/build-eif.sh`, `jq`.

    Nothing is published.

15. [TypeScript documentation](workflows/typescript-docs.yml)

    **Triggered by:**

    1. `ts-sdk-v*` tags.
    2. Manual dispatch.
    3. A workflow call.

    **Runs:**

    1. API documentation: `npm run docs:ts`.
    2. Versioned site: `node sdk-libs/ts/scripts/assemble-api-docs-site.mjs`.
    3. Published versions: `git push` (push events only).
    4. GitHub Pages: `actions/deploy-pages` (push events only).

    Reusable calls inherit the caller's event.

    In repository Settings → Pages, set the build and deployment source to
    **GitHub Actions**; otherwise `actions/deploy-pages` fails with HTTP 404.
    The `github-pages` environment must allow the `ts-sdk-v*` tag pattern.

16. [PR-only enforcement](workflows/enforce-pr-only.yml)

    **Triggered by:**

    1. Pushes to `main`.
    2. Pushes to `release/**`.
    3. A workflow call.

    **Runs:**

    1. PR-only push policy: `bash`.

16. [Precompiled bindings](workflows/uniffi-precompile.yml)

    **Triggered by:**

    1. Pushes to `main` that change a crate the bindings' library is built
       from (the list in `sdk-libs/uniffi/scripts/release-tag.sh`), the
       workspace `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
       `.cargo/config.toml`, `.github/actions/setup-rust/` or the workflow.
       They build and check, and release nothing.
    2. PRs that change any of the same paths. Draft PRs are skipped. The iOS
       job runs only for a PR that changes `sdk-libs/uniffi/`,
       `.github/actions/setup-rust/` or the workflow.
    3. Manual dispatch. On `main` it is how a release is made; on another
       branch it builds and releases nothing.

    **Runs:**

    1. The upload script against a stand-in for `gh`:
       `sdk-libs/uniffi/scripts/test-upload-release.sh`.
    2. Release name and what this run builds: `sdk-libs/uniffi/scripts/release-tag.sh`.
    3. That the release's name covers every crate the library is built from,
       and that both the push and the PR trigger list every one, in both
       build jobs: `release-tag.sh --check` (`just test-sdk-libs` runs it
       too, so a PR that adds a dependency fails before it merges).
    4. Generated Kotlin on the JVM: `sdk-libs/uniffi/scripts/test-kotlin.sh`.
    5. Android libraries, three ABIs: `sdk-libs/uniffi/scripts/build-android.sh`,
       then `check-android-page-size.sh`.
    6. Generated Swift on the runner (`macos-26`, with the Xcode the workflow
       names): `sdk-libs/uniffi/scripts/test-swift.sh`.
    7. iOS XCFramework, device and both simulators: `sdk-libs/uniffi/scripts/build-ios.sh`,
       then `check-ios-minimum.sh`.
    8. On a manual run of `main` only, upload to the GitHub release
       `uniffi_<source hash>`: `sdk-libs/uniffi/scripts/upload-release.sh`,
       in a job of its own, the only one whose token can write.
    9. Provenance of what that job uploaded: `actions/attest-build-provenance`.

    Every run keeps its archives as workflow artifacts for a week.

    A release is made when a maintainer asks for one, so a commit on `main`
    has no release unless the workflow was run for it by hand. A release
    whose archive already has its `.sha256` is not built again and never
    replaced. Runs on `main` are not cancelled by later pushes. When one
    platform's build fails, the other is still released; running the failed
    job again in the same run builds it from the run's commit and releases
    it. A later manual run releases `main` as it then is, not the older
    commit. The build jobs take no private-libs token: every git dependency
    in `Cargo.lock` is public.

17. [Merge queue](workflows/merge-queue.yml)

    **Triggered by:**

    1. Merge queue (`merge_group`).
    2. Every PR (all jobs skip immediately on `pull_request` so required checks stay green during review while path-filtered workflows handle PR validation).

    **Runs (on `merge_group` only):**

    1. Rust formatting and test hygiene: `cargo fmt --all -- --check`, `./tools/check-test-hygiene.sh`.
    2. Workspace compilation: `just check-all`.
    3. Rust linting: `just clippy`.
    4. SDK unit and circuit tests: `just test-sdk-libs`.
    5. TypeScript SDK checks: `npm ci`, `npm run check:ts`.

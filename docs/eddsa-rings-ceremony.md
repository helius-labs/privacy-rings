# Final EdDSA + Rings ceremony keys

This rotation installs the finalized December 22, 2026 ceremony keys for all 93
remaining shielded-pool circuits:

- 12 `transfer_confidential_eddsa` circuits (in-circuit Ed25519 default-ring)
- 38 `transfer_eddsa_ring` circuits (anonymous Ed25519 ring)
- 38 `transfer_ring` circuits (runtime-authorized ring)
- 2 `transfer_ring_authority` circuits (`2x2`, `4x4`)
- 3 `merge_ring` circuits (`8`, `24`, `52`)

Each circuit contains 6 accepted contributions (558 total across `alex`, `cat`,
`jorrit`, `rob`, `sergey`, and `tilo`), sealed against drand `quicknet` round
`35032283` (`2026-12-22T00:43:33Z`, randomness
`a4b9ecc34af086f9be6927bc3557d12b21348fc8949aadaefb537e88a9bcdc38`). The 41 core
ceremony keys (`transfer_confidential` and `merge`), `batch_address-append_40_10`,
and `batch_address-append_40_4999` retain their existing hashes.

- [Final keys release (`eddsa-rings-keys-2026-12-22`)](https://github.com/helius-labs/spr-ceremony/releases/tag/eddsa-rings-keys-2026-12-22)
- [Closure witness (`eddsa-rings-closure-2026-12-21`)](https://github.com/helius-labs/spr-ceremony/releases/tag/eddsa-rings-closure-2026-12-21)
- [Local provenance record](eddsa-rings-ceremony.json)

All 93 current-main (`ff8517bcca9c59ae21ad754c69edef8293cebd61`) circuit
compilations reproduce the ceremony's pinned R1CS hashes byte-for-byte. All
packaged `.key` files load through the Go prover, prove real witnesses, verify in
gnark and the Rust `groth16-solana` verifier (including BSB22 commitments and
PoK on all 50 EdDSA circuits), and reject mutated public inputs.
`program-libs/interface/tests/eddsa_rings_ceremony.rs` retains all 93 public
proof vectors.

## Distribution

The new key set prefix is `proving-keys/db72024bf9791588` on
`https://d3gbdb0egjwcw9.cloudfront.net`:

- **136 gnark `.key` objects:** 93 newly uploaded `eddsa-rings` keys plus 43
  unchanged keys copied server-side from `proving-keys/99205806fef72189`
  (41 core ceremony keys, `batch_address-append_40_10.key`, and the 73.9 GB
  `batch_address-append_40_4999.key`).
- **91 `.zopro` objects:** 50 newly exported EdDSA keys
  (`12 transfer_confidential_eddsa_*` + `38 transfer_eddsa_ring_*`) plus 41
  unchanged core `.zopro` keys copied from `proving-keys/78751f5d1c591777`.
  (`prover/server/prover/provingkeys/zopro-keys.lock` continues to pin the 41
  `spr-confidential-v1` runtime keys; the 50 new EdDSA `.zopro` keys are live
  under `proving-keys/db72024bf9791588/` for mobile/web EdDSA rollout.)

## Local checks

```sh
cargo test --locked -p spr-interface --test eddsa_rings_ceremony --test core_ceremony --test vk_proving_key_lock --test vk_fingerprint
(cd prover/server && go test ./prover/provingkeys ./prover/common ./prover/fingerprint)
npm run check --workspace @heliuslabs/spr
```

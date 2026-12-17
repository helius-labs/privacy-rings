# Combined SPP upgrades

The two-argument form of `tools/prepare-mainnet-buffer.sh` still stages a buffer only.
The optional proposal flow creates one Squads v4 vault transaction. Its first
instruction upgrades SPP and sends the buffer surplus to the upgrade vault. Its
second calls the slot adapter to initialize or update the vault's OtterSec PDA.
Failure of either instruction rolls back both. Proposal creation casts no votes.

## One-time setup

The adapter is unaudited deployment tooling. It shares the workspace lockfile
and is excluded from the default build. SPP and the SDKs do not depend on it.
Run these commands from the repository root.

```sh
npm ci --ignore-scripts
cargo build-sbf --manifest-path tools/mainnet/slot-adapter/Cargo.toml --tools-version v1.54 -- --locked
node --test tools/mainnet/proposal.test.mjs
node tools/mainnet/localnet.mjs
```

The local test requires solana-test-validator and read access to mainnet. It
clones Squads, SPP and the verifier, uses a disposable single-member policy and
a small test binary, and checks creation, update and rollback.

**Mainnet prerequisite** Review and deploy `target/deploy/spp_slot_adapter.so` once as an immutable
upgradeable-loader program. Deployment and freezing are separate operator actions.
Use its address as ADAPTER_ID. The script checks immutability and matches the
deployed bytes to the local adapter build before uploading. Keep the reviewed
binary for future runs. The adapter receives the vault signer privilege and
only forwards initialize or update to the fixed verifier with the fixed SPP
accounts. It reads the new slot from ProgramData and checks it against Clock.
A direct verifier instruction would require knowing the execution slot at proposal time.

## Each release

Use a clean checkout of the published helius-labs/privacy-rings release with
solana-verify 0.5.2. The build writes a commit and SHA-256 record next to the
artifact. Keep the pair together. Confirm the release is publicly reproducible.
Set BUFFER_KEYPAIR to a fresh protected file path outside the repo, MEMBER to
an initiating member address, and ADAPTER_ID as above. The Solana CLI wallet
pays for staging. The member pays for proposal creation. Extend ProgramData first
if the release is larger than its capacity.

```bash
tools/build-verifiable.sh
artifact=target/deploy/shielded_pool_program.so
commit=$(git rev-parse HEAD)
tools/prepare-mainnet-buffer.sh "$artifact" "$BUFFER_KEYPAIR" \
  --propose "$commit" "$ADAPTER_ID" "$MEMBER" unsigned.tx
```

This uploads the buffer, transfers its authority to the vault, simulates proposal
creation and writes a raw unsigned v0 transaction. Review the printed addresses,
commit and hash. Have the member sign the exact message externally and save the
serialized signed transaction as signed.tx. Wallet changes to the message are
rejected. No member keypair is needed by these scripts.

```bash
tools/prepare-mainnet-buffer.sh "$artifact" "$BUFFER_KEYPAIR" \
  --submit "$commit" "$ADAPTER_ID" "$MEMBER" signed.tx
```

After buffer handoff, use `--resume` in place of `--propose` with a fresh output
path to regenerate an expired or stale transaction without another upload.
Check Squads for an existing proposal before retrying an ambiguous submission.
The submit step reconstructs the proposal from current state, checks the signed
message and simulates with signature verification before broadcasting.

Approve and execute in Squads. Check the deployed hash and PDA slot against
ProgramData, then submit the permissionless verification job.

```sh
solana-verify remote submit-job \
  --program-id ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW \
  --uploader CuZ42BsoBcLaNTUboJpGhekGmrYMZ7sRhwVki4frz1FB
```

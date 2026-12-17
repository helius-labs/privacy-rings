#!/usr/bin/env bash
# Adapted from light-protocol/scripts/deploy/build-verifiable.sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
mkdir -p target/deploy

artifact=target/deploy/shielded_pool_program.so
release_commit=
if git rev-parse --verify HEAD >/dev/null 2>&1 && [[ -z "$(git status --porcelain)" ]]; then
    release_commit=$(git rev-parse HEAD)
fi
# Fail closed if the build reports success without producing a fresh executable.
rm -f "$artifact.release" "$artifact"

# Pin the image selected by solana-verify 0.5.2 for this Cargo.lock.
image=solanafoundation/solana-verifiable-build@sha256:b970a392e4ad5170680f7d1b37b1f25c75675f095e8309b5cb0a7d18bc314eec
log=target/verifiable-build.log
solana-verify build --library-name shielded_pool_program \
    --base-image "$image" \
    --cargo-build-sbf-args='--tools-version v1.54 --arch v3' \
    -- --features bpf-entrypoint 2>&1 | tee "$log"

# cargo build-sbf can exit successfully after reporting a frame overflow.
if grep -Eq 'overflows the maximum allowed frame space|overwrites values in the frame' "$log"; then
    echo 'error: SBF stack frame overflow' >&2
    exit 1
fi
[[ -s "$artifact" ]]
solana-verify get-executable-hash "$artifact"

# Only attach release provenance when the build came from a clean checkout.
if [[ -n "$release_commit" && "$release_commit" == "$(git rev-parse HEAD)" && -z "$(git status --porcelain)" ]]; then
    printf '%s %s\n' "$release_commit" "$(shasum -a 256 "$artifact" | cut -d' ' -f1)" > "$artifact.release"
else
    echo 'Skipped release record. Build from a clean commit for a mainnet proposal.' >&2
fi

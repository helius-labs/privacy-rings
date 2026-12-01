#!/usr/bin/env bash
# Prints the name of the GitHub release that holds the precompiled library of
# the checked-out commit: `uniffi_` and a hash of what the library is built
# from, as committed. Commits that leave those sources alone share a release.
#
#   release-tag.sh           the name; needs only git
#   release-tag.sh --check   also fails unless SOURCES below is every workspace
#                            crate the library is built from, for any target,
#                            and the workflow that releases it starts on a
#                            change to each of them; needs cargo
set -euo pipefail

# The workspace crates `cargo tree -p spr-uniffi -e normal,build --target all`
# names.
SOURCES=(
  program-libs/event
  program-libs/hasher
  program-libs/interface
  program-libs/tree
  program-libs/user-registry-interface
  sdk-libs/client
  sdk-libs/event
  sdk-libs/indexer-api
  sdk-libs/instruction
  sdk-libs/keypair
  sdk-libs/prover-tee
  sdk-libs/spr-api
  sdk-libs/transaction
  sdk-libs/uniffi
)
# And what decides the versions of everything else, the compiler and its
# flags, and how the release is built (the NDK, the steps).
WORKFLOW=.github/workflows/uniffi-precompile.yml
FILES=(Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml "$WORKFLOW")

root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"

if [[ "${1:-}" == "--check" ]]; then
  built_from="$(cd "$root" && cargo tree --locked --target all -p spr-uniffi -e normal,build --prefix none --format '{p}' |
    sed -n "s|.*($root/\([^)]*\)).*|\1|p" | sort -u)"
  listed="$(printf '%s\n' "${SOURCES[@]}" | sort -u)"
  if [[ "$built_from" != "$listed" ]]; then
    echo "release-tag.sh lists other crates than the library is built from:" >&2
    diff <(echo "$listed") <(echo "$built_from") >&2 || true
    exit 1
  fi
  for path in "${SOURCES[@]/%//**}" "${FILES[@]}"; do
    if ! grep -qFx -- "      - $path" "$root/$WORKFLOW"; then
      echo "$WORKFLOW does not start on a change to $path" >&2
      exit 1
    fi
  done
fi

objects=()
for path in "${SOURCES[@]}" "${FILES[@]}"; do objects+=("HEAD:$path"); done
hash="$(git -C "$root" rev-parse "${objects[@]}" | git hash-object --stdin)"
echo "uniffi_${hash:0:32}"

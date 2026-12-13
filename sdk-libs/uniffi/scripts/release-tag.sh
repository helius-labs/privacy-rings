#!/usr/bin/env bash
# Prints the name of the GitHub release that holds the precompiled library of
# the checked-out commit: `uniffi_` and a hash of what the library is built
# from, as committed. Commits that leave those sources alone share a release.
#
#   release-tag.sh           the name; needs only git
#   release-tag.sh --check   also fails unless SOURCES below is every workspace
#                            crate the library is built from, for any target,
#                            and the workflow that builds it starts on a
#                            change to each of them, by a push to main and
#                            by a pull request alike; needs cargo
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
  sdk-libs/program
  sdk-libs/prover-tee
  sdk-libs/spr-api
  sdk-libs/transaction
  sdk-libs/uniffi
  sdk-libs/wallet
)
# And what decides the versions of everything else, the compiler and its
# flags, and how the release is built (the NDK, the Xcode, the steps, and
# the action that installs the toolchain on both runners).
WORKFLOW=.github/workflows/uniffi-precompile.yml
FILES=(Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml "$WORKFLOW")
FOLDERS=(.github/actions/setup-rust)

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
  # Each trigger's own list: a path under `pull_request` alone would leave a
  # push to main that changes it unbuilt, and the other way round a change
  # that breaks the build would be found only after its merge.
  for trigger in push pull_request; do
    paths="$(awk -v trigger="$trigger:" '
      /^  [a-z_]+:/ { inside = ($1 == trigger) }
      inside && sub(/^      - /, "")
    ' "$root/$WORKFLOW")"
    for path in "${SOURCES[@]/%//**}" "${FOLDERS[@]/%//**}" "${FILES[@]}"; do
      if ! grep -qFx -- "$path" <<< "$paths"; then
        echo "$WORKFLOW does not start on a $trigger that changes $path" >&2
        exit 1
      fi
    done
  done
fi

objects=()
for path in "${SOURCES[@]}" "${FOLDERS[@]}" "${FILES[@]}"; do objects+=("HEAD:$path"); done
hash="$(git -C "$root" rev-parse "${objects[@]}" | git hash-object --stdin)"
echo "uniffi_${hash:0:32}"

#!/usr/bin/env bash
# Generates the Swift and Kotlin bindings from the library built for this
# machine. The bindings are the same for every target: generate once, then
# build the library per target (build-ios.sh, build-android.sh).
#
#   scripts/generate.sh <out-dir> [swift|kotlin ...]
set -euo pipefail

out="${1:?usage: generate.sh <out-dir> [swift|kotlin ...]}"
shift
languages=("$@")
[[ ${#languages[@]} -gt 0 ]] || languages=(swift kotlin)

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Relative to where the script was called from, as the build scripts take it.
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$crate"

# The library and the generator in one build, for this machine whatever
# target the environment names.
unset CARGO_BUILD_TARGET
cargo build --locked --quiet --package spr-uniffi --features cli
target="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
case "$(uname -s)" in
  Darwin) library="$target/debug/libspr_uniffi.dylib" ;;
  *) library="$target/debug/libspr_uniffi.so" ;;
esac

args=()
for language in "${languages[@]}"; do args+=(--language "$language"); done
"$target/debug/uniffi-bindgen" generate "$library" "${args[@]}" --out-dir "$out" --no-format
echo "$library"

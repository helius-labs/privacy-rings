#!/usr/bin/env bash
# Compiles the generated Swift bindings with tests/swift/main.swift and runs
# them against the library built for this Mac. No network, no simulator.
set -euo pipefail

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

library="$("$crate/scripts/generate.sh" "$work" swift | tail -1)"

swiftc -O \
  -I "$work" \
  -Xcc "-fmodule-map-file=$work/SprSdkFFI.modulemap" \
  -L "$(dirname "$library")" -lspr_uniffi \
  "$work/SprSdk.swift" "$crate/tests/swift/main.swift" \
  -o "$work/bindings-test"

DYLD_LIBRARY_PATH="$(dirname "$library")" "$work/bindings-test"

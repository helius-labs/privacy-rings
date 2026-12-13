#!/usr/bin/env bash
# Builds the library for iOS and packs it with the generated Swift bindings:
#
#   <out-dir>/SprSdkFFI.xcframework   the static library, device and simulator
#   <out-dir>/SprSdk.swift            the bindings; compile them into the app
#                                     or a module of its own
#
# Needs Xcode and the Rust targets it builds (`rustup target add ...`).
# SPR_UNIFFI_IOS_SIMULATORS names the simulator targets, both by default; one
# is enough for a local build.
set -euo pipefail

out="${1:?usage: build-ios.sh <out-dir>}"
crate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"
device="aarch64-apple-ios"
read -r -a simulators <<<"${SPR_UNIFFI_IOS_SIMULATORS:-aarch64-apple-ios-sim x86_64-apple-ios}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"

"$crate/scripts/generate.sh" "$work/swift" swift >/dev/null
target="$(cd "$crate" && cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"

for triple in "$device" "${simulators[@]}"; do
  (cd "$crate" && cargo build --locked --release --package spr-uniffi --lib --target "$triple")
done

# A module map in a folder named after its module, so that two frameworks'
# maps never meet in one headers folder.
headers="$work/headers/SprSdkFFI"
mkdir -p "$headers"
cp "$work/swift/SprSdkFFI.h" "$headers/"
cp "$work/swift/SprSdkFFI.modulemap" "$headers/module.modulemap"

simulator="$work/simulator/libspr_uniffi.a"
mkdir -p "$(dirname "$simulator")"
slices=()
for triple in "${simulators[@]}"; do slices+=("$target/$triple/release/libspr_uniffi.a"); done
lipo -create "${slices[@]}" -output "$simulator"

rm -rf "$out/SprSdkFFI.xcframework"
xcodebuild -create-xcframework \
  -library "$target/$device/release/libspr_uniffi.a" -headers "$work/headers" \
  -library "$simulator" -headers "$work/headers" \
  -output "$out/SprSdkFFI.xcframework" >/dev/null
cp "$work/swift/SprSdk.swift" "$out/"

echo "$out/SprSdkFFI.xcframework"
echo "$out/SprSdk.swift"

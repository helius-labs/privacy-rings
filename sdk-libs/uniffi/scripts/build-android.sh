#!/usr/bin/env bash
# Builds the library for Android and lays it out with the generated Kotlin
# bindings as a Gradle module expects them:
#
#   <out-dir>/jniLibs/<abi>/libspr_uniffi.so
#   <out-dir>/kotlin/dev/helius/spr/spr_uniffi.kt
#
# Needs ANDROID_NDK_HOME (r27 or newer) and the Rust targets it builds
# (`rustup target add ...`). SPR_UNIFFI_ANDROID_TARGETS names the targets,
# all three by default; one is enough for a local build.
#
# The bindings load the library through JNA: the module depends on
# `net.java.dev.jna:jna:<version>@aar` and on kotlinx-coroutines.
set -euo pipefail

out="${1:?usage: build-android.sh <out-dir>}"
ndk="${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an NDK, r27 or newer}"
crate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
api="${SPR_UNIFFI_ANDROID_API:-24}"
read -r -a targets <<<"${SPR_UNIFFI_ANDROID_TARGETS:-aarch64-linux-android armv7-linux-androideabi x86_64-linux-android}"

case "$(uname -s)" in
  Darwin) host="darwin-x86_64" ;;
  *) host="linux-x86_64" ;;
esac
tools="$ndk/toolchains/llvm/prebuilt/$host/bin"
[[ -x "$tools/llvm-ar" ]] || { echo "no NDK toolchain at $tools" >&2; exit 1; }

mkdir -p "$out"
out="$(cd "$out" && pwd)"
target="$(cd "$crate" && cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"

for triple in "${targets[@]}"; do
  case "$triple" in
    aarch64-linux-android) abi="arm64-v8a"; clang="aarch64-linux-android$api-clang" ;;
    armv7-linux-androideabi) abi="armeabi-v7a"; clang="armv7a-linux-androideabi$api-clang" ;;
    x86_64-linux-android) abi="x86_64"; clang="x86_64-linux-android$api-clang" ;;
    i686-linux-android) abi="x86"; clang="i686-linux-android$api-clang" ;;
    *) echo "unknown Android target $triple" >&2; exit 1 ;;
  esac
  variable="$(echo "$triple" | tr '[:lower:]-' '[:upper:]_')"
  (
    cd "$crate"
    export "CC_${triple//-/_}=$tools/$clang"
    export "CXX_${triple//-/_}=$tools/$clang++"
    export "AR_${triple//-/_}=$tools/llvm-ar"
    export "CARGO_TARGET_${variable}_LINKER=$tools/$clang"
    cargo build --locked --release --package spr-uniffi --lib --target "$triple"
  )
  mkdir -p "$out/jniLibs/$abi"
  "$tools/llvm-strip" --strip-unneeded -o "$out/jniLibs/$abi/libspr_uniffi.so" \
    "$target/$triple/release/libspr_uniffi.so"
  echo "$out/jniLibs/$abi/libspr_uniffi.so"
done

rm -rf "$out/kotlin"
"$crate/scripts/generate.sh" "$out/kotlin" kotlin >/dev/null
echo "$out/kotlin"

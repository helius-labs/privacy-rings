#!/usr/bin/env bash
# Compiles the generated Kotlin bindings with tests/kotlin/Main.kt and runs
# them on the JVM against the library built for this machine. No network
# beyond fetching two jars once, no emulator.
#
# Needs `kotlinc` 2.0 or newer and a JDK 17 or newer (for Ed25519 in the
# test). Set KOTLINC to another compiler. The two jars the bindings need (JNA
# and kotlinx-coroutines) are downloaded from Maven Central into the target
# directory and checked against the hashes below; set SPR_UNIFFI_JARS to a
# directory that already holds them to skip the download.
set -euo pipefail

JNA="jna-5.17.0.jar"
JNA_URL="https://repo1.maven.org/maven2/net/java/dev/jna/jna/5.17.0/$JNA"
JNA_SHA256="b3a9408e7c51e08ef0e3bfcc08f443f6ec0f6191ba8cd7c18d53d2b22e5bdbc0"
COROUTINES="kotlinx-coroutines-core-jvm-1.10.2.jar"
COROUTINES_URL="https://repo1.maven.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.10.2/$COROUTINES"
COROUTINES_SHA256="5ca175b38df331fd64155b35cd8cae1251fa9ee369709b36d42e0a288ccce3fd"

crate="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
kotlinc="${KOTLINC:-kotlinc}"
java="${JAVA_HOME:+$JAVA_HOME/bin/}java"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

library="$("$crate/scripts/generate.sh" "$work/generated" kotlin | tail -1)"
jars="${SPR_UNIFFI_JARS:-$(dirname "$(dirname "$library")")/uniffi-test-jars}"
mkdir -p "$jars"

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

jar() { # name url sha256
  # Downloaded beside and checked there, then renamed: an interrupted or a
  # wrong download leaves no jar for the next run to fail on.
  if [[ ! -f "$jars/$1" ]]; then
    curl --silent --show-error --fail --location --output "$jars/$1.part" "$2"
    if [[ "$(sha256 "$jars/$1.part")" != "$3" ]]; then
      rm -f "$jars/$1.part"
      echo "$2 does not hash to $3" >&2
      exit 1
    fi
    mv "$jars/$1.part" "$jars/$1"
  fi
  if [[ "$(sha256 "$jars/$1")" != "$3" ]]; then
    echo "$jars/$1 does not hash to $3" >&2
    exit 1
  fi
}
jar "$JNA" "$JNA_URL" "$JNA_SHA256"
jar "$COROUTINES" "$COROUTINES_URL" "$COROUTINES_SHA256"
classpath="$jars/$JNA:$jars/$COROUTINES"

"$kotlinc" -nowarn -classpath "$classpath" -include-runtime -d "$work/bindings-test.jar" \
  "$work/generated" "$crate/tests/kotlin/Main.kt"

"$java" -Djna.library.path="$(dirname "$library")" \
  -classpath "$work/bindings-test.jar:$classpath" MainKt

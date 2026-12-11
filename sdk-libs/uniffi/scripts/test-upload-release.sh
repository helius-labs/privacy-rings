#!/usr/bin/env bash
# Runs upload-release.sh against a stand-in for `gh` that keeps a release in a
# folder: every state a release can be found in, and what the script does and
# answers in each. Needs nothing but bash; no network.
#
#   scripts/test-upload-release.sh
set -euo pipefail

scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The stand-in. $FAKE_GH holds the release: `release` when it exists,
# `assets/<name>` with the content and `states/<name>` with GitHub's state of
# each file, `calls` with what changed it. `fail-listing` makes the asset
# listing fail, with the status it holds; `fail-download` makes a download
# fail; `create-race` makes `release create` lose to another run.
mkdir "$work/bin"
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
state="$FAKE_GH"
command="$1 $2"
shift 3
case "$command" in
  "release view")
    if [[ " $* " == *" --json "* ]]; then
      [[ ! -e "$state/fail-listing" ]] || { echo "HTTP 502" >&2; exit "$(cat "$state/fail-listing")"; }
      [[ -e "$state/release" ]] || { echo "release not found" >&2; exit 1; }
      for asset in "$state"/assets/*; do
        [[ -e "$asset" ]] || continue
        name="$(basename "$asset")"
        [[ "$(cat "$state/states/$name")" != uploaded ]] || echo "$name"
      done
    else
      [[ -e "$state/release" ]] || { echo "release not found" >&2; exit 1; }
    fi
    ;;
  "release create")
    echo "create" >> "$state/calls"
    if [[ -e "$state/create-race" ]]; then
      touch "$state/release"
      echo "HTTP 422: tag already exists" >&2
      exit 1
    fi
    touch "$state/release"
    ;;
  "release upload")
    file="$1"
    name="$(basename "$file")"
    [[ "${2:-}" == --clobber || ! -e "$state/assets/$name" ]] || { echo "asset exists" >&2; exit 1; }
    cp "$file" "$state/assets/$name"
    echo uploaded > "$state/states/$name"
    echo "upload $name" >> "$state/calls"
    ;;
  "release download")
    [[ "$1" == --pattern && "$3" == --output && "$4" == - ]] || { echo "unexpected: $*" >&2; exit 2; }
    [[ ! -e "$state/fail-download" ]] || { echo "HTTP 502" >&2; exit 1; }
    cat "$state/assets/$2"
    ;;
  *)
    echo "unexpected: gh $command $*" >&2
    exit 2
    ;;
esac
GH
chmod +x "$work/bin/gh"

checksum() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi
}

# This run's archive, and another build's under the same name.
mkdir "$work/ours" "$work/theirs"
echo "this build" > "$work/ours/spr-uniffi-ios.zip"
echo "another build" > "$work/theirs/spr-uniffi-ios.zip"
for build in ours theirs; do
  (cd "$work/$build" && checksum spr-uniffi-ios.zip > spr-uniffi-ios.zip.sha256)
done

failures=0

# A release in the state the case names.
release() {
  export FAKE_GH="$work/release"
  rm -rf "$FAKE_GH"
  mkdir -p "$FAKE_GH/assets" "$FAKE_GH/states"
  : > "$FAKE_GH/calls"
}

# Puts a file of `build` into the release, in GitHub's `state`.
holds() {
  local build="$1" name="$2" state="$3"
  touch "$FAKE_GH/release"
  cp "$work/$build/$name" "$FAKE_GH/assets/$name"
  echo "$state" > "$FAKE_GH/states/$name"
}

# Runs the script on this run's archive, and compares its exit status, the
# calls that changed the release and whose archive the release ends with.
expect() {
  local title="$1" status="$2" calls="$3" ends_with="$4" got=0
  PATH="$work/bin:$PATH" GH_TOKEN=none GH_REPO=none/none GITHUB_SHA=0123456789abcdef \
    "$scripts/upload-release.sh" uniffi_test "$work/ours/spr-uniffi-ios.zip" > "$work/output" 2>&1 || got=$?
  local made
  made="$(tr '\n' ' ' < "$FAKE_GH/calls" | sed 's/ $//')"
  local ended=nothing
  for build in ours theirs; do
    if cmp -s "$work/$build/spr-uniffi-ios.zip" "$FAKE_GH/assets/spr-uniffi-ios.zip" 2>/dev/null &&
      cmp -s "$work/$build/spr-uniffi-ios.zip.sha256" "$FAKE_GH/assets/spr-uniffi-ios.zip.sha256" 2>/dev/null; then
      ended="$build"
    fi
  done
  local right=1
  case "$status" in
    failure) [[ "$got" -ne 0 && "$got" -ne 3 ]] || right=0 ;;
    *) [[ "$got" -eq "$status" ]] || right=0 ;;
  esac
  [[ "$made" == "$calls" && "$ended" == "$ends_with" ]] || right=0
  if [[ "$right" -eq 1 ]]; then
    echo "ok    $title"
  else
    echo "FAIL  $title: exit $got (wanted $status), calls '$made' (wanted '$calls'), release ends with $ended (wanted $ends_with)"
    sed 's/^/        /' "$work/output"
    failures=$((failures + 1))
  fi
}

both="upload spr-uniffi-ios.zip upload spr-uniffi-ios.zip.sha256"

release
expect "no release: created, the archive and then its checksum uploaded" 0 "create $both" ours

release
touch "$FAKE_GH/release"
expect "an empty release: both uploaded, nothing created" 0 "$both" ours

release
touch "$FAKE_GH/create-race"
expect "another run creates the release first: both uploaded to it" 0 "create $both" ours

release
holds ours spr-uniffi-ios.zip uploaded
holds ours spr-uniffi-ios.zip.sha256 uploaded
expect "this very archive already released: nothing uploaded, exit 0" 0 "" ours

release
holds theirs spr-uniffi-ios.zip uploaded
holds theirs spr-uniffi-ios.zip.sha256 uploaded
expect "another build's archive already released: left as it is, exit 3" 3 "" theirs

release
holds theirs spr-uniffi-ios.zip uploaded
expect "a zip left without its checksum: replaced" 0 "$both" ours

release
holds theirs spr-uniffi-ios.zip uploaded
holds theirs spr-uniffi-ios.zip.sha256 starter
expect "a checksum whose upload was cut short: both replaced" 0 "$both" ours

release
holds theirs spr-uniffi-ios.zip uploaded
holds theirs spr-uniffi-ios.zip.sha256 uploaded
echo 1 > "$FAKE_GH/fail-listing"
expect "a listing that fails: stops, replaces nothing" failure "" theirs

release
holds theirs spr-uniffi-ios.zip uploaded
holds theirs spr-uniffi-ios.zip.sha256 uploaded
echo 3 > "$FAKE_GH/fail-listing"
expect "a listing that fails with status 3: a failure all the same, not exit 3" failure "" theirs

release
holds ours spr-uniffi-ios.zip uploaded
holds ours spr-uniffi-ios.zip.sha256 uploaded
touch "$FAKE_GH/fail-download"
expect "a released checksum that cannot be read: stops, and is not taken for this archive" failure "" ours

release
: > "$work/ours/spr-uniffi-ios.zip.sha256"
expect "an empty checksum file: stops before the release is looked at" failure "" nothing
(cd "$work/ours" && checksum spr-uniffi-ios.zip > spr-uniffi-ios.zip.sha256)

release
echo "not the checksum" > "$work/ours/spr-uniffi-ios.zip.sha256"
expect "a checksum file that is not the archive's: stops before the release is looked at" failure "" nothing
(cd "$work/ours" && checksum spr-uniffi-ios.zip > spr-uniffi-ios.zip.sha256)

[[ "$failures" -eq 0 ]] || { echo "$failures failed" >&2; exit 1; }
echo "all cases passed"

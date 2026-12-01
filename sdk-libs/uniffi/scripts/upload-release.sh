#!/usr/bin/env bash
# Uploads an archive and its `<archive>.sha256` to a GitHub release, creating
# the release at this commit when it is not there. For CI
# (.github/workflows/uniffi-precompile.yml): needs `gh`, GH_TOKEN and GH_REPO.
#
#   upload-release.sh <tag> <archive>
#
# The checksum goes last: a release that has it has the whole archive, and is
# left alone.
set -euo pipefail

tag="${1:?usage: upload-release.sh <tag> <archive>}"
archive="${2:?usage: upload-release.sh <tag> <archive>}"
[[ -f "$archive" && -f "$archive.sha256" ]] || { echo "no $archive or $archive.sha256" >&2; exit 1; }

# The Android and iOS jobs may both find no release; the one that loses the
# race finds the other's.
if ! gh release view "$tag" >/dev/null 2>&1; then
  gh release create "$tag" \
    --target "${GITHUB_SHA:-$(git rev-parse HEAD)}" \
    --title "Precompiled bindings ${tag#uniffi_}" \
    --notes "The Swift and Kotlin bindings' library (sdk-libs/uniffi), built by CI. See the crate's README, Precompiled binaries." \
    --latest=false ||
    gh release view "$tag" >/dev/null
fi

# A finished archive is never replaced, whatever sent this run here again:
# an app may have pinned its checksum. What --clobber replaces is what a run
# that failed before its checksum left behind.
# A listing that fails ends the run here, before anything is replaced.
name="$(basename "$archive")"
assets="$(gh release view "$tag" --json assets --jq '.assets[].name')"
if grep -qx "$name.sha256" <<< "$assets"; then
  echo "$tag already has $name: left as it is"
  exit 0
fi
gh release upload "$tag" "$archive" --clobber
gh release upload "$tag" "$archive.sha256" --clobber

#!/usr/bin/env bash
# Uploads an archive and its `<archive>.sha256` to a GitHub release, creating
# the release at this commit when it is not there. For CI
# (.github/workflows/uniffi-precompile.yml): needs `gh`, GH_TOKEN and GH_REPO.
#
#   upload-release.sh <tag> <archive>
#
# The checksum goes last: a release that has it, fully uploaded, has the
# whole archive, and is left alone.
#
# Exit status:
#   0  the release holds this very archive: uploaded now, or uploaded before
#      with the same checksum
#   3  the release holds another build's archive of that name, left as it is
#   anything else: a failure, and nothing finished was replaced
#
# The caller attests an archive only on 0: on 3 its file is not the one an
# app downloads. scripts/test-upload-release.sh runs every case against a
# stand-in for `gh`.
set -euo pipefail
# Whatever a command that fails here answers, `gh` included, the script
# answers 1: 3 is said only where it is written below.
trap 'exit 1' ERR

tag="${1:?usage: upload-release.sh <tag> <archive>}"
archive="${2:?usage: upload-release.sh <tag> <archive>}"
[[ -f "$archive" && -f "$archive.sha256" ]] || { echo "no $archive or $archive.sha256" >&2; exit 1; }

# The checksum file is this archive's, or nothing is uploaded under it.
if command -v sha256sum >/dev/null; then
  sum="$(sha256sum "$archive")"
else
  sum="$(shasum -a 256 "$archive")"
fi
sum="${sum%% *}"
read -r claimed _ < "$archive.sha256" || true
[[ "$sum" == "$claimed" ]] || { echo "$archive.sha256 is not the checksum of $archive" >&2; exit 1; }

# Another run may create the release between the look and the creation: the
# one that loses that race finds the other's.
if ! gh release view "$tag" >/dev/null 2>&1; then
  commit="${GITHUB_SHA:-$(git rev-parse HEAD)}"
  version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$(dirname "${BASH_SOURCE[0]}")/../Cargo.toml" | head -1)"
  gh release create "$tag" \
    --target "$commit" \
    --title "spr-uniffi${version:+ $version}, built from ${commit:0:9}" \
    --notes "The Swift and Kotlin bindings' library (sdk-libs/uniffi) at $commit, built by CI. See the crate's README, Precompiled binaries, for how to check an archive before pinning it." \
    --latest=false ||
    gh release view "$tag" >/dev/null
fi

# A finished archive is never replaced, whatever sent this run here again:
# an app may have pinned its checksum. What --clobber replaces is what a run
# that failed before its checksum left behind.
# A listing that fails ends the run here, before anything is replaced. An
# upload GitHub cut short leaves the file's name without its content: only
# what is fully uploaded counts.
name="$(basename "$archive")"
assets="$(gh release view "$tag" --json assets --jq '.assets[] | select(.state == "uploaded") | .name')"
if grep -qFx "$name.sha256" <<< "$assets"; then
  released="$(gh release download "$tag" --pattern "$name.sha256" --output -)"
  if [[ "${released%% *}" == "$sum" ]]; then
    echo "$tag already has this $name"
    exit 0
  fi
  echo "$tag already has $name from another build: left as it is"
  exit 3
fi
gh release upload "$tag" "$archive" --clobber
gh release upload "$tag" "$archive.sha256" --clobber

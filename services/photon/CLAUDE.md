# Photon Notes

## Releasing Photon

Photon lives at `services/photon` and is a member of this Cargo workspace. Build
the operational binary with `just build-photon`; localnet and CI must run that
same-revision binary rather than a downloaded release artifact. Photon consumes
the workspace `spr-event`, `spr-interface`, and `spr-tree` crates, so
program layouts and indexer parsing change atomically.

Production containers are built from the repository root so Cargo can resolve
workspace path dependencies:

```bash
docker build -f services/photon/Dockerfile .
```

Photon keeps its own deployment approval even though it shares source and a
lockfile with the protocol. Release images must be immutable, identify the
Zolana repository commit, and include the root license and third-party notices.
Localnet tests never consume those production images.

From the commit on `main` to release, create and push its fork tag:

```bash
tag="photon-zolana-$(git rev-parse --short=12 HEAD)"
git tag "$tag"
git push origin "$tag"
```

A manual `publish-image.yml` dispatch on the `release` channel must use that
same commit-derived value for its `image_tag`, and the commit must be on
`main`; the `preview` channel takes any branch and any tag, for images that are
not releases, and refuses a `-zolana-` tag so a preview cannot claim a release
name. The protected `image-publish` environment gates publication. The workflow
publishes the `photon-zolana-<12-character-commit>` tag and a full `sha-<commit>`
alias, refuses to overwrite either, and does not publish `latest`. The imported
crate version in `services/photon/Cargo.toml` is upstream source provenance, not
the Zolana fork's release identifier.

`publish-gpu.yml` is a second Photon channel, for GPU deployments only. A push
to `main` that changes its inputs publishes `zolana-photon:gpu-<commit>` and
the Aeglos prover `zolana-prover:gpu-sm89-<commit>` from the same commit. A
dispatch from another branch publishes `gpu-preview-` tags. These images are
not Photon releases. `tools/gpu/aws.py` pins the prover, and Photon with
`--with-indexer`, by digest from one commit and, without `--preview`, accepts
only a commit on `main`. A `publish-image.yml` preview refuses `gpu-` tags.
Both workflows run `tools/check-photon-image.sh` before they push and attest
what they push.

Before archiving the standalone Photon repository, update external deployment
configuration that consumes its old `<run>-<sha>` or `latest` tags to use a new
immutable `photon-zolana-*` or `sha-*` tag from this repository. Keep the
base-image digests in `services/photon/Dockerfile`, `protocol-ops/forester/Dockerfile` and
`prover/server/Dockerfile.light` updated through reviewed changes -- all three
images are attested, and a mutable base tag would let one commit produce
different bytes.

#!/usr/bin/env bash
# build-eif.sh <image@sha256:digest> <out-dir>
#
# Builds the Nitro enclave image file of a pulled prover image with the pinned
# nitro-cli in the pinned Amazon Linux 2023 container, so the PCRs are
# reproducible for a given image digest. Writes <out-dir>/prover.eif and
# <out-dir>/measurements.json, which `spr-tee-policy` (`prover/tee/policy/`)
# reads and the Nitro host configures its egress from.
#
# EIF_SIGNING_KEY_ARN and EIF_SIGNING_CERTIFICATE (a PEM file) sign the EIF with
# a KMS held ECDSA key, through the AWS credentials in the environment. Signing
# adds PCR8, the measurement of the certificate, and leaves PCR0 to PCR2 as
# they are. An image that names an attester key must be signed: that key's
# policy admits PCR8 alone, so it outlives the image.
set -euo pipefail

builder=amazonlinux:2023@sha256:8ed3c0a996841537f75607e7d1de2114d8150391f75792e8da9268738547e73f
nitro_cli=1.5.0-0.amzn2023

[[ $# -eq 2 ]] || { echo "usage: $0 <image@sha256:digest> <out-dir>" >&2; exit 1; }
image=$1
[[ $image =~ @sha256:[0-9a-f]{64}$ ]] || { echo "$image must be pinned by digest" >&2; exit 1; }
mkdir -p "$2"
out=$(cd "$2" && pwd)

signing_key=${EIF_SIGNING_KEY_ARN:-}
signing_certificate=${EIF_SIGNING_CERTIFICATE:-}
signing=()
if [[ -n $signing_key || -n $signing_certificate ]]; then
    [[ $signing_key =~ ^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}$ ]] \
        || { echo "EIF_SIGNING_KEY_ARN must be a KMS key ARN" >&2; exit 1; }
    [[ -f $signing_certificate ]] || { echo "EIF_SIGNING_CERTIFICATE must be a PEM file" >&2; exit 1; }
    signing_certificate=$(cd "$(dirname "$signing_certificate")" && pwd)/$(basename "$signing_certificate")
    # nitro-cli reads the region from the ARN and the credentials from here.
    signing=(-v "$signing_certificate:/signing-certificate.pem:ro" -e SIGNING_KEY="$signing_key"
        -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN)
fi

docker image inspect "$image" > /dev/null
docker run --rm --platform linux/amd64 \
    -v /var/run/docker.sock:/var/run/docker.sock -v "$out:/out" \
    -e IMAGE="$image" -e NITRO_CLI="$nitro_cli" ${signing[@]+"${signing[@]}"} "$builder" sh -ec '
        dnf install -y -q "aws-nitro-enclaves-cli-$NITRO_CLI" "aws-nitro-enclaves-cli-devel-$NITRO_CLI" > /dev/null
        export NITRO_CLI_ARTIFACTS=/tmp/nitro-artifacts
        mkdir -p "$NITRO_CLI_ARTIFACTS"
        if [ -n "${SIGNING_KEY:-}" ]; then
            nitro-cli build-enclave --docker-uri "$IMAGE" --output-file /out/prover.eif \
                --private-key "$SIGNING_KEY" --signing-certificate /signing-certificate.pem > /out/build.json
        else
            nitro-cli build-enclave --docker-uri "$IMAGE" --output-file /out/prover.eif > /out/build.json
        fi
        nitro-cli describe-eif --eif-path /out/prover.eif > /out/describe.json
    '

# Extract the measured config without executing inside the scratch image.
cid=$(docker create --platform linux/amd64 "$image")
trap 'docker rm -f "$cid" > /dev/null 2>&1 || true' EXIT
docker cp "$cid:/etc/zolana-nitro/config.json" "$out/config.json"

source_commit=$(docker image inspect -f '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image")
build_tools_commit=$(docker image inspect -f '{{ index .Config.Labels "org.zolana.build-tools.revision" }}' "$image")
jq -n \
    --slurpfile built "$out/build.json" \
    --slurpfile described "$out/describe.json" \
    --slurpfile cfg "$out/config.json" \
    --arg image "$image" \
    --arg nitro_cli "$nitro_cli" \
    --arg source_commit "$source_commit" \
    --arg build_tools_commit "$build_tools_commit" \
    --arg signing_key "$signing_key" \
    --arg eif_sha256 "$(sha256sum "$out/prover.eif" | cut -d' ' -f1)" '
    ($built[0].Measurements) as $b | ($described[0].Measurements) as $d | ($cfg[0]) as $c |
    if [$b.PCR0, $b.PCR1, $b.PCR2] != [$d.PCR0, $d.PCR1, $d.PCR2]
    then error("describe-eif disagrees with build-enclave") else . end |
    if ($b.PCR8 // null) != ($d.PCR8 // null)
    then error("describe-eif disagrees with build-enclave on PCR8") else . end |
    if ($signing_key != "") != (($d.PCR8 // "") != "")
    then error("the EIF is signed only when a signing key is given") else . end |
    if $signing_key != "" and $described[0].SignatureCheck == false
    then error("the EIF signature does not verify") else . end |
    if ($c.attester_kms_key_arn // "") != "" and $signing_key == ""
    then error("an image that names an attester key must be signed") else . end |
    if ($c.backend != "gnark" and $c.backend != "aeglos-cpu")
    then error("unknown measured backend: \($c.backend)") else . end |
    if ($c.concurrency | type != "number" or . < 1 or . > 99)
    then error("invalid measured concurrency") else . end |
    {
        PCR0: $d.PCR0, PCR1: $d.PCR1, PCR2: $d.PCR2, PCR8: ($d.PCR8 // null), HashAlgorithm: $d.HashAlgorithm,
        image: $image, nitro_cli: $nitro_cli,
        kms_key: (if ($c.kms_key_arn // "") == "" then null else $c.kms_key_arn end),
        attester_kms_key: (if ($c.attester_kms_key_arn // "") == "" then null else $c.attester_kms_key_arn end),
        signing_key: (if $signing_key == "" then null else $signing_key end),
        backend: $c.backend, concurrency: $c.concurrency,
        source_commit: $source_commit, build_tools_commit: $build_tools_commit,
        indexer_url: ($c.indexer_url // ""),
        routes: ($c.routes | to_entries | map("127.0.0.\(.key + 2) \(.value.host) \(.value.port) \(.value.vsock_port)")),
        eif_sha256: $eif_sha256, source: "measure"
    } | with_entries(select(.value != null or (.key | IN("PCR8", "attester_kms_key", "signing_key") | not)))' > "$out/measurements.json"
rm "$out/build.json" "$out/describe.json" "$out/config.json"
cat "$out/measurements.json"

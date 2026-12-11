# tee-policy

Builds, signs and verifies the signed TEE prover policy (`prover/tee/WIRE_CONTRACT.md`,
signed policy), and keeps it in force. Every check is `spr-prover-tee`'s own verifier
against the release keys the Rust client pins in
`sdk-libs/client/src/prover/tee/signers.json`, so it accepts exactly what clients accept.

```sh
cargo run -p spr-tee-policy --bin tee-policy -- build  devnet.json --manifest <release manifest>
cargo run -p spr-tee-policy --bin tee-policy -- sign   devnet.json --key alias/zolana-tee-policy-signer-1
cargo run -p spr-tee-policy --bin tee-policy -- verify devnet.json --previous <the part it replaces>
cargo run -p spr-tee-policy --bin tee-policy -- verify-served https://d3gbdb0egjwcw9.cloudfront.net/tee-policy/v2/devnet.json
```

`build` approves the generations the zolana-infra release manifest serves at this
build's wire version, names the network's freshness key
(`alias/zolana-tee-policy-freshness-<network>` unless
`--freshness-key` names others) and lasts at most 90 days. `sign` asks one release
signer for one signature and attaches it once it verifies; nothing here holds a private
key. KMS keys default to eu-north-1.

## A release signer on a YubiKey

A release signer is a KMS key or an Ed25519 key in a PIV slot of a YubiKey with
firmware 5.7 or later. The YubiKey signs the release payload as it is, so clients check
its signature as they check a KMS key's. Build the tool with the `yubikey` feature,
which links the system's PC/SC library (`libpcsclite` on Linux) and is off by default:

```sh
cargo run -p spr-tee-policy --features yubikey --bin tee-policy -- public-key --key yubikey
cargo run -p spr-tee-policy --features yubikey --bin tee-policy -- sign devnet.json --key yubikey
```

`--key yubikey[:<slot>][@<serial>]` names slot `9c` unless another is given (`9a`, `9d`,
`9e`, or `82` to `95`), in the only YubiKey that is plugged in or the one with that
serial number. `sign` prints the release and the signing key, asks for the PIV PIN when
the slot requires one, and waits for a touch when the slot requires that. `public-key`
prints the key as `signers.json` pins it. A key signs releases for clients only once a
client release pins it.

Generate the key on the YubiKey, so that no copy of it exists, with the PIN and a touch
required for every signature, after replacing the default PIN, PUK and management key:

```sh
ykman piv access change-pin
ykman piv access change-puk
ykman piv access change-management-key --generate --protect
ykman piv keys generate --algorithm ED25519 --pin-policy ALWAYS --touch-policy ALWAYS 9c public-key.pem
```

`tee-policy-freshness` is the Lambda (image `zolana-tee-policy-freshness`, built by
`publish-image`) that zolana-infra runs daily per network. Each run reads
`tee-policy-release/<network>.json`, signs a freshness part with the network's KMS key,
checks the whole file with `SignedPolicyFile::verify`, and writes
`tee-policy/<network>.json` only over the object it read, never with an older release
than the one served.

A network has one policy file per wire version. A released client or integrator reads
the file of its version as it is, so a new version gets a file of its own and the older
one is left alone. A client that speaks both reads the newer file and, while the network
publishes none, the older one. A
generation record names its version in `tee_version` (`v1` when absent), and `build`
skips the records of other versions. A second function, built at the other version,
serves that file. A function's pair of objects follows the policy URL its build pins
(`tee-policy-release/<rest>` and `tee-policy/<rest>`), so one version's function never
touches another's by default; `RELEASE_KEY` and `SERVED_KEY` override them. A run
refuses two keys that are not one file's pair, and refuses to replace a served signed
policy of another wire version than the release it was given, or one whose release its
build cannot read.

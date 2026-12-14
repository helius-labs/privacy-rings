# tee-policy

Builds, signs and verifies the signed TEE prover policy (`prover/tee/WIRE_CONTRACT.md`,
signed policy), and keeps it in force. Every check is `spr-prover-tee`'s own verifier
against the release keys the Rust client pins in
`sdk-libs/client/src/prover/tee/signers.json`, so it accepts exactly what clients accept.

```sh
cargo run -p spr-tee-policy --bin tee-policy -- build  devnet.json --manifest <release manifest>
cargo run -p spr-tee-policy --bin tee-policy -- sign   devnet.json --key alias/zolana-tee-policy-signer-1
cargo run -p spr-tee-policy --bin tee-policy -- sign   devnet.json --yubikey
cargo run -p spr-tee-policy --bin tee-policy -- message devnet.json --out devnet.message
cargo run -p spr-tee-policy --bin tee-policy -- attach devnet.json --public-key <hex> --signature <hex>
cargo run -p spr-tee-policy --bin tee-policy -- verify devnet.json --previous <the part it replaces>
cargo run -p spr-tee-policy --bin tee-policy -- verify-served https://d3gbdb0egjwcw9.cloudfront.net/tee-policy/v2/devnet.json
```

`build` approves the generations the zolana-infra release manifest serves at this
build's wire version, names the network's freshness key
(`alias/zolana-tee-policy-freshness-<network>` unless
`--freshness-key` names others) and lasts at most 90 days. `sign` asks KMS for one
signature and attaches it once it verifies; nothing here holds a private key. Keys
default to eu-north-1.

A release needs `threshold` of the `public_keys` that `signers.json` pins for its
network, and each signer adds one signature to the same file, in any order. A KMS
signer runs `sign --key`, with the credentials of the account that holds its key. A
signer with a YubiKey runs `sign --yubikey` in a terminal: it prints the release, then
Yubico's `ykman` (which the machine needs installed) asks for the PIV PIN and signs with
the Ed25519 key in slot `9c` of the one YubiKey attached. A signer whose key lives
elsewhere, on another device or in another KMS, runs `message`, reads the release it
prints, signs the bytes it writes and hands the signature to `attach`. Every such
signature is plain Ed25519 over those bytes, not the prehashed variant and not wrapped
as OpenPGP or SSH signatures are, so the device holds an Ed25519 key and takes the whole
message. `sign` and `attach` refuse a key the network does not pin and print how many
pinned signatures the part holds; `verify` passes once clients accept it.

A new release signer or a higher threshold is a change to `signers.json` and to
`SIGNERS` in `sdk-libs/ts/src/client/prover/tee/signed.ts`, which reaches clients with
an SDK release. Until every client has it, each release keeps enough signatures of the
keys the released SDKs pin: a client ignores the signatures of keys it does not know.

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

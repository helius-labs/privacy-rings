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
`--freshness-key` names others) and lasts at most 90 days. `sign` asks KMS for one
signature and attaches it once it verifies; nothing here holds a private key. Keys
default to eu-north-1.

`tee-policy-freshness` is the Lambda (image `zolana-tee-policy-freshness`, built by
`publish-image`) that zolana-infra runs daily per network. Each run reads
`tee-policy-release/<network>.json`, signs a freshness part with the network's KMS key,
checks the whole file with `SignedPolicyFile::verify`, and writes
`tee-policy/<network>.json` only over the object it read, never with an older release
than the one served.

A network has one policy file per wire version. A client cannot talk to an enclave of
another version, and a released client or integrator reads the file of its version as
it is, so a new version gets a file of its own and the older one is left alone. A
generation record names its version in `tee_version` (`v1` when absent), and `build`
skips the records of other versions. A second function, built at the other version,
serves that file. A function's pair of objects follows the policy URL its build pins
(`tee-policy-release/<rest>` and `tee-policy/<rest>`), so one version's function never
touches another's by default; `RELEASE_KEY` and `SERVED_KEY` override them. A run
refuses two keys that are not one file's pair, and refuses to replace a served signed
policy whose release its build cannot read. A function therefore stays on an image of
its own wire version: moved to another version's image it fails, and its file goes
stale after the freshness lifetime.

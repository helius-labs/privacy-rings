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

Raising a network's threshold in `signers.json` has an order. The freshness function
checks the release part against the pins of its own build, so one built at the higher
threshold refuses a release part with too few signatures and stops refreshing the
served file, which then expires for every client. Add the missing signatures to each
wire version's `tee-policy-release/<network>.json` first, confirm with `verify` from
the build with the new pins, and only then publish the `zolana-tee-policy-freshness`
image or an SDK. Builds on the earlier pins ignore the signatures of keys they do not pin.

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

import { readFileSync } from "node:fs";

import { teePolicyFromJson, type TeePolicy } from "../../src/client/prover/tee/policy.js";
import { SignedTeePolicy } from "../../src/client/prover/tee/signed.js";

export function readTeePolicy(path: URL): TeePolicy {
  const json: unknown = JSON.parse(readFileSync(path, "utf8"));
  return teePolicyFromJson(json);
}

/** A valid Ed25519 key, the RFC 8032 test 1 public key; it never signs. */
const UNUSED_SIGNER = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/**
 * A signed policy that already holds its pins and downloads nothing. The SDK
 * itself takes no fixed pins; a fixture or recorded prover attests to pins no
 * signer published, so its tests stand this in for the download.
 */
class HeldTeePolicy extends SignedTeePolicy {
  readonly #policy: TeePolicy;

  constructor(policy: TeePolicy) {
    super({
      url: "https://policy.invalid/held.json",
      network: "held",
      publicKeys: [UNUSED_SIGNER],
      threshold: 1,
    });
    this.#policy = policy;
  }

  override current(): Promise<TeePolicy> {
    return Promise.resolve(this.#policy);
  }

  override invalidate(): void {}
}

/** `policy`'s pins as a `tee` option. */
export function fixedTee(policy: TeePolicy): SignedTeePolicy {
  return new HeldTeePolicy(policy);
}

/** The policy file's pins as a `tee` option. */
export function readFixedTee(path: URL): SignedTeePolicy {
  return fixedTee(readTeePolicy(path));
}

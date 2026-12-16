import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { teePolicyFromJson, type TeePolicy } from "../../src/client/prover/tee/policy.js";
import { PLATFORMS, type PlatformTable } from "../../src/client/prover/tee/registry.js";
import { TeeSession, type ProverCall } from "../../src/client/prover/tee/session.js";
import { SignedTeePolicy } from "../../src/client/prover/tee/signed.js";

const readJson = (path: URL): unknown => JSON.parse(readFileSync(path, "utf8"));

export function readTeePolicy(path: URL): TeePolicy {
  return teePolicyFromJson(readJson(path));
}

const NETWORK = "fixture";
/**
 * The test key that signs both parts of every fixture policy file: seed 7 in
 * its PKCS #8 wrapping. Node signs with it, because a test that fixes
 * `crypto.getRandomValues` to an attestation nonce leaves none for a signer
 * that draws randomness.
 */
const SIGNER = createPrivateKey({
  key: Buffer.from(hexToBytes(`302e020100300506032b657004220420${"07".repeat(32)}`)),
  format: "der",
  type: "pkcs8",
});
const SIGNER_KEY = bytesToHex(
  createPublicKey(SIGNER).export({ format: "der", type: "spki" }).subarray(-32),
);
const ALWAYS = Number.MAX_SAFE_INTEGER;

/** The fixture policy files by URL, which `servingTee` answers. */
const published = new Map<string, unknown>();

function part(domain: string, payload: Uint8Array): unknown {
  const message = concatBytes(utf8ToBytes(domain), payload);
  return {
    payload: bytesToHex(payload),
    signatures: [
      {
        public_key: SIGNER_KEY,
        signature: bytesToHex(sign(null, message, SIGNER)),
      },
    ],
  };
}

/** A signed policy file whose release `version` approves `policy` at every clock a test sets. */
function signedFile(policy: unknown, version: number): unknown {
  const release = utf8ToBytes(
    JSON.stringify({
      network: NETWORK,
      version,
      expires_at: ALWAYS,
      freshness: {
        public_keys: [SIGNER_KEY],
        threshold: 1,
        max_lifetime_secs: ALWAYS,
      },
      policy,
    }),
  );
  const freshness = utf8ToBytes(
    JSON.stringify({
      network: NETWORK,
      release_version: version,
      release_sha256: bytesToHex(sha256(release)),
      issued_at: 0,
      expires_at: ALWAYS,
    }),
  );
  return {
    release: part("zolana/prover-tee/v2/release", release),
    freshness: part("zolana/prover-tee/v2/freshness", freshness),
  };
}

/** A bare policy out of its `{ deployment: ... }` file wrapper. */
function bare(policy: unknown): unknown {
  return typeof policy === "object" && policy !== null && "deployment" in policy
    ? policy.deployment
    : policy;
}

/**
 * A fixture or recorded prover's pins, as JSON, for a `tee` option. The SDK
 * takes no fixed pins, so they reach it as it reads any policy: in a file a
 * test key signed, which the client downloads through `servingTee`.
 */
export class FixtureTee {
  readonly tee: SignedTeePolicy;
  readonly #url: string;
  #version = 0;

  constructor(policy: unknown) {
    this.#url = `https://policy.invalid/${String(published.size)}.json`;
    this.tee = new SignedTeePolicy({
      url: this.#url,
      network: NETWORK,
      publicKeys: [SIGNER_KEY],
      threshold: 1,
    });
    this.publish(policy);
  }

  /** Publishes `policy` as the next release of the file. */
  publish(policy: unknown): void {
    const released = bare(policy);
    teePolicyFromJson(released);
    this.#version += 1;
    published.set(this.#url, signedFile(released, this.#version));
  }
}

/** `policy`'s pins, a bare policy or its file wrapper as JSON, as a `tee` option. */
export function fixedTee(policy: unknown): SignedTeePolicy {
  return new FixtureTee(policy).tee;
}

/** The policy file's pins as a `tee` option. */
export function readFixedTee(path: URL): SignedTeePolicy {
  return fixedTee(readJson(path));
}

/** `fetch`, answering the policy files of `fixedTee` itself: a prover serves none. */
export function servingTee(fetch: typeof globalThis.fetch): typeof globalThis.fetch {
  return (input, init) => {
    const file = published.get(input instanceof Request ? input.url : String(input));
    return file === undefined ? fetch(input, init) : Promise.resolve(Response.json(file));
  };
}

/** A session whose calls download the fixture policy files next to the prover's answers. */
class FixtureSession extends TeeSession {
  override attest(
    fetch: typeof globalThis.fetch,
    ...rest: Parameters<TeeSession["attest"]> extends [unknown, ...infer Rest] ? Rest : never
  ): ReturnType<TeeSession["attest"]> {
    return super.attest(servingTee(fetch), ...rest);
  }

  override send(call: ProverCall): ReturnType<TeeSession["send"]> {
    return super.send({ ...call, fetch: servingTee(call.fetch) });
  }
}

/** A session under `tee`, a `fixedTee` or the `tee` of a `FixtureTee`. */
export function fixtureSession(
  tee: SignedTeePolicy,
  platforms: PlatformTable = PLATFORMS,
): TeeSession {
  return new FixtureSession(tee, platforms);
}

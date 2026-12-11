import { hpkePublicKeyLength, type TeeVersion } from "./encryption.js";
import { nitroMeasurements, type NitroMeasurement } from "./nitro.js";
import { PolicyFields, invalidPolicy } from "./platform.js";
import {
  PLATFORMS,
  isTeePlatform,
  type PolicyFor,
  type TeePlatform,
  type TeePolicyV1,
} from "./registry.js";

export type { GpuRequirement } from "./platform.js";

/**
 * What a prover that speaks wire version `v2` must prove before it sees a
 * request. It runs in an AWS Nitro Enclave and holds an X-Wing key.
 */
export type TeePolicyV2 = Readonly<{
  /** Absent: a policy that names a platform is a `v1` policy. */
  platform?: never;
  /** Absent: a GPU is an option of a `v1` platform. */
  gpu?: never;
  /** The enclave images a client trusts. */
  measurements: readonly NitroMeasurement[];
  /** Lowercase hex, holds across reboots only on a KMS deployment. */
  hpkePublicKey?: string;
  maxAgeSecs: number;
}>;

/**
 * What a prover must prove before it sees a request. The policy is written for
 * one wire version, which is the version a client speaks under it.
 */
export type TeePolicy = TeePolicyV1 | TeePolicyV2;

/** The wire version a client speaks under `policy`. */
export function teeVersion(policy: TeePolicy): TeeVersion {
  return isV1(policy) ? "v1" : "v2";
}

export function isV1(policy: TeePolicy): policy is TeePolicyV1 {
  return policy.platform !== undefined;
}

/** Parses a bare policy or its `{ deployment: ... }` JSON file wrapper. No I/O is performed. */
export function teePolicyFromJson(json: unknown): TeePolicy {
  if (typeof json === "object" && json !== null && Object.hasOwn(json, "deployment")) {
    const file = new PolicyFields(json);
    json = file.get("deployment");
    file.finish();
  }
  const fields = new PolicyFields(json);
  const policy = fields.has("platform") ? policyV1(fields) : policyV2(fields);
  fields.finish();
  return Object.freeze(policy);
}

function policyV1(fields: PolicyFields): TeePolicyV1 {
  const gpu = fields.get("gpu");
  if (gpu !== "optional" && gpu !== "required") throw invalidPolicy("gpu");
  const maxAgeSecs = maxAge(fields);
  const platform = fields.get("platform");
  if (typeof platform !== "string" || !isTeePlatform(platform)) throw invalidPolicy("platform");
  const module = PLATFORMS[platform];
  if (gpu === "required" && !module.hostsGpu) throw invalidPolicy("gpu");
  return module.policy(fields, { gpu, maxAgeSecs });
}

function policyV2(fields: PolicyFields): TeePolicyV2 {
  const measurements = nitroMeasurements(fields);
  const hpkePublicKey = fields.optionalHex("hpke_public_key", hpkePublicKeyLength("v2"));
  return {
    measurements,
    ...(hpkePublicKey === undefined ? {} : { hpkePublicKey }),
    maxAgeSecs: maxAge(fields),
  };
}

function maxAge(fields: PolicyFields): number {
  const maxAgeSecs = fields.get("max_age_secs");
  if (typeof maxAgeSecs !== "number" || !Number.isSafeInteger(maxAgeSecs) || maxAgeSecs <= 0) {
    throw invalidPolicy("max_age_secs");
  }
  return maxAgeSecs;
}

/** Revalidates a caller-built policy that skipped {@link teePolicyFromJson}. */
export function checkedTeePolicy(policy: TeePolicy): TeePolicy {
  // A value that is no policy names no platform either.
  if (typeof policy !== "object" || policy === null) throw invalidPolicy("platform");
  if (!isV1(policy)) {
    // Any other option that is set, a `v1` platform's `gpu` say, reaches the
    // decoder and is refused there, not dropped.
    const { measurements, hpkePublicKey, maxAgeSecs, ...other } = policy;
    return teePolicyFromJson({
      ...Object.fromEntries(Object.entries(other).filter(([, option]) => option !== undefined)),
      measurements,
      ...(hpkePublicKey === undefined ? {} : { hpke_public_key: hpkePublicKey }),
      max_age_secs: maxAgeSecs,
    });
  }
  if (!isTeePlatform(policy.platform)) throw invalidPolicy("platform");
  return teePolicyFromJson({
    platform: policy.platform,
    ...pinsJson(policy.platform, policy),
    gpu: policy.gpu,
    max_age_secs: policy.maxAgeSecs,
  });
}

function pinsJson<K extends TeePlatform>(
  platform: K,
  policy: PolicyFor<K>,
): Readonly<Record<string, unknown>> {
  return PLATFORMS[platform].pinsJson(policy);
}

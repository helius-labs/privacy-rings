import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { equalBytes } from "@noble/curves/utils.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { hpkePublicKeyLength } from "./encryption.js";
import { checkNitroSession, verifyNitroDocument } from "./nitro.js";
import {
  evidenceBytes,
  evidenceDecode as decode,
  refused,
  type AttestationClaims,
  type PlatformVerdict,
} from "./platform.js";
import { isV1, type TeePolicy, type TeePolicyV2 } from "./policy.js";
import {
  PLATFORMS,
  type PlatformTable,
  type PolicyFor,
  type TeePlatform,
  type TeePolicyV1,
} from "./registry.js";

const REPORT_DOMAIN = utf8ToBytes("zolana/prover-tee/v1/report");
const REPORT_DOMAIN_V2 = utf8ToBytes("zolana/prover-tee/v2/report");

/** Attestation verified for one session nonce. */
export type AttestedProver = Readonly<{
  platform: TeePlatform;
  hpkePublicKey: Uint8Array;
  /** The dstack compose hash, or the Nitro PCR0. */
  imageId: Uint8Array;
  /** Set by `dstack-tdx` only. */
  tcbStatus?: string;
  gpuVerified: boolean;
}>;

/** Binds the session nonce, the encryption key and the NRAS digest into the evidence, zeros without a GPU. */
export function reportData(
  nonce: Uint8Array,
  hpkePublicKey: Uint8Array,
  gpuToken: Uint8Array | undefined,
): Uint8Array {
  const gpuDigest = gpuToken === undefined ? new Uint8Array(32) : sha256(gpuToken);
  return sha512(concatBytes(REPORT_DOMAIN, nonce, hpkePublicKey, gpuDigest));
}

/**
 * What a `v2` prover binds into the evidence: the session nonce and the
 * encryption key. The 32 zero bytes that end the input are part of the binding:
 * deployed provers hash them.
 */
export function reportDataV2(nonce: Uint8Array, hpkePublicKey: Uint8Array): Uint8Array {
  return sha512(concatBytes(REPORT_DOMAIN_V2, nonce, hpkePublicKey, new Uint8Array(32)));
}

/**
 * Accepts the attestation only if its platform's evidence matches `policy` at
 * `nowSecs` and binds `nonce`, the HPKE key and, under `v1`, the GPU verdict.
 * The policy names the wire version the attestation must be of.
 */
export function verifyAttestation(
  json: unknown,
  policy: TeePolicy,
  nonce: Uint8Array,
  nowSecs: number,
  platforms: PlatformTable = PLATFORMS,
): AttestedProver {
  const attestation = decode.record(json, "attestation");
  return isV1(policy)
    ? verifyV1(attestation, policy, nonce, nowSecs, platforms)
    : verifyV2(attestation, policy, nonce, nowSecs, platforms["aws-nitro"].anchors);
}

function verifyV1(
  attestation: Readonly<Record<string, unknown>>,
  policy: TeePolicyV1,
  nonce: Uint8Array,
  nowSecs: number,
  platforms: PlatformTable,
): AttestedProver {
  if (decode.string(attestation["platform"], "platform") !== policy.platform) {
    throw refused("platform");
  }
  const hpkePublicKey = evidenceBytes(attestation["hpke_public_key"], "hpke_public_key", 32);
  const gpu = attestation["gpu"];
  if (gpu !== null && typeof gpu !== "string") throw refused("malformed_attestation");
  if (gpu !== null && !platforms[policy.platform].hostsGpu) throw refused("gpu");
  const claims: AttestationClaims = Object.freeze({ nonce, hpkePublicKey, nowSecs });
  const verdict = platformVerdict(
    platforms,
    policy.platform,
    policy,
    attestation["evidence"],
    claims,
  );

  const gpuToken = gpu === null ? undefined : utf8ToBytes(gpu);
  if (!equalBytes(verdict.reportData, reportData(nonce, hpkePublicKey, gpuToken))) {
    throw refused("report_data");
  }
  if (policy.gpu === "required" && gpuToken === undefined) throw refused("gpu_missing");
  return Object.freeze({
    platform: policy.platform,
    hpkePublicKey,
    imageId: verdict.imageId,
    ...(verdict.tcbStatus === undefined ? {} : { tcbStatus: verdict.tcbStatus }),
    gpuVerified: gpuToken !== undefined,
  });
}

function verifyV2(
  attestation: Readonly<Record<string, unknown>>,
  policy: TeePolicyV2,
  nonce: Uint8Array,
  nowSecs: number,
  anchors: readonly Uint8Array[],
): AttestedProver {
  if (decode.string(attestation["platform"], "platform") !== "aws-nitro") {
    throw refused("platform");
  }
  const hpkePublicKey = evidenceBytes(
    attestation["hpke_public_key"],
    "hpke_public_key",
    hpkePublicKeyLength("v2"),
  );
  const document = verifyNitroDocument(attestation["evidence"], anchors, nowSecs);
  checkNitroSession(document, policy.measurements, nonce);
  if (policy.hpkePublicKey !== undefined && bytesToHex(hpkePublicKey) !== policy.hpkePublicKey) {
    throw refused("hpke_key");
  }
  // The key is too long for the document's public_key, so user_data alone commits to it.
  if (
    document.userData === undefined ||
    !equalBytes(document.userData, reportDataV2(nonce, hpkePublicKey))
  ) {
    throw refused("report_data");
  }
  return Object.freeze({
    platform: "aws-nitro",
    hpkePublicKey,
    imageId: document.imageId,
    gpuVerified: false,
  });
}

function platformVerdict<K extends TeePlatform>(
  platforms: PlatformTable,
  platform: K,
  policy: PolicyFor<K>,
  evidence: unknown,
  claims: AttestationClaims,
): PlatformVerdict {
  const module = platforms[platform];
  return module.verify(evidence, policy, claims, module.anchors);
}

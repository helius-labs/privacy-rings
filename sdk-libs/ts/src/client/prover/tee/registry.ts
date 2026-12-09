import { AWS_NITRO, type AwsNitroPolicy } from "./nitro.js";
import type { PlatformModule } from "./platform.js";

export type { AwsNitroPolicy, NitroMeasurement } from "./nitro.js";

/** What a prover must prove before it sees a request. */
export type TeePolicy = AwsNitroPolicy;

export type TeePlatform = TeePolicy["platform"];

export type PolicyFor<K extends TeePlatform> = Extract<TeePolicy, Readonly<{ platform: K }>>;

export type PlatformTable = { readonly [K in TeePlatform]: PlatformModule<PolicyFor<K>> };

export const PLATFORMS: PlatformTable = Object.freeze({
  "aws-nitro": AWS_NITRO,
});

export function isTeePlatform(name: string): name is TeePlatform {
  return Object.hasOwn(PLATFORMS, name);
}

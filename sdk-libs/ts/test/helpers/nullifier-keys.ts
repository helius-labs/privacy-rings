import { vi } from "vitest";

import type { NullifierKey, ShieldedKeypair } from "../../src/keypair/index.js";

/** Records every nullifier key copy `keypair` hands out, so a test can check it was destroyed. */
export function trackNullifierKeys(
  keypair: ShieldedKeypair,
  copies: NullifierKey[] = [],
): NullifierKey[] {
  const nullifierKey = keypair.nullifierKey.bind(keypair);
  vi.spyOn(keypair, "nullifierKey").mockImplementation((version) => {
    const key = nullifierKey(version);
    if (key !== undefined) copies.push(key);
    return key;
  });
  return copies;
}

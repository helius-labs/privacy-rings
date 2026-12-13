import { getAddressDecoder, type Address } from "@solana/kit";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ShieldedKeypair } from "../src/keypair/index.js";
import { Wallet } from "../src/transaction/index.js";
import { AssetRegistry, SOL_ASSET_ID, SOL_MINT } from "../src/transaction/asset.js";

// Every base58 decode of a mint address the registry asks for. On an
// interpreter without a JIT one decode costs about 0.2ms, and a wallet sync
// copies the registry several times.
const decodes = vi.hoisted(() => ({ count: 0 }));
vi.mock("../src/transaction/internal.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/transaction/internal.js")>();
  return {
    ...actual,
    decodeAddress: (value: Address) => {
      decodes.count += 1;
      return actual.decodeAddress(value);
    },
  };
});

const addressDecoder = getAddressDecoder();

function mint(index: number): Address {
  const bytes = new Uint8Array(32).fill(7);
  bytes[0] = index & 0xff;
  bytes[1] = (index >> 8) & 0xff;
  return addressDecoder.decode(bytes);
}

/** The size of the shielded pool's registry on mainnet at the time of writing. */
const REGISTERED = 649;

function registered(count: number): AssetRegistry {
  return new AssetRegistry(
    Array.from({ length: count }, (_, index) => [BigInt(index + 2), mint(index)] as const),
  );
}

describe("AssetRegistry", () => {
  beforeEach(() => {
    decodes.count = 0;
  });

  it("validates each mint once, when it is inserted", () => {
    registered(REGISTERED);
    expect(decodes.count).toBe(REGISTERED);
  });

  it("copies its entries without decoding a mint again", () => {
    const registry = registered(REGISTERED);
    decodes.count = 0;

    const copy = registry.clone();

    expect(decodes.count).toBe(0);
    expect(copy.entries()).toEqual(registry.entries());
    expect(copy.resolve(SOL_ASSET_ID)).toBe(SOL_MINT);
    expect(copy.assetId(mint(REGISTERED - 1))).toBe(BigInt(REGISTERED + 1));
  });

  it("keeps a copy independent of its origin", () => {
    const registry = registered(3);
    const copy = registry.clone();

    copy.insert(100n, mint(100));
    registry.insert(200n, mint(200));

    expect(() => registry.assetId(mint(100))).toThrow("TRANSACTION_UNKNOWN_MINT");
    expect(() => copy.assetId(mint(200))).toThrow("TRANSACTION_UNKNOWN_MINT");
    expect(() => copy.insert(101n, mint(0))).toThrow("TRANSACTION_DUPLICATE_MINT");
    expect(() => copy.insert(2n, mint(101))).toThrow("TRANSACTION_DUPLICATE_ASSET_ID");
  });

  it("looks a registered mint up without decoding it, and still validates an unregistered one", () => {
    const registry = registered(REGISTERED);
    decodes.count = 0;

    for (let index = 0; index < REGISTERED; index++) {
      expect(registry.assetId(mint(index))).toBe(BigInt(index + 2));
    }
    expect(registry.assetId(SOL_MINT)).toBe(SOL_ASSET_ID);
    expect(decodes.count).toBe(0);

    expect(() => registry.assetId(mint(REGISTERED))).toThrow("TRANSACTION_UNKNOWN_MINT");
    expect(decodes.count).toBe(1);
  });

  it("hands a wallet's registry out without decoding a mint again", () => {
    const wallet = new Wallet({
      identity: ShieldedKeypair.generate().shieldedAddress(),
      registry: registered(REGISTERED),
    });
    decodes.count = 0;

    const staging = wallet._clone();
    const handed = wallet.registry;

    expect(decodes.count).toBe(0);
    expect(handed.entries()).toHaveLength(REGISTERED + 1);
    expect(staging.registry.assetId(mint(0))).toBe(2n);
  });
});

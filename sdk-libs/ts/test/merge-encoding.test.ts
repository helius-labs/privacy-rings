import { getAddressDecoder } from "@solana/kit";
import { describe, expect, it } from "vitest";
import vector from "../../../test-vectors/merge_encoding.json" with { type: "json" };
import {
  encodeMergeTransactInstructionData,
  mergeExternalDataHash,
} from "../src/interface/codecs/index.js";
import { MAX_MERGE_INPUTS, MERGE_INPUT_COUNT } from "../src/interface/constants.js";
import { copyBytes, sha256 } from "../src/interface/internal.js";
import { MergeEncryptionScheme } from "../src/interface/state.js";
import {
  type Bytes16,
  type Bytes32,
  type Bytes65,
  type Bytes128,
  type MergeTransactInstructionData,
  ProofAttestation,
} from "../src/interface/types.js";

function field(value: number): Bytes32 {
  return copyBytes(new Uint8Array(32).fill(value), 32) as Bytes32;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Distinct bytes, so the vector pins where the scheme tag, the signature and
// the recovery id sit.
const attestation = ProofAttestation.secp256k1(
  copyBytes(
    Uint8Array.from({ length: 65 }, (_, index) => (index < 64 ? 0x80 | index : 1)),
    65,
  ) as Bytes65,
);

const data: MergeTransactInstructionData = {
  expiryUnixTs: 42n,
  proof: {
    a: field(1),
    b: copyBytes(new Uint8Array(128).fill(2), 128) as Bytes128,
    c: field(3),
  },
  attestation,
  outputUtxoHash: field(9),
  outputEncryption: {
    scheme: MergeEncryptionScheme.PoseidonCtrV1,
    salt: copyBytes(new Uint8Array(16).fill(5), 16) as Bytes16,
    ciphertext: [field(6), field(7), field(8)],
  },
  privateTxHash: field(3),
  nullifiers: Array.from({ length: MERGE_INPUT_COUNT }, (_, index) => field(index)),
  utxoTreeRootIndex: 4,
  nullifierTreeRootIndex: 10,
};

describe("shared merge encoding", () => {
  it("matches the Rust cached-merge encoding and external hash", () => {
    const address = getAddressDecoder().decode(Buffer.from(vector.cached.cache_address, "hex"));
    const encoded = encodeMergeTransactInstructionData({
      ...data,
      cacheSlot: vector.cached.cache_slot,
    });
    expect(encoded).toHaveLength(1218);
    // The slot sits before the attestation, which ends the data: its scheme
    // tag and 65 signature bytes.
    expect(Array.from(encoded.slice(-68, -66))).toEqual([1, vector.cached.cache_slot]);
    expect(Array.from(encoded.slice(-66))).toEqual([0, ...attestation.signature]);
    // A prover that signs none, a wire `v1` enclave: the data ends before it.
    const { attestation: _attestation, ...unattested } = data;
    expect(
      encodeMergeTransactInstructionData({ ...unattested, cacheSlot: vector.cached.cache_slot }),
    ).toEqual(encoded.slice(0, -66));
    expect(hex(sha256(encoded))).toBe(vector.cached.instruction_sha256);
    expect(
      hex(
        mergeExternalDataHash({
          instructionTag: 17,
          expiryUnixTs: data.expiryUnixTs,
          outputUtxoHash: data.outputUtxoHash,
          cache: { address, slot: vector.cached.cache_slot },
        }),
      ),
    ).toBe(vector.cached.external_data_hash);
  });

  it("matches the Rust wide-merge encoding and refuses empty and oversized lists", () => {
    expect(MAX_MERGE_INPUTS).toBe(vector.wide.input_count);
    const nullifiers = (count: number) => Array.from({ length: count }, (_, index) => field(index));
    const wide = encodeMergeTransactInstructionData({
      ...data,
      nullifiers: nullifiers(vector.wide.input_count),
    });
    expect(hex(sha256(wide))).toBe(vector.wide.instruction_sha256);
    for (const count of [0, MAX_MERGE_INPUTS + 1]) {
      expect(() =>
        encodeMergeTransactInstructionData({ ...data, nullifiers: nullifiers(count) }),
      ).toThrow("INTERFACE_INVALID_LENGTH");
    }
    expect(() =>
      encodeMergeTransactInstructionData({ ...data, nullifiers: nullifiers(9) }),
    ).not.toThrow();
  });

  it("matches the Rust plain-merge encoding and external hash", () => {
    const encoded = encodeMergeTransactInstructionData(data);
    expect(encoded).toHaveLength(1217);
    expect(encoded.at(-67)).toBe(0);
    expect(hex(sha256(encoded))).toBe(vector.instruction_sha256);
    expect(
      hex(
        mergeExternalDataHash({
          instructionTag: 17,
          expiryUnixTs: data.expiryUnixTs,
          outputUtxoHash: data.outputUtxoHash,
        }),
      ),
    ).toBe(vector.external_data_hash);
  });
});

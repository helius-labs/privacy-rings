/**
 * Fixed layout parameters of the merge instruction data, mirroring
 * `program-libs/interface/src/instruction/instruction_data/merge_transact.rs`.
 * Kept in a leaf module so the codecs can enforce them without importing the
 * package root, which imports the codecs.
 */

/** Input slots of the middle merge proof, the width an automatic merge sweeps. */
export const MERGE_INPUT_COUNT = 24;

export const MAX_MERGE_INPUTS = 52;

/**
 * The most inputs a plain merge spends in one 4,096-byte transaction. The
 * widest proof has `MAX_MERGE_INPUTS` slots, and the proof's attestation
 * leaves room for one fewer.
 */
export const MAX_PLAIN_MERGE_INPUTS = MAX_MERGE_INPUTS - 1;

/**
 * The most inputs a ring merge spends in one 4,096-byte transaction. A ring
 * merge carries no attestation, and its `ring_config` signer and
 * `ring_data_hash` leave room for one fewer than the widest proof.
 */
export const MAX_RING_MERGE_INPUTS = MAX_MERGE_INPUTS - 1;

export const MERGE_SUPPORTED_INPUT_COUNTS: readonly number[] = Object.freeze([
  8,
  MERGE_INPUT_COUNT,
  MAX_MERGE_INPUTS,
]);

/** The narrowest merge proof holding `realInputs`, undefined above `MAX_MERGE_INPUTS`. */
export function mergePaddedInputCount(realInputs: number): number | undefined {
  return MERGE_SUPPORTED_INPUT_COUNTS.find((count) => count >= realInputs);
}

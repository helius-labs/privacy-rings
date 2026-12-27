/**
 * HKDF-SHA3-512 labels and primitives of the V2 keys, mirroring
 * `sdk-libs/keypair/src/v2/derivation.rs`. The values are pinned by
 * `test-vectors/pq_encryption.json`.
 */
import { expand, extract, hkdf } from "@noble/hashes/hkdf.js";
import { sha3_512 } from "@noble/hashes/sha3.js";

import { concatBytes } from "../../interface/bytes.js";
import { KeypairError } from "../error.js";

// The pair tags differ in the byte after `pair/`, so neither prefixes the other
// once a variable context is appended. `TSPP/ml-kem/encapsulate/v1` expands the
// same shared secret as the pair wrap under a context the caller chooses, and
// neither label prefixes the other. `TSPP/aes/tx` prefixes `TSPP/aes/tx_key`,
// but the two expand different keys: the transaction key and the pair secret.
// `TSPP/aes/utxo_key` expands the same key as `TSPP/aes/tx`, and neither
// prefixes the other.
export const DST_ML_KEM_VIEW_ROOT_V2 = "TSPP/view_root/ml-kem/v2";
export const INFO_ML_KEM_SEED = "TSPP/ml-kem/seed/v1";
export const INFO_ML_KEM_PAIR_SEND = "TSPP/ml-kem/pair/send/v1";
export const INFO_ML_KEM_PAIR_WRAP = "TSPP/ml-kem/pair/wrap/v1";
export const INFO_ML_KEM_ENCAPSULATE = "TSPP/ml-kem/encapsulate/v1";
export const INFO_AES_TX_KEY = "TSPP/aes/tx_key";
export const INFO_AES_TX = "TSPP/aes/tx";
export const INFO_AES_UTXO_KEY = "TSPP/aes/utxo_key";

const encoder = new TextEncoder();

/** `label || context`. */
export function labelledInfo(label: string, ...context: readonly Uint8Array[]): Uint8Array {
  return concatBytes(encoder.encode(label), ...context);
}

export function sha3Extract(salt: string, ikm: Uint8Array): Uint8Array {
  return extract(sha3_512, ikm, encoder.encode(salt));
}

export function sha3ExpandPrk(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  try {
    return expand(sha3_512, prk, info, length);
  } catch (error) {
    throw new KeypairError("KEYPAIR_HKDF", { actual: length }, error);
  }
}

export function sha3Hkdf(
  salt: Uint8Array | undefined,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  try {
    return hkdf(sha3_512, ikm, salt, info, length);
  } catch (error) {
    throw new KeypairError("KEYPAIR_HKDF", { actual: length }, error);
  }
}

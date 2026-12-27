import { type Bytes16, type Bytes32, checkedBytes, u32be } from "../bytes.js";
import { PAIR_SECRET_LENGTH, SALT_LENGTH, TX_KEY_LENGTH } from "../constants.js";
import { checkSlotIndex, ctrApply } from "../encryption.js";
import { liveSecret } from "../error.js";
import type { Salt } from "../viewing-key.js";
import {
  INFO_AES_TX,
  INFO_AES_TX_KEY,
  INFO_AES_UTXO_KEY,
  labelledInfo,
  sha3Hkdf,
} from "./derivation.js";

const AES_KEY_LENGTH = 32;
const CTR_NONCE_LENGTH = 12;

function slotInfo(label: string, salt: Salt, slotIndex: number): Uint8Array {
  return labelledInfo(
    label,
    checkedBytes<Bytes16>(salt, SALT_LENGTH, "salt"),
    u32be(checkSlotIndex(slotIndex)),
  );
}

/**
 * The symmetric secret a sender encrypts its outputs to one recipient under. It
 * covers one direction, from one sender to one recipient.
 */
export class PairSecret {
  #secret: Bytes32 | undefined;

  private constructor(secret: Bytes32) {
    this.#secret = secret;
  }

  static fromBytes(secret: Bytes32): PairSecret {
    return new PairSecret(checkedBytes<Bytes32>(secret, PAIR_SECRET_LENGTH, "pair secret"));
  }

  secretBytes(): Bytes32 {
    return checkedBytes<Bytes32>(liveSecret(this.#secret), PAIR_SECRET_LENGTH, "pair secret");
  }

  /**
   * The key for the slots of `ownerTag` in the transaction whose input slot 0
   * publishes `firstNullifier`. The sender's own slots use the pair secret for
   * its own owner tag.
   */
  txKey(firstNullifier: Bytes32, ownerTag: Bytes32): TxKey {
    const secret = sha3Hkdf(
      checkedBytes<Bytes32>(firstNullifier, 32, "first nullifier"),
      liveSecret(this.#secret),
      labelledInfo(INFO_AES_TX_KEY, checkedBytes<Bytes32>(ownerTag, 32, "owner tag")),
      TX_KEY_LENGTH,
    );
    try {
      return TxKey.fromBytes(secret as Bytes32);
    } finally {
      secret.fill(0);
    }
  }

  destroy(): void {
    this.#secret?.fill(0);
    this.#secret = undefined;
  }
}

/**
 * Opens one owner's slots in one transaction. A decryption service output is
 * keyed by a UTXO key of the same form, which the sender wraps under its own
 * transaction key.
 */
export class TxKey {
  #secret: Bytes32 | undefined;

  private constructor(secret: Bytes32) {
    this.#secret = secret;
  }

  static fromBytes(secret: Bytes32): TxKey {
    return new TxKey(checkedBytes<Bytes32>(secret, TX_KEY_LENGTH, "transaction key"));
  }

  secretBytes(): Bytes32 {
    return checkedBytes<Bytes32>(liveSecret(this.#secret), TX_KEY_LENGTH, "transaction key");
  }

  /**
   * `salt` is the transaction's salt and `slotIndex` the ciphertext ordinal.
   * The pair must not repeat under one key: it fully determines the keystream,
   * and CTR keystream reuse leaks the XOR of two plaintexts.
   */
  encryptSlot(plaintext: Uint8Array, salt: Salt, slotIndex: number): Uint8Array {
    const okm = sha3Hkdf(
      undefined,
      liveSecret(this.#secret),
      slotInfo(INFO_AES_TX, salt, slotIndex),
      AES_KEY_LENGTH + CTR_NONCE_LENGTH,
    );
    try {
      return ctrApply(okm.subarray(0, AES_KEY_LENGTH), okm.subarray(AES_KEY_LENGTH), plaintext);
    } finally {
      okm.fill(0);
    }
  }

  /**
   * CTR is its own inverse. A wrong key, salt or slot is not an error here; it
   * yields unrelated bytes, so check the plaintext against the output's
   * commitment.
   */
  decryptSlot(ciphertext: Uint8Array, salt: Salt, slotIndex: number): Uint8Array {
    return this.encryptSlot(ciphertext, salt, slotIndex);
  }

  /**
   * Sender side, on the sender's own transaction key: wraps the UTXO key of the
   * output in `slotIndex`. Each slot gets its own mask, so a UTXO key repeated
   * across one recipient's slots wraps to unrelated bytes.
   */
  wrapUtxoKey(utxoKey: TxKey, salt: Salt, slotIndex: number): Bytes32 {
    return this.#maskUtxoKey(liveSecret(utxoKey.#secret), salt, slotIndex);
  }

  /**
   * The wrap carries no authentication tag: a wrong key, salt or slot yields an
   * unrelated key, caught when the output fails its commitment.
   */
  unwrapUtxoKey(encryptedUtxoKey: Bytes32, salt: Salt, slotIndex: number): TxKey {
    return new TxKey(
      this.#maskUtxoKey(
        checkedBytes<Bytes32>(encryptedUtxoKey, TX_KEY_LENGTH, "encrypted UTXO key"),
        salt,
        slotIndex,
      ),
    );
  }

  destroy(): void {
    this.#secret?.fill(0);
    this.#secret = undefined;
  }

  #maskUtxoKey(key: Bytes32, salt: Salt, slotIndex: number): Bytes32 {
    const mask = sha3Hkdf(
      undefined,
      liveSecret(this.#secret),
      slotInfo(INFO_AES_UTXO_KEY, salt, slotIndex),
      TX_KEY_LENGTH,
    );
    try {
      // `map` keeps the TX_KEY_LENGTH bytes of the mask. The result can be a
      // UTXO key, so it is returned without another copy.
      return mask.map((byte, index) => byte ^ (key[index] ?? 0)) as Bytes32;
    } finally {
      mask.fill(0);
    }
  }
}

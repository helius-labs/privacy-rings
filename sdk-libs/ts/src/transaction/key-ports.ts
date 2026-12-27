import type { Bytes32, Bytes64 } from "../keypair/bytes.js";
import { KeypairError } from "../keypair/error.js";
import type { NullifierKey } from "../keypair/nullifier-key.js";
import type { ShieldedPublicKey, SignatureType, ViewTag } from "../keypair/public-key.js";
import type {
  CompressedShieldedAddress,
  ShieldedAddress,
  ShieldedKeypair,
} from "../keypair/shielded.js";
import type { Salt, ViewingKey } from "../keypair/viewing-key.js";
import { asX25519, type ViewingPublicKey } from "../keypair/viewing-public-key.js";
import type { X25519PublicKey } from "../keypair/x25519.js";

import { TransactionError } from "./error.js";

/**
 * An owner whose keys live outside a {@link ShieldedKeypair}: signing identity,
 * address derivation, spend signing, and nullifier derivation. The implementer
 * decides the key version, and every method answers for that version. Every
 * operation may be asynchronous so an HSM- or wallet-backed implementer can
 * satisfy it.
 *
 * An implementer must hold nullifier-key material. A custodian that exposes a
 * signing operation alone is not a supported configuration.
 */
export interface ShieldedKeypairLike {
  signingPublicKey(): ShieldedPublicKey | Promise<ShieldedPublicKey>;
  viewingPublicKey(): ViewingPublicKey | Promise<ViewingPublicKey>;
  /** The rail this keypair signs on, which selects the transfer circuit. */
  curve(): SignatureType | Promise<SignatureType>;
  shieldedAddress(): ShieldedAddress | Promise<ShieldedAddress>;
  ownerHash(): Bytes32 | Promise<Bytes32>;
  compressedAddress(): CompressedShieldedAddress | Promise<CompressedShieldedAddress>;
  sign(message: Uint8Array): Bytes64 | Promise<Bytes64>;
  nullifier(utxoHash: Bytes32, blinding: Bytes32): Bytes32 | Promise<Bytes32>;
  /** The nullifier public key, so a caller can build inputs without the secret. */
  nullifierPublicKey(): Bytes32 | Promise<Bytes32>;
  /** An owned copy for proof completion; the recipient must destroy it. */
  nullifierKey(): NullifierKey | Promise<NullifierKey>;
}

/**
 * The operations of an X25519 {@link ViewingKey}. Constructors and `secretBytes`
 * are excluded on purpose: a backend keeps the secret and exposes only
 * operations over it.
 *
 * An implementer must hold viewing-key material in memory. Every operation
 * returns synchronously: a backend answering viewing-key operations over a wire
 * is not a supported deployment.
 */
export interface ViewingKeyLike {
  publicKey(): X25519PublicKey;
  ecdh(counterparty: X25519PublicKey): Bytes32;
  recipientBootstrapViewTag(): ViewTag;
  transactionViewingKey(firstNullifier: Bytes32): ViewingKey;
  encryptSlot(
    recipientPublicKey: X25519PublicKey,
    plaintext: Uint8Array,
    salt: Salt,
    slotIndex: number,
  ): Uint8Array;
  decryptUtxo(
    ciphertext: Uint8Array,
    txViewingPublicKey: X25519PublicKey,
    salt: Salt,
    slotIndex: number,
  ): Uint8Array;
  decryptSlotEphemeral(
    recipientPublicKey: X25519PublicKey,
    ciphertext: Uint8Array,
    salt: Salt,
    slotIndex: number,
  ): Uint8Array;
  decryptRingDeposit(
    ciphertext: Uint8Array,
    txViewingPublicKey: X25519PublicKey,
    salt: Salt,
  ): Uint8Array;
}

/**
 * An owned copy of the nullifier key `keypair` publishes; the caller destroys it.
 * @internal
 */
export function publishedNullifierKey(keypair: ShieldedKeypair): NullifierKey {
  const key = keypair.nullifierKey(keypair.version());
  if (key === undefined) {
    throw new TransactionError("TRANSACTION_KEYPAIR", { keypair: "KEYPAIR_NO_V2_KEYS" });
  }
  return key;
}

/**
 * An owned copy of the viewing key `keypair` publishes; the caller destroys it.
 * Refuses a keypair that publishes ML-KEM, which no transaction can use yet.
 * @internal
 */
export function publishedViewingKey(keypair: ShieldedKeypair): ViewingKey {
  x25519ViewingKey(keypair.shieldedAddress());
  return keypair.v1().viewingKey();
}

/**
 * The key a transaction encrypts `address`'s outputs to. Refuses an ML-KEM
 * address, which no transaction can pay yet.
 * @internal
 */
export function x25519ViewingKey(address: ShieldedAddress): X25519PublicKey {
  try {
    return asX25519(address.viewingPublicKey);
  } catch (cause) {
    throw new TransactionError(
      "TRANSACTION_KEYPAIR",
      cause instanceof KeypairError ? { keypair: cause.code } : {},
      cause,
    );
  }
}

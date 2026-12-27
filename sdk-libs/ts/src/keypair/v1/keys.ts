import type { Bytes32 } from "../bytes.js";
import { roleExpansion } from "../derivation.js";
import { ownerHash } from "../hash.js";
import { NullifierKey } from "../nullifier-key.js";
import type { ShieldedPublicKey } from "../public-key.js";
import { CompressedShieldedAddress, ShieldedAddress } from "../shielded-address.js";
import { ViewingKey } from "../viewing-key.js";
import type { X25519PublicKey } from "../x25519.js";

/**
 * A keypair's V1 keys together with its signing key: the nullifier key and
 * X25519 viewing key that expand from the `OffchainV0` derivation seed, or a
 * shared viewing key in place of the derived one. They stop working when the
 * keypair is destroyed.
 */
export interface ShieldedKeysV1 {
  /** The X25519 address with the V1 nullifier key. */
  shieldedAddress(): ShieldedAddress;
  ownerHash(): Bytes32;
  compressedAddress(): CompressedShieldedAddress;
  nullifierPublicKey(): Bytes32;
  /** An owned copy; the caller destroys it. */
  nullifierKey(): NullifierKey;
  nullifier(utxoHash: Bytes32, blinding: Bytes32): Bytes32;
  viewingPublicKey(): X25519PublicKey;
  /** An owned copy; the caller destroys it. */
  viewingKey(): ViewingKey;
}

/** The V1 keys of one keypair, which owns and destroys them. Internal to the keypair. */
export class KeysV1 {
  readonly nullifierKey: NullifierKey;
  readonly viewingKey: ViewingKey;

  private constructor(nullifierKey: NullifierKey, viewingKey: ViewingKey) {
    this.nullifierKey = nullifierKey;
    this.viewingKey = viewingKey;
  }

  static fromDerivationSeed(derivationSeed: Uint8Array): KeysV1 {
    return roleExpansion(
      derivationSeed,
      "ed25519",
      (roles) =>
        new KeysV1(
          NullifierKey.fromSecret(roles.nullifierSecret),
          ViewingKey.fromBytes(roles.viewingSecret),
        ),
    );
  }

  /** Takes ownership of `viewingKey`. */
  static withViewingKey(derivationSeed: Uint8Array, viewingKey: ViewingKey): KeysV1 {
    return roleExpansion(
      derivationSeed,
      "ed25519",
      (roles) => new KeysV1(NullifierKey.fromSecret(roles.nullifierSecret), viewingKey),
    );
  }

  /** An independent copy; destroying either leaves the other usable. */
  clone(): KeysV1 {
    const nullifierKey = this.nullifierKey.clone();
    try {
      return new KeysV1(nullifierKey, this.viewingKey.clone());
    } catch (cause) {
      nullifierKey.destroy();
      throw cause;
    }
  }

  destroy(): void {
    this.nullifierKey.destroy();
    this.viewingKey.destroy();
  }
}

/** Lends out the operations of {@link KeysV1} without its lifecycle. */
export class KeysV1View implements ShieldedKeysV1 {
  readonly #signing: ShieldedPublicKey;
  readonly #keys: KeysV1;

  constructor(signing: ShieldedPublicKey, keys: KeysV1) {
    this.#signing = signing;
    this.#keys = keys;
  }

  shieldedAddress(): ShieldedAddress {
    return ShieldedAddress.fromPublicKeys(
      this.#signing,
      this.nullifierPublicKey(),
      this.viewingPublicKey(),
    );
  }

  ownerHash(): Bytes32 {
    return ownerHash(this.#signing.ownerProofInputHash(), this.nullifierPublicKey()) as Bytes32;
  }

  compressedAddress(): CompressedShieldedAddress {
    return CompressedShieldedAddress.fromAddress(this.shieldedAddress());
  }

  nullifierPublicKey(): Bytes32 {
    return this.#keys.nullifierKey.publicKey();
  }

  nullifierKey(): NullifierKey {
    return this.#keys.nullifierKey.clone();
  }

  nullifier(utxoHash: Bytes32, blinding: Bytes32): Bytes32 {
    return this.#keys.nullifierKey.nullifier(utxoHash, blinding);
  }

  viewingPublicKey(): X25519PublicKey {
    return this.#keys.viewingKey.publicKey();
  }

  viewingKey(): ViewingKey {
    return this.#keys.viewingKey.clone();
  }
}

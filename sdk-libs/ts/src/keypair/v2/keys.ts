import type { Bytes32 } from "../bytes.js";
import { roleExpansion } from "../derivation.js";
import { ownerHash } from "../hash.js";
import { NullifierKey } from "../nullifier-key.js";
import type { ShieldedPublicKey } from "../public-key.js";
import { CompressedShieldedAddress, ShieldedAddress } from "../shielded-address.js";
import { ViewingScheme } from "../viewing-scheme.js";
import type { MlKemKeypair } from "./ml-kem.js";
import { ViewRoot } from "./view-root.js";

/** The scheme of a keypair's V2 keys until `ShieldedKeypair.withScheme` picks another. */
export const DEFAULT_ML_KEM_SCHEME = ViewingScheme.MlKem768;

/** The V2 roles of a derivation seed. The caller destroys both. */
export interface ExpandedRolesV2 {
  readonly nullifierKey: NullifierKey;
  readonly viewRoot: ViewRoot;
}

/**
 * Expands the V2 roles from a `derivationSeed` produced by a hardware-resident
 * signing key: an ed25519 signature over
 * `derivationMessage(DerivationVersion.OffchainV1, publicKey)`. The nullifier
 * key expands from it exactly as the V1 one expands from the `OffchainV0` seed.
 */
export function expandRolesV2(derivationSeed: Uint8Array): ExpandedRolesV2 {
  const viewRoot = ViewRoot.fromDerivationSeed(derivationSeed);
  try {
    const nullifierKey = roleExpansion(derivationSeed, "ed25519", (roles) =>
      NullifierKey.fromSecret(roles.nullifierSecret),
    );
    return Object.freeze({ nullifierKey, viewRoot });
  } catch (cause) {
    viewRoot.destroy();
    throw cause;
  }
}

/**
 * A keypair's V2 keys together with its signing key. They root in the
 * `OffchainV1` derivation seed and stop working when the keypair is destroyed.
 */
export interface ShieldedKeysV2 {
  /**
   * The last ML-KEM scheme chosen with `ShieldedKeypair.withScheme`, or
   * {@link DEFAULT_ML_KEM_SCHEME}, also while the keypair publishes X25519.
   */
  scheme(): ViewingScheme;
  /** The address of {@link ShieldedKeysV2.mlKemKeypair} with the V2 nullifier key. */
  shieldedAddress(): ShieldedAddress;
  ownerHash(): Bytes32;
  compressedAddress(): CompressedShieldedAddress;
  nullifierPublicKey(): Bytes32;
  /** An owned copy; the caller destroys it. */
  nullifierKey(): NullifierKey;
  nullifier(utxoHash: Bytes32, blinding: Bytes32): Bytes32;
  /** An owned copy; the caller destroys it. */
  viewRoot(): ViewRoot;
  /** An owned copy of the keypair of {@link ShieldedKeysV2.scheme}; the caller destroys it. */
  mlKemKeypair(): MlKemKeypair;
}

/** The V2 keys of one keypair, which owns and destroys them. Internal to the keypair. */
export class KeysV2 {
  readonly nullifierKey: NullifierKey;
  readonly viewRoot: ViewRoot;
  /** Always an ML-KEM scheme. */
  readonly scheme: ViewingScheme;
  /** Key generation is expensive, so it runs on first use and once per scheme. */
  readonly #mlKem = new Map<ViewingScheme, MlKemKeypair>();

  private constructor(roles: ExpandedRolesV2, scheme: ViewingScheme) {
    this.nullifierKey = roles.nullifierKey;
    this.viewRoot = roles.viewRoot;
    this.scheme = scheme;
  }

  static fromDerivationSeed(derivationSeed: Uint8Array): KeysV2 {
    return new KeysV2(expandRolesV2(derivationSeed), DEFAULT_ML_KEM_SCHEME);
  }

  /** The keypair of `scheme`, which stays this object's. */
  mlKemKeypair(): MlKemKeypair {
    const held = this.#mlKem.get(this.scheme);
    if (held !== undefined) return held;
    const generated = this.viewRoot.mlKemKeypair(this.scheme);
    this.#mlKem.set(this.scheme, generated);
    return generated;
  }

  /**
   * An independent copy with the ML-KEM key of `scheme`, which must be an ML-KEM
   * scheme. It keeps the keys generated so far.
   */
  withScheme(scheme: ViewingScheme): KeysV2 {
    const nullifierKey = this.nullifierKey.clone();
    let viewRoot: ViewRoot | undefined;
    try {
      viewRoot = this.viewRoot.clone();
      const copy = new KeysV2({ nullifierKey, viewRoot }, scheme);
      for (const [held, keypair] of this.#mlKem) copy.#mlKem.set(held, keypair.clone());
      return copy;
    } catch (cause) {
      nullifierKey.destroy();
      viewRoot?.destroy();
      throw cause;
    }
  }

  /** An independent copy; destroying either leaves the other usable. */
  clone(): KeysV2 {
    return this.withScheme(this.scheme);
  }

  destroy(): void {
    this.nullifierKey.destroy();
    this.viewRoot.destroy();
    for (const keypair of this.#mlKem.values()) keypair.destroy();
    this.#mlKem.clear();
  }
}

/** Lends out the operations of {@link KeysV2} without its lifecycle. */
export class KeysV2View implements ShieldedKeysV2 {
  readonly #signing: ShieldedPublicKey;
  readonly #keys: KeysV2;

  constructor(signing: ShieldedPublicKey, keys: KeysV2) {
    this.#signing = signing;
    this.#keys = keys;
  }

  scheme(): ViewingScheme {
    return this.#keys.scheme;
  }

  shieldedAddress(): ShieldedAddress {
    return ShieldedAddress.fromPublicKeys(
      this.#signing,
      this.nullifierPublicKey(),
      this.#keys.mlKemKeypair().publicKey(),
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

  viewRoot(): ViewRoot {
    return this.#keys.viewRoot.clone();
  }

  mlKemKeypair(): MlKemKeypair {
    return this.#keys.mlKemKeypair().clone();
  }
}

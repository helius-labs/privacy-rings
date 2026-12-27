import { getAddressDecoder, type SignatureBytes, type TransactionPartialSigner } from "@solana/kit";

import { equalBytes } from "../interface/bytes.js";
import { type Bytes32, type Bytes64, checkedBytes } from "./bytes.js";
import { DerivationVersion } from "./derivation.js";
import { KeypairError } from "./error.js";
import type { NullifierKey } from "./nullifier-key.js";
import type { ShieldedPublicKey, SignatureType } from "./public-key.js";
import type { CompressedShieldedAddress, ShieldedAddress } from "./shielded-address.js";
import { SigningKey } from "./signing-key.js";
import { KeysV1, KeysV1View, type ShieldedKeysV1 } from "./v1/keys.js";
import { KeysV2, KeysV2View, type ShieldedKeysV2 } from "./v2/keys.js";
import type { ViewingKey } from "./viewing-key.js";
import { KeyVersion, ViewingScheme, viewingSchemeVersion } from "./viewing-scheme.js";

export { CompressedShieldedAddress, ShieldedAddress } from "./shielded-address.js";

const addressDecoder = getAddressDecoder();

/**
 * A signing key with its V1 keys and, unless built with a shared viewing key,
 * its V2 keys. {@link ShieldedKeypair.shieldedAddress},
 * {@link ShieldedKeypair.ownerHash} and {@link ShieldedKeypair.compressedAddress}
 * use the version and scheme the keypair publishes; every other viewing or
 * nullifier operation names its version through {@link ShieldedKeypair.v1} or
 * {@link ShieldedKeypair.v2}. Mirrors Rust's `ShieldedKeypair`.
 */
export class ShieldedKeypair {
  readonly #signing: SigningKey;
  readonly #version: KeyVersion;
  readonly #v1: KeysV1;
  /** Present whenever `#version` is V2. */
  readonly #v2: KeysV2 | undefined;

  private constructor(
    signing: SigningKey,
    version: KeyVersion,
    v1: KeysV1,
    v2: KeysV2 | undefined,
  ) {
    this.#signing = signing;
    this.#version = version;
    this.#v1 = v1;
    this.#v2 = v2;
  }

  /** A fresh random V2 keypair that publishes ML-KEM-768. */
  static generate(type: SignatureType = "ed25519"): ShieldedKeypair {
    return ShieldedKeypair.fromKeypair(SigningKey.generate(type));
  }

  /** A fresh random V1 keypair. */
  static generateV1(type: SignatureType = "ed25519"): ShieldedKeypair {
    return ShieldedKeypair.fromKeypairV1(SigningKey.generate(type));
  }

  /**
   * A V2 keypair that publishes ML-KEM-768. Both key versions expand from
   * deterministic signatures over the derivation messages. The keypair takes
   * ownership of `signing`: {@link ShieldedKeypair.destroy} destroys it.
   */
  static fromKeypair(signing: SigningKey): ShieldedKeypair {
    return ShieldedKeypair.#derive(signing, KeyVersion.V2);
  }

  /**
   * A V1 keypair with the same derived keys as
   * {@link ShieldedKeypair.fromKeypair}; its V2 keys stay available through
   * {@link ShieldedKeypair.v2}.
   */
  static fromKeypairV1(signing: SigningKey): ShieldedKeypair {
    return ShieldedKeypair.#derive(signing, KeyVersion.V1);
  }

  /**
   * A V1 keypair with a shared viewing key in place of the derived one. The
   * nullifier key is still derived from the signing key, so no argument can
   * detach it. It has no V2 keys. The keypair takes ownership of both keys.
   */
  static withV1ViewingKey(signing: SigningKey, viewing: ViewingKey): ShieldedKeypair {
    const v1 = withSeed(signing, DerivationVersion.OffchainV0, (seed) =>
      KeysV1.withViewingKey(seed, viewing),
    );
    return new ShieldedKeypair(signing, KeyVersion.V1, v1, undefined);
  }

  static #derive(signing: SigningKey, version: KeyVersion): ShieldedKeypair {
    const v1 = withSeed(signing, DerivationVersion.OffchainV0, (seed) =>
      KeysV1.fromDerivationSeed(seed),
    );
    try {
      const v2 = withSeed(signing, DerivationVersion.OffchainV1, (seed) =>
        KeysV2.fromDerivationSeed(seed),
      );
      return new ShieldedKeypair(signing, version, v1, v2);
    } catch (cause) {
      v1.destroy();
      throw cause;
    }
  }

  /**
   * A keypair that publishes `scheme` instead: X25519 for the V1 identity, an
   * ML-KEM scheme for the V2 identity with that key. X25519 leaves the ML-KEM
   * scheme of {@link ShieldedKeypair.v2} as it is. The returned keypair holds
   * independent copies of the keys; destroying either leaves the other usable.
   */
  withScheme(scheme: ViewingScheme): ShieldedKeypair {
    const version = viewingSchemeVersion(scheme);
    if (version === KeyVersion.V2 && this.#v2 === undefined) {
      throw new KeypairError("KEYPAIR_NO_V2_KEYS");
    }
    const signing = this.#signing.clone();
    let v1: KeysV1 | undefined;
    try {
      v1 = this.#v1.clone();
      const v2 = version === KeyVersion.V2 ? this.#v2?.withScheme(scheme) : this.#v2?.clone();
      return new ShieldedKeypair(signing, version, v1, v2);
    } catch (cause) {
      signing.destroy();
      v1?.destroy();
      throw cause;
    }
  }

  /** The scheme of the viewing key {@link ShieldedKeypair.shieldedAddress} carries. */
  scheme(): ViewingScheme {
    if (this.#version === KeyVersion.V1 || this.#v2 === undefined) return ViewingScheme.X25519;
    return this.#v2.scheme;
  }

  version(): KeyVersion {
    return this.#version;
  }

  /** The V1 keys, which stay the keypair's. */
  v1(): ShieldedKeysV1 {
    return new KeysV1View(this.signingPublicKey(), this.#v1);
  }

  /** The V2 keys, which stay the keypair's. `undefined` with a shared viewing key. */
  v2(): ShieldedKeysV2 | undefined {
    return this.#v2 && new KeysV2View(this.signingPublicKey(), this.#v2);
  }

  /**
   * An owned copy of the nullifier key of `version`; the caller destroys it.
   * `undefined` for V2 on a keypair without V2 keys.
   */
  nullifierKey(version: KeyVersion): NullifierKey | undefined {
    return this.#keys(version)?.nullifierKey();
  }

  /**
   * The version whose nullifier key `nullifierPublicKey` names. A UTXO commits
   * to one nullifier key, so this selects the key that spends it.
   */
  versionOf(nullifierPublicKey: Bytes32): KeyVersion {
    const wanted = checkedBytes<Bytes32>(nullifierPublicKey, 32, "nullifier public key");
    for (const version of [KeyVersion.V2, KeyVersion.V1]) {
      const held = this.#keys(version)?.nullifierPublicKey();
      if (held !== undefined && equalBytes(held, wanted)) return version;
    }
    throw new KeypairError("KEYPAIR_UNKNOWN_NULLIFIER_KEY");
  }

  signingPublicKey(): ShieldedPublicKey {
    return this.#signing.publicKey();
  }

  curve(): SignatureType {
    return this.#signing.signatureType();
  }

  shieldedAddress(): ShieldedAddress {
    return this.#published().shieldedAddress();
  }

  ownerHash(): Bytes32 {
    return this.#published().ownerHash();
  }

  compressedAddress(): CompressedShieldedAddress {
    return this.#published().compressedAddress();
  }

  /**
   * The Solana signer for this identity, so one seed pays fees and owns the
   * private balance. Mirrors Rust's `to_solana_keypair`.
   *
   * Kit builds its own signers through WebCrypto and can only do so
   * asynchronously. This one signs with the same Ed25519 the shielded keys
   * already use, which keeps construction synchronous, and `signTransactions` still
   * returns a promise because Kit's interface demands one.
   *
   * The signing key supplies the Solana identity and authorizes transactions.
   */
  toSolanaSigner(): TransactionPartialSigner {
    if (!this.#signing.isEd25519()) {
      throw new KeypairError("KEYPAIR_NOT_ED25519");
    }
    const address = addressDecoder.decode(this.signingPublicKey().ed25519());
    const signing = this.#signing;
    return Object.freeze({
      address,
      signTransactions: (transactions) =>
        Promise.resolve(
          transactions.map((transaction) => {
            // Both sides are 64-byte brands over the same bytes, and Kit's
            // message bytes are a readonly view of a plain Uint8Array.
            const signature = signing.sign(
              new Uint8Array(transaction.messageBytes),
            ) as unknown as SignatureBytes;
            return Object.freeze({ [address]: signature });
          }),
        ),
    });
  }

  sign(message: Uint8Array): Bytes64 {
    return this.#signing.sign(message);
  }

  destroy(): void {
    this.#signing.destroy();
    this.#v1.destroy();
    this.#v2?.destroy();
  }

  /**
   * `undefined` only for V2 without V2 keys. A caller without types can pass no
   * version, which must not read as an absent key.
   */
  #keys(version: KeyVersion): ShieldedKeysV1 | ShieldedKeysV2 | undefined {
    switch (version) {
      case KeyVersion.V1:
        return this.v1();
      case KeyVersion.V2:
        return this.v2();
      default:
        throw new KeypairError("KEYPAIR_INVALID_KEY_VERSION");
    }
  }

  #published(): ShieldedKeysV1 | ShieldedKeysV2 {
    const keys = this.#keys(this.#version);
    if (keys === undefined) throw new KeypairError("KEYPAIR_NO_V2_KEYS");
    return keys;
  }
}

/** The seed lives only for the synchronous `use` callback. */
function withSeed<T>(
  signing: SigningKey,
  version: DerivationVersion,
  use: (seed: Uint8Array) => T,
): T {
  const seed = signing.versionedDerivationSeed(version);
  try {
    return use(seed);
  } finally {
    seed.fill(0);
  }
}

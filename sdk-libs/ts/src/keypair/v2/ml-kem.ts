import { gcm } from "@noble/ciphers/aes.js";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

import { concatBytes, equalBytes } from "../../interface/bytes.js";
import {
  type Bytes32,
  type Bytes48,
  type Bytes64,
  bytes48,
  checkedBytes,
  copyBytes,
} from "../bytes.js";
import {
  ENCRYPTED_PAIR_SECRET_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_512_CIPHERTEXT_LENGTH,
  ML_KEM_512_PUBLIC_KEY_LENGTH,
  ML_KEM_768_CIPHERTEXT_LENGTH,
  ML_KEM_768_PUBLIC_KEY_LENGTH,
} from "../constants.js";
import { KeypairError, liveSecret, wrapKeypairError } from "../error.js";
import { ViewingScheme, viewingSchemeFromTag } from "../viewing-scheme.js";
import { PairSecret } from "./confidential-aes.js";
import {
  INFO_ML_KEM_ENCAPSULATE,
  INFO_ML_KEM_PAIR_WRAP,
  labelledInfo,
  sha3Hkdf,
} from "./derivation.js";

const SEED_LENGTH = 64;
const APPLICATION_KEY_LENGTH = 32;
const GCM_KEY_LENGTH = 32;
const GCM_NONCE_LENGTH = 12;

interface MlKemParameters {
  readonly kem: typeof ml_kem768;
  /** With the scheme tag. */
  readonly publicKeyLength: number;
  readonly ciphertextLength: number;
}

function mlKemParameters(scheme: ViewingScheme): MlKemParameters {
  switch (scheme) {
    case ViewingScheme.MlKem512:
      return {
        kem: ml_kem512,
        publicKeyLength: ML_KEM_512_PUBLIC_KEY_LENGTH,
        ciphertextLength: ML_KEM_512_CIPHERTEXT_LENGTH,
      };
    case ViewingScheme.MlKem768:
      return {
        kem: ml_kem768,
        publicKeyLength: ML_KEM_768_PUBLIC_KEY_LENGTH,
        ciphertextLength: ML_KEM_768_CIPHERTEXT_LENGTH,
      };
    case ViewingScheme.MlKem1024:
      return {
        kem: ml_kem1024,
        publicKeyLength: ML_KEM_1024_PUBLIC_KEY_LENGTH,
        ciphertextLength: ML_KEM_1024_CIPHERTEXT_LENGTH,
      };
    default:
      throw new KeypairError("KEYPAIR_UNSUPPORTED_VIEWING_SCHEME", {
        expected: "ML-KEM",
        actual: scheme,
      });
  }
}

/**
 * Runs `use` with the AES-256-GCM cipher a pair secret is wrapped under. The
 * scheme binds the wrap to its parameter set, and the sender stops another
 * owner from publishing a copy as its own exchange.
 */
function withWrapCipher<T>(
  input: Readonly<{
    sharedSecret: Uint8Array;
    kemCiphertext: Uint8Array;
    scheme: ViewingScheme;
    sender: Bytes32;
    recipientOwnerTag: Bytes32;
  }>,
  use: (cipher: ReturnType<typeof gcm>) => T,
): T {
  const okm = sha3Hkdf(
    input.kemCiphertext,
    input.sharedSecret,
    labelledInfo(
      INFO_ML_KEM_PAIR_WRAP,
      Uint8Array.of(input.scheme),
      input.sender,
      input.recipientOwnerTag,
    ),
    GCM_KEY_LENGTH + GCM_NONCE_LENGTH,
  );
  try {
    return use(gcm(okm.subarray(0, GCM_KEY_LENGTH), okm.subarray(GCM_KEY_LENGTH)));
  } finally {
    okm.fill(0);
  }
}

function checkedContext(context: Uint8Array): Uint8Array {
  if (!(context instanceof Uint8Array)) {
    throw new KeypairError("KEYPAIR_INVALID_LENGTH", { name: "context", actual: -1 });
  }
  return copyBytes(context);
}

function applicationKey(
  sharedSecret: Uint8Array,
  kemCiphertext: Uint8Array,
  scheme: ViewingScheme,
  context: Uint8Array,
): Bytes32 {
  // HKDF returns exactly the requested APPLICATION_KEY_LENGTH bytes.
  return sha3Hkdf(
    kemCiphertext,
    sharedSecret,
    labelledInfo(INFO_ML_KEM_ENCAPSULATE, Uint8Array.of(scheme), context),
    APPLICATION_KEY_LENGTH,
  ) as Bytes32;
}

/** A symmetric key and the ciphertext that hands it to the holder of an ML-KEM key. */
export interface EncapsulatedKey {
  /** The raw ML-KEM ciphertext, without the scheme tag. */
  readonly kemCiphertext: Uint8Array;
  /** The caller wipes it. */
  readonly key: Bytes32;
}

/** A pair secret on its way to the holder of an ML-KEM key. */
export interface WrappedPairSecret {
  /** The raw ML-KEM ciphertext, without the scheme tag. */
  readonly kemCiphertext: Uint8Array;
  readonly encryptedPairSecret: Bytes48;
}

/** An ML-KEM viewing public key, encoded as `scheme tag || encapsulation key`. */
export class MlKemPublicKey {
  readonly #scheme: ViewingScheme;
  readonly #bytes: Uint8Array;

  private constructor(scheme: ViewingScheme, bytes: Uint8Array) {
    this.#scheme = scheme;
    this.#bytes = bytes;
  }

  static fromBytes(bytes: Uint8Array): MlKemPublicKey {
    const scheme = bytes instanceof Uint8Array ? viewingSchemeFromTag(bytes[0]) : undefined;
    if (scheme === undefined || scheme === ViewingScheme.X25519) {
      throw new KeypairError("KEYPAIR_INVALID_PUBLIC_KEY", { reason: "viewingScheme" });
    }
    const { kem, publicKeyLength } = mlKemParameters(scheme);
    if (bytes.length !== publicKeyLength) {
      throw new KeypairError("KEYPAIR_INVALID_PUBLIC_KEY", {
        name: "ML-KEM public key",
        expected: publicKeyLength,
        actual: bytes.length,
      });
    }
    const owned = copyBytes(bytes);
    try {
      // Noble runs the FIPS 203 encapsulation key check (every coefficient
      // below q) only when it encapsulates. The constant message and the
      // secret it yields protect nothing and are dropped.
      kem.encapsulate(owned.subarray(1), new Uint8Array(32));
    } catch (error) {
      throw new KeypairError("KEYPAIR_INVALID_PUBLIC_KEY", { reason: "encapsulationKey" }, error);
    }
    return new MlKemPublicKey(scheme, owned);
  }

  scheme(): ViewingScheme {
    return this.#scheme;
  }

  toBytes(): Uint8Array {
    return copyBytes(this.#bytes);
  }

  equals(other: MlKemPublicKey): boolean {
    return equalBytes(this.#bytes, other.#bytes);
  }

  /**
   * Establishes a symmetric key with the holder of this key for a use outside
   * the protocol. Encapsulation is randomized, so every call returns another
   * key.
   *
   * `context` separates one use from another and must be unambiguous: start it
   * with a label of the application and give every variable-length field a
   * length. No context yields a key the protocol uses. The key does not
   * authenticate the sender: anyone can encapsulate to a public key.
   */
  encapsulate(context: Uint8Array): EncapsulatedKey {
    const owned = checkedContext(context);
    let sharedSecret: Uint8Array | undefined;
    try {
      const encapsulated = mlKemParameters(this.#scheme).kem.encapsulate(this.#bytes.subarray(1));
      sharedSecret = encapsulated.sharedSecret;
      const kemCiphertext = encapsulated.cipherText;
      const key = applicationKey(sharedSecret, kemCiphertext, this.#scheme, owned);
      return Object.freeze({ kemCiphertext, key });
    } catch (error) {
      throw wrapKeypairError("KEYPAIR_ENCRYPTION_FAILED", error);
    } finally {
      sharedSecret?.fill(0);
    }
  }

  /**
   * Hands `pairSecret` to the holder of this key. `sender` is the Solana public
   * key of the owner that signs the exchange. Encapsulation is randomized, so
   * every call returns another wrap of the same secret.
   */
  wrapPairSecret(
    pairSecret: PairSecret,
    sender: Bytes32,
    recipientOwnerTag: Bytes32,
  ): WrappedPairSecret {
    const binding = {
      scheme: this.#scheme,
      sender: checkedBytes<Bytes32>(sender, 32, "sender"),
      recipientOwnerTag: checkedBytes<Bytes32>(recipientOwnerTag, 32, "recipient owner tag"),
    };
    const plaintext = pairSecret.secretBytes();
    let sharedSecret: Uint8Array | undefined;
    try {
      const encapsulated = mlKemParameters(this.#scheme).kem.encapsulate(this.#bytes.subarray(1));
      sharedSecret = encapsulated.sharedSecret;
      const kemCiphertext = encapsulated.cipherText;
      const encryptedPairSecret = withWrapCipher(
        { ...binding, sharedSecret, kemCiphertext },
        (cipher) => bytes48(cipher.encrypt(plaintext)),
      );
      return Object.freeze({ kemCiphertext, encryptedPairSecret });
    } catch (error) {
      throw wrapKeypairError("KEYPAIR_ENCRYPTION_FAILED", error);
    } finally {
      plaintext.fill(0);
      sharedSecret?.fill(0);
    }
  }
}

/** The ML-KEM viewing key of one scheme. */
export class MlKemKeypair {
  readonly #publicKey: MlKemPublicKey;
  #secret: Uint8Array | undefined;

  private constructor(publicKey: MlKemPublicKey, secret: Uint8Array) {
    this.#publicKey = publicKey;
    this.#secret = secret;
  }

  /**
   * FIPS 203 `ML-KEM.KeyGen_internal(d, z)` with `seed = d || z`. `seed` must
   * be 64 uniformly random bytes, independent of classical keys. Key generation
   * is expensive.
   */
  static fromSeed(scheme: ViewingScheme, seed: Bytes64): MlKemKeypair {
    const { kem } = mlKemParameters(scheme);
    const owned = checkedBytes<Bytes64>(seed, SEED_LENGTH, "ML-KEM seed");
    let secretKey: Uint8Array | undefined;
    try {
      const generated = kem.keygen(owned);
      secretKey = generated.secretKey;
      return new MlKemKeypair(
        MlKemPublicKey.fromBytes(concatBytes(Uint8Array.of(scheme), generated.publicKey)),
        secretKey,
      );
    } catch (cause) {
      secretKey?.fill(0);
      throw cause;
    } finally {
      owned.fill(0);
    }
  }

  scheme(): ViewingScheme {
    return this.#publicKey.scheme();
  }

  publicKey(): MlKemPublicKey {
    liveSecret(this.#secret);
    return this.#publicKey;
  }

  /**
   * Recipient side of {@link MlKemPublicKey.encapsulate}; the caller wipes the
   * key. A ciphertext made for another key, a modified one or another `context`
   * yields an unrelated key rather than an error, so the caller must
   * authenticate what it encrypts under the key.
   */
  decapsulate(kemCiphertext: Uint8Array, context: Uint8Array): Bytes32 {
    const owned = checkedContext(context);
    return this.#withSharedSecret(kemCiphertext, (sharedSecret, ciphertext) =>
      applicationKey(sharedSecret, ciphertext, this.scheme(), owned),
    );
  }

  /**
   * Recipient side of {@link MlKemPublicKey.wrapPairSecret}. ML-KEM answers a
   * ciphertext made for another key with an unrelated secret rather than an
   * error, so a wrong key, sender or owner tag fails the GCM tag.
   */
  unwrapPairSecret(
    kemCiphertext: Uint8Array,
    encryptedPairSecret: Bytes48,
    sender: Bytes32,
    recipientOwnerTag: Bytes32,
  ): PairSecret {
    return this.#withSharedSecret(kemCiphertext, (sharedSecret, ciphertext) => {
      const encrypted = checkedBytes<Bytes48>(
        encryptedPairSecret,
        ENCRYPTED_PAIR_SECRET_LENGTH,
        "encrypted pair secret",
      );
      const plaintext = withWrapCipher(
        {
          scheme: this.scheme(),
          sender: checkedBytes<Bytes32>(sender, 32, "sender"),
          recipientOwnerTag: checkedBytes<Bytes32>(recipientOwnerTag, 32, "recipient owner tag"),
          sharedSecret,
          kemCiphertext: ciphertext,
        },
        (cipher) => {
          try {
            return cipher.decrypt(encrypted);
          } catch {
            throw new KeypairError("KEYPAIR_AUTHENTICATION_FAILED");
          }
        },
      );
      try {
        return PairSecret.fromBytes(plaintext as Bytes32);
      } finally {
        plaintext.fill(0);
      }
    });
  }

  /** An independent copy of the key; destroying either leaves the other usable. */
  clone(): MlKemKeypair {
    return new MlKemKeypair(this.#publicKey, copyBytes(liveSecret(this.#secret)));
  }

  destroy(): void {
    this.#secret?.fill(0);
    this.#secret = undefined;
  }

  /** The shared secret lives only for the synchronous `use` callback. */
  #withSharedSecret<T>(
    kemCiphertext: Uint8Array,
    use: (sharedSecret: Uint8Array, ciphertext: Uint8Array) => T,
  ): T {
    const secret = liveSecret(this.#secret);
    const { kem, ciphertextLength } = mlKemParameters(this.scheme());
    if (!(kemCiphertext instanceof Uint8Array) || kemCiphertext.length !== ciphertextLength) {
      throw new KeypairError("KEYPAIR_INVALID_CIPHERTEXT", {
        name: "ML-KEM ciphertext",
        expected: ciphertextLength,
        actual: kemCiphertext instanceof Uint8Array ? kemCiphertext.length : -1,
      });
    }
    const ciphertext = copyBytes(kemCiphertext);
    const sharedSecret = kem.decapsulate(ciphertext, secret);
    try {
      return use(sharedSecret, ciphertext);
    } finally {
      sharedSecret.fill(0);
    }
  }
}

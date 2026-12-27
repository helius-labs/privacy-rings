import { X25519_PUBLIC_KEY_LENGTH } from "./constants.js";
import { KeypairError } from "./error.js";
import { MlKemPublicKey } from "./v2/ml-kem.js";
import { ViewingScheme } from "./viewing-scheme.js";
import { X25519PublicKey } from "./x25519.js";

/** The key senders encrypt to. Its first encoded byte is its `ViewingScheme` tag. */
export type ViewingPublicKey = X25519PublicKey | MlKemPublicKey;

/** Mirrors Rust `ViewingPubkey::from_bytes`. */
export function viewingPublicKeyFromBytes(bytes: Uint8Array): ViewingPublicKey {
  if (!(bytes instanceof Uint8Array) || bytes[0] !== ViewingScheme.X25519) {
    return MlKemPublicKey.fromBytes(bytes);
  }
  if (bytes.length !== X25519_PUBLIC_KEY_LENGTH) {
    throw new KeypairError("KEYPAIR_INVALID_PUBLIC_KEY", {
      name: "X25519 public key",
      expected: X25519_PUBLIC_KEY_LENGTH,
      actual: bytes.length,
    });
  }
  return X25519PublicKey.fromBytes(bytes);
}

/**
 * The key of the V1 encryption schemes. Throws
 * `KEYPAIR_UNSUPPORTED_VIEWING_SCHEME` for an ML-KEM key, which they cannot
 * encrypt to.
 */
export function asX25519(key: ViewingPublicKey): X25519PublicKey {
  if (key instanceof X25519PublicKey) return key;
  throw new KeypairError("KEYPAIR_UNSUPPORTED_VIEWING_SCHEME", {
    name: "viewing public key",
    expected: "X25519",
    actual: "ML-KEM",
  });
}

/** The key of the V2 key exchange. Throws for an X25519 key. */
export function asMlKem(key: ViewingPublicKey): MlKemPublicKey {
  if (key instanceof MlKemPublicKey) return key;
  throw new KeypairError("KEYPAIR_UNSUPPORTED_VIEWING_SCHEME", {
    name: "viewing public key",
    expected: "ML-KEM",
    actual: "X25519",
  });
}

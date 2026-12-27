import { KeypairError } from "./error.js";

/**
 * The scheme of a viewing key, and the one a keypair publishes. The value is
 * the tag that opens an encoded viewing key; for ML-KEM it is also the scheme
 * byte of a key exchange. Mirrors Rust `ViewingScheme`.
 */
export const ViewingScheme = Object.freeze({
  X25519: 4,
  /** Reserved: wallets do not select it and the registry rejects it. */
  MlKem512: 5,
  /** The ML-KEM scheme of a keypair's V2 keys until another is chosen. */
  MlKem768: 6,
  MlKem1024: 7,
} as const);
export type ViewingScheme = (typeof ViewingScheme)[keyof typeof ViewingScheme];

/** The key version whose address and owner a keypair presents. */
export const KeyVersion = Object.freeze({
  /** X25519 viewing key and the nullifier key from the `OffchainV0` seed. */
  V1: 1,
  /** ML-KEM viewing key and the nullifier key from the `OffchainV1` seed. */
  V2: 2,
} as const);
export type KeyVersion = (typeof KeyVersion)[keyof typeof KeyVersion];

/** The scheme an encoded viewing key opens with, `undefined` for an unknown tag. */
export function viewingSchemeFromTag(tag: number | undefined): ViewingScheme | undefined {
  switch (tag) {
    case ViewingScheme.X25519:
    case ViewingScheme.MlKem512:
    case ViewingScheme.MlKem768:
    case ViewingScheme.MlKem1024:
      return tag;
    default:
      return undefined;
  }
}

/** X25519 keys are V1 keys, ML-KEM keys V2 keys. */
export function viewingSchemeVersion(scheme: ViewingScheme): KeyVersion {
  switch (scheme) {
    case ViewingScheme.X25519:
      return KeyVersion.V1;
    case ViewingScheme.MlKem512:
    case ViewingScheme.MlKem768:
    case ViewingScheme.MlKem1024:
      return KeyVersion.V2;
    default:
      throw new KeypairError("KEYPAIR_UNSUPPORTED_VIEWING_SCHEME", { actual: scheme });
  }
}

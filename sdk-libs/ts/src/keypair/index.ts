export {
  SOLANA_OWNER_TAG,
  initializePoseidon,
  isPoseidonInitialized,
  solanaOwnerIdentity,
} from "../hasher/index.js";

export {
  bytes16,
  bytes31,
  bytes32,
  bytes33,
  bytes34,
  bytes48,
  bytes64,
  randomBlinding,
  randomSalt,
} from "./bytes.js";
export type { Bytes16, Bytes31, Bytes32, Bytes33, Bytes34, Bytes48, Bytes64 } from "./bytes.js";
export type { SignatureType, ViewTag } from "./public-key.js";
export type { Salt } from "./viewing-key.js";
export {
  KeypairError,
  KEYPAIR_ERROR_RUST_VARIANT,
  type KeypairErrorCode,
  type KeypairErrorDetails,
} from "./error.js";
// The Rust-public constants from `spr_keypair::constants` and the public
// half of the `spr_keypair::derivation` registry.
export {
  BLINDING_LENGTH,
  ENCRYPTED_PAIR_SECRET_LENGTH,
  ML_KEM_1024_CIPHERTEXT_LENGTH,
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_512_CIPHERTEXT_LENGTH,
  ML_KEM_512_PUBLIC_KEY_LENGTH,
  ML_KEM_768_CIPHERTEXT_LENGTH,
  ML_KEM_768_PUBLIC_KEY_LENGTH,
  PAIR_SECRET_LENGTH,
  SALT_LENGTH,
  SHIELDED_PUBLIC_KEY_LENGTH,
  TX_KEY_LENGTH,
  VIEW_ROOT_LENGTH,
  VIEW_TAG_LENGTH,
} from "./constants.js";
export {
  ED25519_DERIVATION_MSG,
  ED25519_SEED_LEN,
  DERIVATION_PAYLOAD_PREFIX,
  DerivationVersion,
  OFFCHAIN_MESSAGE_MAGIC,
  TSPP_APPLICATION_DOMAIN,
  derivationMessage,
  ed25519DerivationMessage,
  isDerivationInput,
} from "./derivation.js";
export { poseidon } from "./poseidon.js";
export { ownerHash, sha256Be, sha256Bytes, splitBigEndian128 } from "./hash.js";
export { mergePrivateTxBlinding, symmetricApply } from "./merge/index.js";
export { outputBlindingSeed, privateTxBlinding, transactOutputBlinding } from "./transact/index.js";
export { ShieldedPublicKey } from "./public-key.js";
export { SigningKey } from "./signing-key.js";
export { NullifierKey } from "./nullifier-key.js";
export { SharedViewTags, ViewingKey } from "./viewing-key.js";
export { CompressedShieldedAddress, ShieldedAddress, ShieldedKeypair } from "./shielded.js";
export { KeyVersion, ViewingScheme } from "./viewing-scheme.js";
export { asMlKem, asX25519, type ViewingPublicKey } from "./viewing-public-key.js";
export type { ShieldedKeysV1 } from "./v1/keys.js";
export { PairSecret, TxKey } from "./v2/confidential-aes.js";
export {
  DEFAULT_ML_KEM_SCHEME,
  expandRolesV2,
  type ExpandedRolesV2,
  type ShieldedKeysV2,
} from "./v2/keys.js";
export {
  MlKemKeypair,
  MlKemPublicKey,
  type EncapsulatedKey,
  type WrappedPairSecret,
} from "./v2/ml-kem.js";
export { ViewRoot } from "./v2/view-root.js";

/** Mirrors Rust's `Signature` alias: 64 raw bytes. */
export type Signature = import("./bytes.js").Bytes64;
export type { ErrorEnvelope } from "../errors/internal.js";

export { X25519PublicKey, X25519Keypair } from "./x25519.js";

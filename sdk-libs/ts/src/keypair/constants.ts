export const BLINDING_LENGTH = 31;
export const SALT_LENGTH = 16;
/** Rust `X25519_PUBKEY_LEN`, the tagged viewing key on the wire. */
export const X25519_PUBLIC_KEY_LENGTH = 33;
export const SHIELDED_PUBLIC_KEY_LENGTH = 34;
/** Rust `SIGNATURE_TYPE_PDA`. */
export const SIGNATURE_TYPE_PDA = 2;
export const VIEW_TAG_LENGTH = 32;
/** An encoded `MlKemPublicKey`: the scheme tag and the encapsulation key. */
export const ML_KEM_512_PUBLIC_KEY_LENGTH = 1 + 800;
export const ML_KEM_768_PUBLIC_KEY_LENGTH = 1 + 1184;
export const ML_KEM_1024_PUBLIC_KEY_LENGTH = 1 + 1568;
export const ML_KEM_512_CIPHERTEXT_LENGTH = 768;
export const ML_KEM_768_CIPHERTEXT_LENGTH = 1088;
export const ML_KEM_1024_CIPHERTEXT_LENGTH = 1568;
export const PAIR_SECRET_LENGTH = 32;
export const VIEW_ROOT_LENGTH = 64;
/** A pair secret under AES-256-GCM: 32-byte ciphertext and 16-byte tag. */
export const ENCRYPTED_PAIR_SECRET_LENGTH = PAIR_SECRET_LENGTH + 16;
export const TX_KEY_LENGTH = 32;

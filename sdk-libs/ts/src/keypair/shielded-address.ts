import { getAddressDecoder, type Address } from "@solana/kit";

import { hashBytes } from "../hasher/index.js";
import { concatBytes } from "../interface/bytes.js";
import { type Bytes32, bytes32, bytes34, checkedBytes, copyBytes } from "./bytes.js";
import { ML_KEM_1024_PUBLIC_KEY_LENGTH, SHIELDED_PUBLIC_KEY_LENGTH } from "./constants.js";
import { KeypairError } from "./error.js";
import { ownerHash } from "./hash.js";
import { poseidon } from "./poseidon.js";
import { ShieldedPublicKey, type ViewTag } from "./public-key.js";
import { MlKemPublicKey } from "./v2/ml-kem.js";
import {
  asX25519,
  type ViewingPublicKey,
  viewingPublicKeyFromBytes,
} from "./viewing-public-key.js";
import { X25519PublicKey } from "./x25519.js";

const addressDecoder = getAddressDecoder();

const NULLIFIER_LENGTH = 32;
const VIEWING_OFFSET = SHIELDED_PUBLIC_KEY_LENGTH + NULLIFIER_LENGTH;
/** The length of an address with the largest viewing key. Bounds decoding of untrusted input. */
const MAX_SHIELDED_ADDRESS_LENGTH = VIEWING_OFFSET + ML_KEM_1024_PUBLIC_KEY_LENGTH;

// An `MlKemPublicKey` is immutable and was checked when it was built.
function checkedViewingPublicKey(key: ViewingPublicKey): ViewingPublicKey {
  return key instanceof MlKemPublicKey ? key : X25519PublicKey.fromBytes(key.toBytes());
}

/**
 * A signing key, a nullifier public key and a viewing key. The nullifier key
 * belongs to the version of the viewing key: V1 with X25519, V2 with ML-KEM.
 */
export class ShieldedAddress {
  readonly signingPublicKey: ShieldedPublicKey;
  readonly viewingPublicKey: ViewingPublicKey;

  readonly #nullifierPublicKey: Bytes32;

  private constructor(
    signingPublicKey: ShieldedPublicKey,
    nullifierPublicKey: Bytes32,
    viewingPublicKey: ViewingPublicKey,
  ) {
    this.signingPublicKey = signingPublicKey;
    this.#nullifierPublicKey = nullifierPublicKey;
    this.viewingPublicKey = viewingPublicKey;
    Object.freeze(this);
  }

  static fromPublicKeys(
    signingPublicKey: ShieldedPublicKey,
    nullifierPublicKey: Bytes32,
    viewingPublicKey: ViewingPublicKey,
  ): ShieldedAddress {
    return new ShieldedAddress(
      ShieldedPublicKey.fromBytes(signingPublicKey.toBytes()),
      checkedBytes<Bytes32>(nullifierPublicKey, 32, "nullifier public key"),
      checkedViewingPublicKey(viewingPublicKey),
    );
  }

  /** Mirrors Rust `ShieldedAddress::for_pda`. */
  static forPda(
    keys: Readonly<{
      pda: Bytes32 | Address;
      nullifierPublicKey: Bytes32;
      viewingPublicKey: ViewingPublicKey;
    }>,
  ): ShieldedAddress {
    return ShieldedAddress.fromPublicKeys(
      ShieldedPublicKey.fromPda(keys.pda),
      keys.nullifierPublicKey,
      keys.viewingPublicKey,
    );
  }

  get nullifierPublicKey(): Bytes32 {
    return copyBytes(this.#nullifierPublicKey) as Bytes32;
  }

  ownerHash(): Bytes32 {
    return ownerHash(
      this.signingPublicKey.ownerProofInputHash(),
      this.#nullifierPublicKey,
    ) as Bytes32;
  }

  solanaAddress(): Address {
    const key = this.signingPublicKey;
    const bytes = key.signatureType() === "pda" ? key.pda() : key.ed25519();
    return addressDecoder.decode(bytes);
  }

  confidentialViewTag(): ViewTag {
    return this.signingPublicKey.confidentialViewTag();
  }

  /**
   * `signing || nullifier || viewing`: 99 bytes with an X25519 viewing key, 867,
   * 1251 or 1635 with an ML-KEM-512, 768 or 1024 one.
   */
  toBytes(): Uint8Array {
    return concatBytes(
      this.signingPublicKey.toBytes(),
      this.#nullifierPublicKey,
      this.viewingPublicKey.toBytes(),
    );
  }

  /** Mirrors Rust `from_bytes`. The viewing key's tag fixes the length. */
  static fromBytes(bytes: Uint8Array): ShieldedAddress {
    if (
      !(bytes instanceof Uint8Array) ||
      bytes.length < VIEWING_OFFSET ||
      bytes.length > MAX_SHIELDED_ADDRESS_LENGTH
    ) {
      throw new KeypairError("KEYPAIR_INVALID_SHIELDED_ADDRESS", {
        minimum: VIEWING_OFFSET,
        maximum: MAX_SHIELDED_ADDRESS_LENGTH,
        actual: bytes instanceof Uint8Array ? bytes.length : -1,
      });
    }
    const owned = copyBytes(bytes);
    return new ShieldedAddress(
      ShieldedPublicKey.fromBytes(bytes34(owned.subarray(0, SHIELDED_PUBLIC_KEY_LENGTH))),
      bytes32(owned.subarray(SHIELDED_PUBLIC_KEY_LENGTH, VIEWING_OFFSET)),
      viewingPublicKeyFromBytes(owned.subarray(VIEWING_OFFSET)),
    );
  }
}

/**
 * Mirrors Rust's `CompressedShieldedAddress`: the owner hash plus the viewing
 * key, with the same Poseidon compression the circuit applies. `bytes` is the
 * 65-byte wire form (`owner_hash || viewing_pk`), which only an X25519 key has.
 */
export class CompressedShieldedAddress {
  readonly ownerHash: Bytes32;
  readonly viewingPublicKey: ViewingPublicKey;

  private constructor(ownerHash: Bytes32, viewingPublicKey: ViewingPublicKey) {
    this.ownerHash = ownerHash;
    this.viewingPublicKey = viewingPublicKey;
    Object.freeze(this);
  }

  static fromParts(
    ownerHash: Bytes32,
    viewingPublicKey: ViewingPublicKey,
  ): CompressedShieldedAddress {
    return new CompressedShieldedAddress(
      checkedBytes<Bytes32>(ownerHash, 32, "owner hash"),
      checkedViewingPublicKey(viewingPublicKey),
    );
  }

  static fromAddress(address: ShieldedAddress): CompressedShieldedAddress {
    return CompressedShieldedAddress.fromParts(address.ownerHash(), address.viewingPublicKey);
  }

  get bytes(): Uint8Array {
    return concatBytes(this.ownerHash, asX25519(this.viewingPublicKey).toBytes());
  }

  /**
   * The program verifier and the circuits recompute this from a 33-byte X25519
   * key only, so an ML-KEM address is refused.
   */
  hash(): Bytes32 {
    if (!(this.viewingPublicKey instanceof X25519PublicKey)) {
      throw new KeypairError("KEYPAIR_ML_KEM_ADDRESS_HASH_UNSPECIFIED");
    }
    return poseidon([this.ownerHash, hashBytes(this.viewingPublicKey.toBytes())]) as Bytes32;
  }
}

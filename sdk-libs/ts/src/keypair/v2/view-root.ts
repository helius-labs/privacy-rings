import { type Bytes32, type Bytes64, checkedBytes, copyBytes } from "../bytes.js";
import { PAIR_SECRET_LENGTH, VIEW_ROOT_LENGTH } from "../constants.js";
import { checkedDerivationSeed } from "../derivation.js";
import { liveSecret } from "../error.js";
import type { ViewingScheme } from "../viewing-scheme.js";
import { PairSecret } from "./confidential-aes.js";
import {
  DST_ML_KEM_VIEW_ROOT_V2,
  INFO_ML_KEM_PAIR_SEND,
  INFO_ML_KEM_SEED,
  labelledInfo,
  sha3ExpandPrk,
  sha3Extract,
} from "./derivation.js";
import { MlKemKeypair } from "./ml-kem.js";

const ML_KEM_SEED_LENGTH = 64;

/**
 * The 64-byte root of the post-quantum viewing secrets: the ML-KEM keys and the
 * pair secrets its holder sends under.
 */
export class ViewRoot {
  #root: Uint8Array | undefined;

  private constructor(root: Uint8Array) {
    this.#root = root;
  }

  /** `derivationSeed` is the signature over the `OffchainV1` derivation message. */
  static fromDerivationSeed(derivationSeed: Uint8Array): ViewRoot {
    const seed = checkedDerivationSeed<Bytes64>(derivationSeed, "ed25519");
    try {
      return new ViewRoot(sha3Extract(DST_ML_KEM_VIEW_ROOT_V2, seed));
    } finally {
      seed.fill(0);
    }
  }

  /** Rebuilds a root from {@link ViewRoot.secretBytes}. */
  static fromBytes(root: Bytes64): ViewRoot {
    return new ViewRoot(checkedBytes<Bytes64>(root, VIEW_ROOT_LENGTH, "view root"));
  }

  /**
   * A copy of the root; the caller wipes it. Whoever holds it can open every
   * output sent to the root's ML-KEM keys and every output sent under its pair
   * secrets.
   */
  secretBytes(): Bytes64 {
    return checkedBytes<Bytes64>(liveSecret(this.#root), VIEW_ROOT_LENGTH, "view root");
  }

  /**
   * Generates the ML-KEM key of `scheme`. One seed serves every ML-KEM scheme;
   * X25519 is refused.
   */
  mlKemKeypair(scheme: ViewingScheme): MlKemKeypair {
    const seed = sha3ExpandPrk(
      liveSecret(this.#root),
      labelledInfo(INFO_ML_KEM_SEED),
      ML_KEM_SEED_LENGTH,
    );
    try {
      return MlKemKeypair.fromSeed(scheme, seed as Bytes64);
    } finally {
      seed.fill(0);
    }
  }

  /**
   * The secret the holder encrypts outputs to `recipientOwnerTag` under. The
   * holder's own outputs use its own owner tag and need no key exchange.
   */
  pairSecret(recipientOwnerTag: Bytes32): PairSecret {
    const secret = sha3ExpandPrk(
      liveSecret(this.#root),
      labelledInfo(
        INFO_ML_KEM_PAIR_SEND,
        checkedBytes<Bytes32>(recipientOwnerTag, 32, "recipient owner tag"),
      ),
      PAIR_SECRET_LENGTH,
    );
    try {
      return PairSecret.fromBytes(secret as Bytes32);
    } finally {
      secret.fill(0);
    }
  }

  /** An independent copy of the root; destroying either leaves the other usable. */
  clone(): ViewRoot {
    return new ViewRoot(copyBytes(liveSecret(this.#root)));
  }

  destroy(): void {
    this.#root?.fill(0);
    this.#root = undefined;
  }
}

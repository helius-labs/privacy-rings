import { describe, expect, it, vi } from "vitest";

import * as keypairBytes from "../src/keypair/bytes.js";
import * as derivation from "../src/keypair/derivation.js";
import {
  DerivationVersion,
  KeyVersion,
  KeypairError,
  MlKemKeypair,
  MlKemPublicKey,
  NullifierKey,
  PairSecret,
  ShieldedAddress,
  ShieldedKeypair,
  SigningKey,
  TxKey,
  ViewRoot,
  ViewingKey,
  ViewingScheme,
  asMlKem,
  asX25519,
  expandRolesV2,
  type Bytes16,
  type Bytes31,
  type Bytes32,
  type Bytes48,
  type Bytes64,
  type KeypairErrorCode,
} from "../src/keypair/index.js";
import * as v2Derivation from "../src/keypair/v2/derivation.js";

const ML_KEM_SCHEMES = [
  ViewingScheme.MlKem512,
  ViewingScheme.MlKem768,
  ViewingScheme.MlKem1024,
] as const;
const ADDRESS_LENGTHS = [
  [ViewingScheme.X25519, 99],
  [ViewingScheme.MlKem512, 867],
  [ViewingScheme.MlKem768, 1251],
  [ViewingScheme.MlKem1024, 1635],
] as const;
const VIEWING_OFFSET = 66;

const filled = (byte: number) => new Uint8Array(32).fill(byte) as Bytes32;
const seed64 = (byte: number) => new Uint8Array(64).fill(byte) as Bytes64;
const salt = (byte: number) => new Uint8Array(16).fill(byte) as Bytes16;
const signing = () => SigningKey.fromEd25519Bytes(filled(9));

function expectCode(run: () => unknown, code: KeypairErrorCode): void {
  let thrown: unknown;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(KeypairError);
  expect(thrown).toMatchObject({ code });
}

function flipped<T extends Uint8Array>(value: T, index: number): T {
  const copy = value.slice() as T;
  copy[index] = (copy[index] ?? 0) ^ 1;
  return copy;
}

describe("ML-KEM keys", () => {
  it.each([
    [ViewingScheme.MlKem512, 800],
    [ViewingScheme.MlKem768, 1184],
    [ViewingScheme.MlKem1024, 1568],
  ] as const)("imports the encoding of scheme %i and rejects malformed bytes", (tag, length) => {
    const publicKey = MlKemKeypair.fromSeed(tag, seed64(7)).publicKey();
    const encoded = publicKey.toBytes();
    expect(encoded.length).toBe(1 + length);
    expect(encoded[0]).toBe(tag);
    expect(MlKemPublicKey.fromBytes(encoded).equals(publicKey)).toBe(true);
    const key = encoded.subarray(1);
    const withTag = (first: number, rest: Uint8Array) => Uint8Array.of(first, ...rest);
    for (const malformed of [
      new Uint8Array(),
      Uint8Array.of(tag),
      withTag(tag, key.subarray(1)),
      withTag(tag, Uint8Array.of(...key, 0)),
      withTag(tag, new Uint8Array(length).fill(255)),
      withTag(tag === 7 ? 6 : tag + 1, key),
      withTag(2, key),
      withTag(ViewingScheme.X25519, key),
    ]) {
      expectCode(() => MlKemPublicKey.fromBytes(malformed), "KEYPAIR_INVALID_PUBLIC_KEY");
    }
  });

  it("copies the bytes in and out", () => {
    const seed = seed64(7);
    const keypair = MlKemKeypair.fromSeed(ViewingScheme.MlKem512, seed);
    expect(seed).toEqual(seed64(7));
    const encoded = keypair.publicKey().toBytes();
    const imported = MlKemPublicKey.fromBytes(encoded);
    encoded.fill(0);
    imported.toBytes().fill(0);
    expect(imported.equals(keypair.publicKey())).toBe(true);
  });

  it("refuses X25519", () => {
    expectCode(
      () => MlKemKeypair.fromSeed(ViewingScheme.X25519, seed64(7)),
      "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME",
    );
    expectCode(
      () => ViewRoot.fromDerivationSeed(seed64(7)).mlKemKeypair(ViewingScheme.X25519),
      "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME",
    );
  });
});

describe("view root bytes", () => {
  it("rebuilds the same root and copies the bytes in and out", () => {
    const root = ViewRoot.fromDerivationSeed(seed64(7));
    const exported = root.secretBytes();
    const rebuilt = ViewRoot.fromBytes(exported);
    exported.fill(0);
    rebuilt.secretBytes().fill(0);
    expect(rebuilt.secretBytes()).toEqual(root.secretBytes());
    expect(rebuilt.pairSecret(filled(2)).secretBytes()).toEqual(
      root.pairSecret(filled(2)).secretBytes(),
    );
    expect(
      rebuilt
        .mlKemKeypair(ViewingScheme.MlKem1024)
        .publicKey()
        .equals(root.mlKemKeypair(ViewingScheme.MlKem1024).publicKey()),
    ).toBe(true);
  });

  it("refuses another length", () => {
    for (const length of [0, 32, 63, 65]) {
      expectCode(
        () => Reflect.apply(ViewRoot.fromBytes, ViewRoot, [new Uint8Array(length)]),
        "KEYPAIR_INVALID_LENGTH",
      );
    }
  });
});

describe("pair secret wrap", () => {
  const sender = filled(1);
  const ownerTag = filled(2);
  const secret = filled(5);

  it.each(ML_KEM_SCHEMES)("round-trips and authenticates its context under scheme %i", (tag) => {
    const recipient = MlKemKeypair.fromSeed(tag, seed64(7));
    const pair = PairSecret.fromBytes(secret);
    const wrapped = recipient.publicKey().wrapPairSecret(pair, sender, ownerTag);
    const again = recipient.publicKey().wrapPairSecret(pair, sender, ownerTag);
    expect(again.kemCiphertext).not.toEqual(wrapped.kemCiphertext);

    const { kemCiphertext, encryptedPairSecret } = wrapped;
    const open = (
      key: MlKemKeypair = recipient,
      kem: Uint8Array = kemCiphertext,
      encrypted: Bytes48 = encryptedPairSecret,
      from: Bytes32 = sender,
      to: Bytes32 = ownerTag,
    ) => key.unwrapPairSecret(kem, encrypted, from, to);
    expect(open().secretBytes()).toEqual(secret);

    const failed = "KEYPAIR_AUTHENTICATION_FAILED";
    expectCode(() => open(MlKemKeypair.fromSeed(tag, seed64(8))), failed);
    expectCode(() => open(recipient, kemCiphertext, encryptedPairSecret, filled(3)), failed);
    expectCode(
      () => open(recipient, kemCiphertext, encryptedPairSecret, sender, filled(3)),
      failed,
    );
    expectCode(() => open(recipient, flipped(kemCiphertext, 0)), failed);
    expectCode(() => open(recipient, kemCiphertext, flipped(encryptedPairSecret, 0)), failed);
    expectCode(() => open(recipient, kemCiphertext, flipped(encryptedPairSecret, 47)), failed);

    for (const other of ML_KEM_SCHEMES) {
      if (other === tag) continue;
      const foreign = MlKemKeypair.fromSeed(other, seed64(7));
      expectCode(() => open(foreign), "KEYPAIR_INVALID_CIPHERTEXT");
    }
  });

  it("keeps secrets out of a failed unwrap", () => {
    const recipient = MlKemKeypair.fromSeed(ViewingScheme.MlKem768, seed64(7));
    const wrapped = recipient
      .publicKey()
      .wrapPairSecret(PairSecret.fromBytes(secret), sender, ownerTag);
    let thrown: unknown;
    try {
      recipient.unwrapPairSecret(
        wrapped.kemCiphertext,
        wrapped.encryptedPairSecret,
        filled(3),
        ownerTag,
      );
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(KeypairError);
    const { details, cause } = thrown as KeypairError;
    expect(details).toBeUndefined();
    expect(cause).toBeUndefined();
  });
});

describe("application keys", () => {
  const context = new TextEncoder().encode("app/v1");

  it.each(ML_KEM_SCHEMES)("separates context, recipient and ciphertext under scheme %i", (tag) => {
    const recipient = MlKemKeypair.fromSeed(tag, seed64(7));
    const { kemCiphertext, key } = recipient.publicKey().encapsulate(context);
    expect(key).toHaveLength(32);
    expect(recipient.decapsulate(kemCiphertext, context)).toEqual(key);
    for (const unrelated of [
      recipient.decapsulate(kemCiphertext, new TextEncoder().encode("app/v2")),
      recipient.decapsulate(kemCiphertext, new Uint8Array()),
      recipient.decapsulate(flipped(kemCiphertext, 0), context),
      MlKemKeypair.fromSeed(tag, seed64(8)).decapsulate(kemCiphertext, context),
      recipient.publicKey().encapsulate(context).key,
    ]) {
      expect(unrelated).not.toEqual(key);
    }
    for (const other of ML_KEM_SCHEMES) {
      if (other === tag) continue;
      expectCode(
        () => MlKemKeypair.fromSeed(other, seed64(7)).decapsulate(kemCiphertext, context),
        "KEYPAIR_INVALID_CIPHERTEXT",
      );
    }
  });

  it("derives the key and wipes the shared secret it came from", () => {
    const recipient = MlKemKeypair.fromSeed(ViewingScheme.MlKem768, seed64(7));
    const derive = vi.spyOn(v2Derivation, "sha3Hkdf");
    try {
      const { kemCiphertext } = recipient.publicKey().encapsulate(context);
      recipient.decapsulate(kemCiphertext, context);
      const sharedSecrets = derive.mock.calls.map(([, sharedSecret]) => sharedSecret);
      expect(sharedSecrets).toEqual([new Uint8Array(32), new Uint8Array(32)]);
    } finally {
      derive.mockRestore();
    }
  });

  it("refuses a missing context and a destroyed key", () => {
    const recipient = MlKemKeypair.fromSeed(ViewingScheme.MlKem768, seed64(7));
    const publicKey = recipient.publicKey();
    const { kemCiphertext } = publicKey.encapsulate(context);
    expectCode(() => Reflect.apply(publicKey.encapsulate, publicKey, []), "KEYPAIR_INVALID_LENGTH");
    expectCode(
      () => Reflect.apply(recipient.decapsulate, recipient, [kemCiphertext]),
      "KEYPAIR_INVALID_LENGTH",
    );
    recipient.destroy();
    expectCode(() => recipient.decapsulate(kemCiphertext, context), "KEYPAIR_INVALID_SECRET_KEY");
  });
});

describe("transaction keys", () => {
  const plaintext = new TextEncoder().encode("confidential output plaintext");
  const pair = PairSecret.fromBytes(filled(1));
  const key = pair.txKey(filled(2), filled(3));

  it("separates transactions, owners and pair secrets", () => {
    for (const other of [
      pair.txKey(filled(9), filled(3)),
      pair.txKey(filled(2), filled(9)),
      PairSecret.fromBytes(filled(9)).txKey(filled(2), filled(3)),
    ]) {
      expect(other.secretBytes()).not.toEqual(key.secretBytes());
    }
  });

  it("separates slots by salt and index", () => {
    const ciphertext = key.encryptSlot(plaintext, salt(4), 5);
    expect(key.decryptSlot(ciphertext, salt(4), 5)).toEqual(plaintext);
    expect(key.decryptSlot(ciphertext, salt(9), 5)).not.toEqual(plaintext);
    expect(key.decryptSlot(ciphertext, salt(4), 6)).not.toEqual(plaintext);
  });

  it("separates the UTXO key mask by salt and slot and from the slot keystream", () => {
    // Wrapping the zero key yields the mask, and encrypting zeros the keystream.
    const zero = TxKey.fromBytes(filled(0));
    const streams = [
      key.wrapUtxoKey(zero, salt(4), 5),
      key.wrapUtxoKey(zero, salt(9), 5),
      key.wrapUtxoKey(zero, salt(4), 6),
      key.encryptSlot(filled(0), salt(4), 5),
    ].map((stream) => stream.join());
    expect(new Set(streams).size).toBe(4);
  });

  it("refuses a slot index outside u32", () => {
    for (const slot of [-1, 1.5, 2 ** 32]) {
      expectCode(() => key.encryptSlot(plaintext, salt(4), slot), "KEYPAIR_INVALID_LENGTH");
      expectCode(() => key.wrapUtxoKey(key, salt(4), slot), "KEYPAIR_INVALID_LENGTH");
    }
  });
});

describe("shielded address encoding", () => {
  const keypair = ShieldedKeypair.fromKeypair(signing());

  it.each(ADDRESS_LENGTHS)("round-trips scheme %i in %i bytes", (tag, length) => {
    const address = keypair.withScheme(tag).shieldedAddress();
    const encoded = address.toBytes();
    expect(encoded.length).toBe(length);
    expect(encoded[VIEWING_OFFSET]).toBe(tag);
    const decoded = ShieldedAddress.fromBytes(encoded);
    expect(decoded.toBytes()).toEqual(encoded);
    expect(decoded.viewingPublicKey.scheme()).toBe(tag);
    expect(decoded.ownerHash()).toEqual(address.ownerHash());

    expectCode(
      () => ShieldedAddress.fromBytes(encoded.subarray(0, length - 1)),
      "KEYPAIR_INVALID_PUBLIC_KEY",
    );
    // The largest address with a byte appended is over the bound of every scheme.
    expectCode(
      () => ShieldedAddress.fromBytes(Uint8Array.of(...encoded, 0)),
      tag === ViewingScheme.MlKem1024
        ? "KEYPAIR_INVALID_SHIELDED_ADDRESS"
        : "KEYPAIR_INVALID_PUBLIC_KEY",
    );
    for (const [other] of [...ADDRESS_LENGTHS, [0], [2], [8]] as const) {
      if (other === tag) continue;
      const wrong = encoded.slice();
      wrong[VIEWING_OFFSET] = other;
      expectCode(() => ShieldedAddress.fromBytes(wrong), "KEYPAIR_INVALID_PUBLIC_KEY");
    }
  });

  it("refuses oversized and undersized input before copying it", () => {
    for (const length of [0, 65, 1636, 1 << 20]) {
      const input = new Uint8Array(length);
      const slice = vi.spyOn(input, "slice");
      const construct = vi.fn();
      vi.stubGlobal(
        "Uint8Array",
        new Proxy(Uint8Array, {
          construct(target, args: unknown[], newTarget: typeof Uint8Array) {
            construct();
            return Reflect.construct(target, args, newTarget);
          },
        }),
      );
      try {
        expectCode(() => ShieldedAddress.fromBytes(input), "KEYPAIR_INVALID_SHIELDED_ADDRESS");
        expect(slice).not.toHaveBeenCalled();
        expect(construct).not.toHaveBeenCalled();
      } finally {
        vi.unstubAllGlobals();
      }
    }
  });

  it("narrows the viewing key to its scheme", () => {
    const mlKem = keypair.shieldedAddress().viewingPublicKey;
    const x25519 = keypair.v1().shieldedAddress().viewingPublicKey;
    expect(asMlKem(mlKem)).toBe(mlKem);
    expect(asX25519(x25519)).toBe(x25519);
    expectCode(() => asX25519(mlKem), "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME");
    expectCode(() => asMlKem(x25519), "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME");
  });

  it("refuses to compress an ML-KEM address", () => {
    const compressed = keypair.compressedAddress();
    expect(compressed.ownerHash).toEqual(keypair.ownerHash());
    expectCode(() => compressed.hash(), "KEYPAIR_ML_KEM_ADDRESS_HASH_UNSPECIFIED");
    expectCode(() => compressed.bytes, "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME");
    expect(keypair.v1().compressedAddress().hash()).toHaveLength(32);
    expect(keypair.v1().compressedAddress().bytes).toHaveLength(65);
  });
});

describe("ShieldedKeypair versions", () => {
  it("publishes ML-KEM-768 by default and derives each version from its own seed", () => {
    const key = signing();
    const keypair = ShieldedKeypair.fromKeypair(key);
    const v2 = keypair.v2();
    if (v2 === undefined) throw new Error("expected V2 keys");
    const { nullifierKey, viewRoot } = expandRolesV2(
      key.versionedDerivationSeed(DerivationVersion.OffchainV1),
    );
    expect(keypair.version()).toBe(KeyVersion.V2);
    expect(keypair.scheme()).toBe(ViewingScheme.MlKem768);
    expect(v2.nullifierPublicKey()).toEqual(nullifierKey.publicKey());
    expect(v2.nullifierPublicKey()).not.toEqual(keypair.v1().nullifierPublicKey());
    expect(v2.viewRoot().pairSecret(filled(2)).secretBytes()).toEqual(
      viewRoot.pairSecret(filled(2)).secretBytes(),
    );
    expect(keypair.shieldedAddress().toBytes()).toEqual(
      ShieldedAddress.fromPublicKeys(
        keypair.signingPublicKey(),
        nullifierKey.publicKey(),
        viewRoot.mlKemKeypair(ViewingScheme.MlKem768).publicKey(),
      ).toBytes(),
    );
    expect(keypair.ownerHash()).not.toEqual(keypair.v1().ownerHash());
    expect(keypair.shieldedAddress().ownerHash()).toEqual(keypair.ownerHash());
    expect(v2.nullifier(filled(1), filled(2))).toEqual(
      nullifierKey.nullifier(filled(1), filled(2)),
    );
  });

  it("refuses a missing or unknown version instead of reporting no key", () => {
    const keypair = ShieldedKeypair.fromKeypair(signing());
    for (const args of [[], [0], [3], ["V1"]]) {
      expectCode(
        () => Reflect.apply(keypair.nullifierKey, keypair, args),
        "KEYPAIR_INVALID_KEY_VERSION",
      );
    }
  });

  it("lends out its keys without their lifecycle", () => {
    const keypair = ShieldedKeypair.fromKeypair(signing());
    for (const view of [keypair.v1(), keypair.v2()]) {
      for (const method of ["destroy", "clone", "withScheme"]) {
        expect(view).not.toHaveProperty(method);
      }
    }
    keypair.v1().nullifierKey().destroy();
    keypair.v1().viewingKey().destroy();
    keypair.v2()?.nullifierKey().destroy();
    keypair.v2()?.viewRoot().destroy();
    keypair.v2()?.mlKemKeypair().destroy();
    expect(keypair.v1().shieldedAddress().toBytes()).toHaveLength(99);
    expect(keypair.withScheme(ViewingScheme.MlKem1024).shieldedAddress().toBytes()).toHaveLength(
      1635,
    );
  });

  it("generates V2 and V1 keypairs", () => {
    expect(ShieldedKeypair.generate().version()).toBe(KeyVersion.V2);
    expect(ShieldedKeypair.generateV1().version()).toBe(KeyVersion.V1);
  });

  it("publishes the V1 identity from the V1 constructor and keeps the same V2 keys", () => {
    const latest = ShieldedKeypair.fromKeypair(signing());
    const legacy = ShieldedKeypair.fromKeypairV1(signing());
    expect(legacy.version()).toBe(KeyVersion.V1);
    expect(legacy.scheme()).toBe(ViewingScheme.X25519);
    expect(legacy.shieldedAddress().toBytes()).toEqual(latest.v1().shieldedAddress().toBytes());
    expect(legacy.ownerHash()).toEqual(latest.v1().ownerHash());
    expect(legacy.v2()?.shieldedAddress().toBytes()).toEqual(latest.shieldedAddress().toBytes());
    expect(legacy.v2()?.mlKemKeypair().publicKey().toBytes()).toEqual(
      latest.shieldedAddress().viewingPublicKey.toBytes(),
    );
  });

  it("selects the version of a nullifier key whatever the keypair publishes", () => {
    const keypair = ShieldedKeypair.fromKeypairV1(signing());
    const shared = ShieldedKeypair.withV1ViewingKey(signing(), ViewingKey.generate());
    const v1 = keypair.v1().nullifierPublicKey();
    const v2 = keypair.v2()?.nullifierPublicKey() ?? filled(0);
    const foreign = NullifierKey.fromSecret(new Uint8Array(31).fill(8) as Bytes31).publicKey();
    expect(keypair.nullifierKey(KeyVersion.V1)?.publicKey()).toEqual(v1);
    expect(keypair.nullifierKey(KeyVersion.V2)?.publicKey()).toEqual(v2);
    expect(keypair.versionOf(v1)).toBe(KeyVersion.V1);
    expect(keypair.versionOf(v2)).toBe(KeyVersion.V2);
    expect(shared.versionOf(v1)).toBe(KeyVersion.V1);
    expectCode(() => keypair.versionOf(foreign), "KEYPAIR_UNKNOWN_NULLIFIER_KEY");
    expectCode(() => shared.versionOf(v2), "KEYPAIR_UNKNOWN_NULLIFIER_KEY");
  });

  it("holds no V2 keys with a shared viewing key and refuses an ML-KEM scheme", () => {
    const viewing = ViewingKey.generate();
    const shared = ShieldedKeypair.withV1ViewingKey(signing(), viewing);
    expect(shared.version()).toBe(KeyVersion.V1);
    expect(shared.v2()).toBeUndefined();
    expect(shared.nullifierKey(KeyVersion.V2)).toBeUndefined();
    expect(shared.shieldedAddress().viewingPublicKey.toBytes()).toEqual(
      viewing.publicKey().toBytes(),
    );
    expect(shared.v1().nullifierPublicKey()).toEqual(
      ShieldedKeypair.fromKeypairV1(signing()).v1().nullifierPublicKey(),
    );
    for (const tag of ML_KEM_SCHEMES) {
      expectCode(() => shared.withScheme(tag), "KEYPAIR_NO_V2_KEYS");
    }
    expect(shared.withScheme(ViewingScheme.X25519).shieldedAddress().toBytes()).toEqual(
      shared.shieldedAddress().toBytes(),
    );
  });

  it("publishes the scheme it is given", () => {
    const keypair = ShieldedKeypair.fromKeypair(signing());
    const largest = keypair.withScheme(ViewingScheme.MlKem1024);
    const x25519 = largest.withScheme(ViewingScheme.X25519);
    expect(largest.version()).toBe(KeyVersion.V2);
    expect(largest.scheme()).toBe(ViewingScheme.MlKem1024);
    expect(largest.ownerHash()).toEqual(keypair.ownerHash());
    expect(x25519.version()).toBe(KeyVersion.V1);
    expect(x25519.shieldedAddress().toBytes()).toEqual(keypair.v1().shieldedAddress().toBytes());
    // X25519 leaves the ML-KEM scheme of the V2 keys as it is.
    expect(x25519.v2()?.scheme()).toBe(ViewingScheme.MlKem1024);
    expect(x25519.v2()?.shieldedAddress().toBytes()).toEqual(largest.shieldedAddress().toBytes());
    expect(x25519.withScheme(ViewingScheme.MlKem768).shieldedAddress().toBytes()).toEqual(
      keypair.shieldedAddress().toBytes(),
    );
    expectCode(() => keypair.withScheme(8 as ViewingScheme), "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME");
  });

  it("generates each ML-KEM key on first use and once per scheme", () => {
    const generate = vi.spyOn(MlKemKeypair, "fromSeed");
    try {
      const keypair = ShieldedKeypair.fromKeypair(signing());
      keypair.ownerHash();
      expect(generate).not.toHaveBeenCalled();
      keypair.shieldedAddress();
      keypair.compressedAddress();
      keypair.v2()?.mlKemKeypair().destroy();
      expect(generate).toHaveBeenCalledTimes(1);
      const smallest = keypair.withScheme(ViewingScheme.MlKem512);
      smallest.shieldedAddress();
      expect(generate).toHaveBeenCalledTimes(2);
      smallest.withScheme(ViewingScheme.MlKem768).shieldedAddress();
      expect(generate).toHaveBeenCalledTimes(2);
      expect(keypair.shieldedAddress().viewingPublicKey.scheme()).toBe(ViewingScheme.MlKem768);
    } finally {
      generate.mockRestore();
    }
  });
});

describe("destroy", () => {
  const destroyed = "KEYPAIR_INVALID_SECRET_KEY";

  it("stops every V2 secret from being used and leaves its clones usable", () => {
    const root = ViewRoot.fromDerivationSeed(seed64(7));
    const rootCopy = root.clone();
    root.destroy();
    expectCode(() => root.mlKemKeypair(ViewingScheme.MlKem768), destroyed);
    expectCode(() => root.pairSecret(filled(2)), destroyed);
    expectCode(() => root.clone(), destroyed);
    expectCode(() => root.secretBytes(), destroyed);

    const mlKem = rootCopy.mlKemKeypair(ViewingScheme.MlKem768);
    const mlKemCopy = mlKem.clone();
    const pair = rootCopy.pairSecret(filled(2));
    const wrapped = mlKem.publicKey().wrapPairSecret(pair, filled(1), filled(2));
    const unwrap = (key: MlKemKeypair) =>
      key.unwrapPairSecret(
        wrapped.kemCiphertext,
        wrapped.encryptedPairSecret,
        filled(1),
        filled(2),
      );
    mlKem.destroy();
    expectCode(() => unwrap(mlKem), destroyed);
    expectCode(() => mlKem.publicKey(), destroyed);
    expect(unwrap(mlKemCopy).secretBytes()).toEqual(pair.secretBytes());

    const key = pair.txKey(filled(3), filled(2));
    pair.destroy();
    expectCode(() => pair.txKey(filled(3), filled(2)), destroyed);
    expectCode(() => pair.secretBytes(), destroyed);
    key.destroy();
    expectCode(() => key.encryptSlot(filled(0), salt(4), 0), destroyed);
    expectCode(() => key.wrapUtxoKey(TxKey.fromBytes(filled(6)), salt(4), 0), destroyed);
    expectCode(() => TxKey.fromBytes(filled(6)).wrapUtxoKey(key, salt(4), 0), destroyed);
  });

  it("destroys both versions of a keypair and none of its copies", () => {
    const keypair = ShieldedKeypair.fromKeypair(signing());
    const address = keypair.shieldedAddress().toBytes();
    const copy = keypair.withScheme(ViewingScheme.MlKem768);
    const legacy = keypair.withScheme(ViewingScheme.X25519);
    const owned = keypair.v2()?.mlKemKeypair();
    const v1 = keypair.v1();
    const v2 = keypair.v2();
    keypair.destroy();
    for (const use of [
      () => keypair.shieldedAddress(),
      () => keypair.ownerHash(),
      () => keypair.sign(filled(1)),
      () => keypair.withScheme(ViewingScheme.X25519),
      () => keypair.nullifierKey(KeyVersion.V1),
      () => keypair.nullifierKey(KeyVersion.V2),
      () => v1.viewingKey(),
      () => v1.shieldedAddress(),
      () => v2?.mlKemKeypair(),
      () => v2?.viewRoot(),
    ]) {
      expectCode(use, destroyed);
    }
    expect(copy.shieldedAddress().toBytes()).toEqual(address);
    expect(copy.sign(filled(1))).toHaveLength(64);
    expect(legacy.shieldedAddress().viewingPublicKey.scheme()).toBe(ViewingScheme.X25519);
    expect(owned?.publicKey().toBytes()).toEqual(address.subarray(VIEWING_OFFSET));
  });
});

describe("secret wiping", () => {
  /** Runs `use` and returns every buffer `spy` handed out meanwhile. */
  function returned(
    spy: { mock: { results: readonly { type: string; value: unknown }[] }; mockRestore(): void },
    use: () => void,
  ): Uint8Array[] {
    try {
      use();
      return spy.mock.results.flatMap(({ value }) => (value instanceof Uint8Array ? [value] : []));
    } finally {
      spy.mockRestore();
    }
  }

  function expectWiped(buffers: readonly Uint8Array[], count: number): void {
    expect(buffers).toHaveLength(count);
    for (const buffer of buffers) {
      expect(buffer.length).toBeGreaterThan(0);
      expect(buffer.every((byte) => byte === 0)).toBe(true);
    }
  }

  it("wipes both derivation seeds once the keys are derived", () => {
    const seeds = vi.spyOn(SigningKey.prototype, "versionedDerivationSeed");
    expectWiped(
      returned(seeds, () => void ShieldedKeypair.fromKeypair(signing())),
      2,
    );
  });

  it("wipes the wrap key on success and on a failed unwrap", () => {
    const recipient = MlKemKeypair.fromSeed(ViewingScheme.MlKem768, seed64(7));
    const okm = vi.spyOn(v2Derivation, "sha3Hkdf");
    const buffers = returned(okm, () => {
      const { kemCiphertext, encryptedPairSecret } = recipient
        .publicKey()
        .wrapPairSecret(PairSecret.fromBytes(filled(5)), filled(1), filled(2));
      recipient.unwrapPairSecret(kemCiphertext, encryptedPairSecret, filled(1), filled(2));
      expectCode(
        () => recipient.unwrapPairSecret(kemCiphertext, encryptedPairSecret, filled(3), filled(2)),
        "KEYPAIR_AUTHENTICATION_FAILED",
      );
    });
    expectWiped(buffers, 3);
  });

  it("wipes the expanded slot keys, masks, pair secret and ML-KEM seed", () => {
    const root = ViewRoot.fromDerivationSeed(seed64(7));
    const expanded = vi.spyOn(v2Derivation, "sha3ExpandPrk");
    expectWiped(
      returned(expanded, () => {
        root.mlKemKeypair(ViewingScheme.MlKem768);
        root.pairSecret(filled(2));
      }),
      2,
    );
    const derived = vi.spyOn(v2Derivation, "sha3Hkdf");
    expectWiped(
      returned(derived, () => {
        const key = PairSecret.fromBytes(filled(1)).txKey(filled(2), filled(3));
        key.encryptSlot(filled(0), salt(4), 5);
        key.wrapUtxoKey(key, salt(4), 5);
      }),
      3,
    );
  });

  it("zeroes the held secrets on destroy", () => {
    const roots = vi.spyOn(v2Derivation, "sha3Extract");
    expectWiped(
      returned(roots, () => ViewRoot.fromDerivationSeed(seed64(7)).destroy()),
      1,
    );
    for (const create of [
      () => PairSecret.fromBytes(filled(5)),
      () => TxKey.fromBytes(filled(5)),
    ]) {
      const copies = vi.spyOn(keypairBytes, "checkedBytes");
      expectWiped(
        returned(copies, () => create().destroy()),
        1,
      );
    }
    const mlKem = MlKemKeypair.fromSeed(ViewingScheme.MlKem768, seed64(7));
    const copies = vi.spyOn(keypairBytes, "copyBytes");
    expectWiped(
      returned(copies, () => mlKem.clone().destroy()),
      1,
    );
  });

  it("destroys the cached ML-KEM key of every scheme with the keypair", () => {
    const generate = vi.spyOn(MlKemKeypair, "fromSeed");
    try {
      const keypair = ShieldedKeypair.fromKeypair(signing());
      keypair.shieldedAddress();
      const clone = vi.spyOn(MlKemKeypair.prototype, "clone");
      const other = keypair.withScheme(ViewingScheme.MlKem1024);
      other.shieldedAddress();
      const carried = clone.mock.results.map(({ value }) => value as MlKemKeypair);
      clone.mockRestore();
      const [first, second] = generate.mock.results.map(({ value }) => value as MlKemKeypair);
      keypair.destroy();
      expectCode(() => first?.publicKey(), "KEYPAIR_INVALID_SECRET_KEY");
      other.destroy();
      expect(carried).toHaveLength(1);
      for (const held of [second, ...carried]) {
        expectCode(() => held?.publicKey(), "KEYPAIR_INVALID_SECRET_KEY");
      }
    } finally {
      generate.mockRestore();
    }
  });
});

describe("domain separation", () => {
  it("keeps the V1 and V2 HKDF labels pairwise distinct", () => {
    const labels = [derivation, v2Derivation].flatMap((module) =>
      Object.entries(module)
        .filter(([name]) => /^(?:DST|INFO|ENC_INFO)_|^HPKE_PREFIX$|^MERGE_INFO$/.test(name))
        .map(([, value]) =>
          value instanceof Uint8Array ? new TextDecoder().decode(value) : value,
        ),
    );
    expect(labels).toHaveLength(22);
    expect(labels.every((label) => typeof label === "string" && label.startsWith("TSPP/"))).toBe(
      true,
    );
    expect(new Set(labels).size).toBe(labels.length);
  });
});

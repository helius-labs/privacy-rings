import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  DerivationVersion,
  KeyVersion,
  MlKemPublicKey,
  PairSecret,
  ShieldedKeypair,
  SigningKey,
  TxKey,
  ViewRoot,
  ViewingScheme,
  derivationMessage,
  expandRolesV2,
  isDerivationInput,
  type Bytes16,
  type Bytes32,
  type Bytes48,
} from "../src/keypair/index.js";
import { viewingSchemeFromTag, viewingSchemeVersion } from "../src/keypair/viewing-scheme.js";

type Vectors = Readonly<{
  viewing_schemes: readonly Readonly<{
    name: keyof typeof ViewingScheme;
    tag: number;
    key_version: number;
  }>[];
  derivation: Readonly<{
    signing_secret: string;
    signer_pubkey: string;
    derivation_message: string;
    derivation_seed: string;
    nullifier_secret: string;
    nullifier_pubkey: string;
    owner_hash: string;
    ml_kem_pubkeys: readonly Readonly<{ scheme: number; pubkey: string }>[];
  }>;
  pair_secret: Readonly<{ recipient_owner_tag: string; pair_secret: string }>;
  key_exchange: readonly Readonly<{
    scheme: number;
    sender: string;
    recipient_owner_tag: string;
    pair_secret: string;
    kem_ciphertext: string;
    encrypted_pair_secret: string;
  }>[];
  encapsulation: readonly Readonly<{
    scheme: number;
    context: string;
    kem_ciphertext: string;
    key: string;
  }>[];
  tx_key: Readonly<{
    pair_secret: string;
    first_nullifier: string;
    owner_tag: string;
    tx_key: string;
  }>;
  confidential_aes: Readonly<{
    tx_key: string;
    salt: string;
    slot_index: number;
    plaintext: string;
    ciphertext: string;
  }>;
  decryption_service_aes: Readonly<{
    sender_key: string;
    utxo_key: string;
    salt: string;
    slot_index: number;
    plaintext: string;
    encrypted_utxo_key: string;
    ciphertext: string;
  }>;
}>;

const vectors = JSON.parse(
  readFileSync(new URL("../../../test-vectors/pq_encryption.json", import.meta.url), "utf8"),
) as Vectors;

function bytes(value: string): Uint8Array {
  return Uint8Array.from(value.match(/../g)?.map((pair) => Number.parseInt(pair, 16)) ?? []);
}

function hex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function scheme(tag: number): ViewingScheme {
  const known = viewingSchemeFromTag(tag);
  if (known === undefined) throw new Error(`unknown scheme ${String(tag)}`);
  return known;
}

const signingKey = () =>
  SigningKey.fromEd25519Bytes(bytes(vectors.derivation.signing_secret) as Bytes32);

describe("shared post-quantum vectors (test-vectors/pq_encryption.json)", () => {
  it("assigns every viewing scheme its tag and key version", () => {
    expect(
      Object.entries(ViewingScheme).map(([name, tag]) => ({
        name,
        tag,
        key_version: viewingSchemeVersion(tag),
      })),
    ).toEqual(vectors.viewing_schemes);
  });

  it("derives the V2 seed and the nullifier key", () => {
    const section = vectors.derivation;
    const signing = signingKey();
    const signer = signing.publicKey().ed25519();
    expect(hex(signer)).toBe(section.signer_pubkey);
    const message = derivationMessage(DerivationVersion.OffchainV1, signer);
    expect(hex(message)).toBe(section.derivation_message);
    expect(isDerivationInput(message)).toBe(true);
    const seed = signing.versionedDerivationSeed(DerivationVersion.OffchainV1);
    expect(hex(seed)).toBe(section.derivation_seed);

    const { nullifierKey } = expandRolesV2(seed);
    expect(hex(nullifierKey.secretBytes())).toBe(section.nullifier_secret);
    expect(hex(nullifierKey.publicKey())).toBe(section.nullifier_pubkey);

    const keypair = ShieldedKeypair.fromKeypair(signing);
    expect(keypair.version()).toBe(KeyVersion.V2);
    expect(hex(keypair.shieldedAddress().nullifierPublicKey)).toBe(section.nullifier_pubkey);
    expect(hex(keypair.ownerHash())).toBe(section.owner_hash);
  });

  it("derives the ML-KEM key of every scheme", () => {
    const section = vectors.derivation;
    const root = ViewRoot.fromDerivationSeed(bytes(section.derivation_seed));
    const keypair = ShieldedKeypair.fromKeypair(signingKey());
    expect(section.ml_kem_pubkeys.map((entry) => entry.scheme)).toEqual([5, 6, 7]);
    for (const entry of section.ml_kem_pubkeys) {
      const tag = scheme(entry.scheme);
      expect(hex(root.mlKemKeypair(tag).publicKey().toBytes())).toBe(entry.pubkey);
      const address = keypair.withScheme(tag).shieldedAddress();
      expect(hex(address.viewingPublicKey.toBytes())).toBe(entry.pubkey);
      expect(MlKemPublicKey.fromBytes(bytes(entry.pubkey)).scheme()).toBe(tag);
    }
  });

  it("derives the pair secret", () => {
    const section = vectors.pair_secret;
    const root = ViewRoot.fromDerivationSeed(bytes(vectors.derivation.derivation_seed));
    const pair = root.pairSecret(bytes(section.recipient_owner_tag) as Bytes32);
    expect(hex(pair.secretBytes())).toBe(section.pair_secret);
  });

  it("opens every key exchange with the derived key", () => {
    const root = ViewRoot.fromDerivationSeed(bytes(vectors.derivation.derivation_seed));
    expect(vectors.key_exchange.map((entry) => entry.scheme)).toEqual([5, 6, 7]);
    for (const entry of vectors.key_exchange) {
      const opened = root
        .mlKemKeypair(scheme(entry.scheme))
        .unwrapPairSecret(
          bytes(entry.kem_ciphertext),
          bytes(entry.encrypted_pair_secret) as Bytes48,
          bytes(entry.sender) as Bytes32,
          bytes(entry.recipient_owner_tag) as Bytes32,
        );
      expect(hex(opened.secretBytes())).toBe(entry.pair_secret);
    }
  });

  it("decapsulates every application key with the derived key", () => {
    const root = ViewRoot.fromDerivationSeed(bytes(vectors.derivation.derivation_seed));
    expect(vectors.encapsulation.map((entry) => entry.scheme)).toEqual([5, 6, 7]);
    for (const entry of vectors.encapsulation) {
      const key = root
        .mlKemKeypair(scheme(entry.scheme))
        .decapsulate(bytes(entry.kem_ciphertext), bytes(entry.context));
      expect(hex(key)).toBe(entry.key);
    }
  });

  it("derives the transaction key", () => {
    const section = vectors.tx_key;
    const key = PairSecret.fromBytes(bytes(section.pair_secret) as Bytes32).txKey(
      bytes(section.first_nullifier) as Bytes32,
      bytes(section.owner_tag) as Bytes32,
    );
    expect(hex(key.secretBytes())).toBe(section.tx_key);
  });

  it("encrypts and decrypts a confidential slot", () => {
    const section = vectors.confidential_aes;
    const key = TxKey.fromBytes(bytes(section.tx_key) as Bytes32);
    const salt = bytes(section.salt) as Bytes16;
    const ciphertext = key.encryptSlot(bytes(section.plaintext), salt, section.slot_index);
    expect(hex(ciphertext)).toBe(section.ciphertext);
    expect(hex(key.decryptSlot(ciphertext, salt, section.slot_index))).toBe(section.plaintext);
  });

  it("wraps a UTXO key and encrypts the slot under it", () => {
    const section = vectors.decryption_service_aes;
    const senderKey = TxKey.fromBytes(bytes(section.sender_key) as Bytes32);
    const utxoKey = TxKey.fromBytes(bytes(section.utxo_key) as Bytes32);
    const salt = bytes(section.salt) as Bytes16;
    const wrapped = senderKey.wrapUtxoKey(utxoKey, salt, section.slot_index);
    expect(hex(wrapped)).toBe(section.encrypted_utxo_key);
    const ciphertext = utxoKey.encryptSlot(bytes(section.plaintext), salt, section.slot_index);
    expect(hex(ciphertext)).toBe(section.ciphertext);
    const unwrapped = senderKey.unwrapUtxoKey(wrapped, salt, section.slot_index);
    expect(hex(unwrapped.secretBytes())).toBe(section.utxo_key);
    expect(hex(unwrapped.decryptSlot(ciphertext, salt, section.slot_index))).toBe(
      section.plaintext,
    );
  });
});

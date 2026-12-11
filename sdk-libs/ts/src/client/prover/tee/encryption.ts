import {
  Aes256Gcm,
  CipherSuite,
  DhkemX25519HkdfSha256,
  HkdfSha256,
  type KemInterface,
} from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { gcm } from "@noble/ciphers/aes.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import { SPR_GATEWAY_PATH } from "../../../endpoint.js";
import { ClientError } from "../../error.js";

export const HEADER_VERSION = "Spr-Tee";
export const HEADER_ENC = "Spr-Tee-Enc";
/** Carries the encrypted bytes of a GET, fetch refuses a GET body. */
export const HEADER_CIPHERTEXT = "Spr-Tee-Ciphertext";
export const RESPONSE_NONCE_SIZE = 12;

/**
 * The wire versions a prover may speak, also the `Spr-Tee` header value. `v1`
 * encrypts to an X25519 key, `v2` to an X-Wing key.
 */
export type TeeVersion = "v1" | "v2";

type Wire = Readonly<{
  suite: CipherSuite;
  /** Domain separation for the HPKE context. */
  info: Uint8Array;
  /** Domain separation for the context's response exporter. */
  responseExport: Uint8Array;
  publicKeyLength: number;
}>;

const wire = (kem: KemInterface, info: string, publicKeyLength: number): Wire =>
  Object.freeze({
    suite: new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() }),
    info: utf8ToBytes(info),
    responseExport: utf8ToBytes(`${info}/response`),
    publicKeyLength,
  });

const WIRES: Readonly<Record<TeeVersion, Wire>> = Object.freeze({
  v1: wire(new DhkemX25519HkdfSha256(), "zolana/prover-tee/v1", 32),
  v2: wire(new XWing(), "zolana/prover-tee/v2", 1216),
});

/** The length of the key a `version` prover attests. */
export const hpkePublicKeyLength = (version: TeeVersion): number => WIRES[version].publicKeyLength;

export type DecryptedResponse = Readonly<{ status: number; body: Uint8Array }>;

/** One request encrypted to the attested key, and the only key that decrypts its answer. */
export type EncryptedRequest = Readonly<{
  version: TeeVersion;
  enc: string;
  body: Uint8Array;
  decrypt(encrypted: Uint8Array): DecryptedResponse;
}>;

/**
 * Binds `method` and `requestUri` without its `api-key` pairs as AAD, so the
 * encrypted body decrypts only on the route it was sent to. `requestUri` is
 * the path below the prover URL and its query.
 */
export async function encryptRequest(
  hpkePublicKey: Uint8Array,
  method: string,
  requestUri: string,
  plaintext: Uint8Array,
  version: TeeVersion,
): Promise<EncryptedRequest> {
  const { suite, info, responseExport } = WIRES[version];
  const recipientPublicKey = await suite.kem.deserializePublicKey(hpkePublicKey);
  const sender = await suite.createSenderContext({ recipientPublicKey, info });
  const body = new Uint8Array(
    await sender.seal(plaintext, utf8ToBytes(requestAad(method, requestUri))),
  );
  const responseKey = new Uint8Array(await sender.export(responseExport, 32));
  return Object.freeze({
    version,
    enc: bytesToHex(new Uint8Array(sender.enc)),
    body,
    decrypt: (encrypted: Uint8Array) => decryptResponse(responseKey, encrypted),
  });
}

/**
 * The method, route and query minus every `api-key` parameter, so a proxy can
 * move the credential while the route and job stay bound. The route drops
 * trailing slashes and then the gateway prefix, in the order a gateway trims
 * and forwards; a client passes the path below its prover URL, so a proxy can
 * serve the prover under any path.
 */
export function requestAad(method: string, requestUri: string): string {
  const separator = requestUri.indexOf("?");
  const received = separator === -1 ? requestUri : requestUri.slice(0, separator);
  const trimmed = received.replace(/\/+$/, "");
  const path =
    (trimmed.startsWith(`${SPR_GATEWAY_PATH}/`)
      ? trimmed.slice(SPR_GATEWAY_PATH.length)
      : trimmed) || "/";
  const query = separator === -1 ? "" : requestUri.slice(separator + 1);
  const kept = query
    .split("&")
    .filter((pair) => pair !== "" && !new URLSearchParams(`?${pair}`).has("api-key"));
  return kept.length === 0 ? `${method} ${path}` : `${method} ${path}?${kept.join("&")}`;
}

export function decryptResponse(key: Uint8Array, encrypted: Uint8Array): DecryptedResponse {
  let plaintext: Uint8Array;
  try {
    plaintext = gcm(key, encrypted.subarray(0, RESPONSE_NONCE_SIZE)).decrypt(
      encrypted.subarray(RESPONSE_NONCE_SIZE),
    );
  } catch {
    throw new ClientError("CLIENT_PROVER_TEE_ENCRYPTION", { details: { check: "response" } });
  }
  if (plaintext.length < 2) {
    throw new ClientError("CLIENT_PROVER_TEE_ENCRYPTION", { details: { check: "response" } });
  }
  return Object.freeze({
    status: new DataView(plaintext.buffer, plaintext.byteOffset).getUint16(0, false),
    body: plaintext.subarray(2),
  });
}

# Prover server

The prover server is a Rust HTTP service in an AWS Nitro Enclave that proves Solana Privacy Ring transfer and merge transactions. It fetches Merkle proofs from Photon, proves with zopro, and returns the proof with the attester's signature.

## Table of Contents

1. [Glossary](#glossary)
2. [Modes](#modes)
3. [Flows](#flows)
   1. [Prove with indexed inputs](#prove-with-indexed-inputs)
   2. [Prove with client inputs](#prove-with-client-inputs)
   3. [Server start](#server-start)
4. [Types](#types)
5. [API](#api)
   1. [attestation](#attestation)
6. [Processes](#processes)
   1. [Indexed resolution](#indexed-resolution)
   2. [Proving key loading](#proving-key-loading)
   3. [Attester signature](#attester-signature)
   4. [Egress](#egress)
   5. [Enclave image](#enclave-image)
7. [Transport](#transport)
   1. [Encryption](#encryption)
   2. [Authorization](#authorization)
   3. [Errors](#errors)
8. [Configuration](#configuration)
9. [Post-quantum](#post-quantum)
10. [Limitations](#limitations)

## Glossary


| Term | Type | Definition |
| ---- | ---- | ---------- |
| AAD | bytes | Additional authenticated data of a request: its method, route and query. The request decrypts only when the server derives the same value from the URL it received. |
| X-Wing | KEM | Hybrid of X25519 and ML-KEM-768, as in draft-connolly-cfrg-xwing-kem. Stays secure while either part does. |


## Modes

The mode is fixed at compile time. A binary built without the `insecure-local` feature contains no local code.

| | `aws-nitro` (default) | `local` (feature `insecure-local`) |
|---|---|---|
| HPKE seed | KMS `Decrypt` with a Nitro attestation document | `PROVER_HPKE_SEED`, else random |
| Attester key | KMS `Decrypt` of the image's `ATTESTER_SEED` with a Nitro attestation document | `PROVER_ATTESTER_KEY` |
| `attestation` | Nitro attestation document | 503 `attestation_unavailable` |
| Plaintext proof request | 400 `tee_required` | accepted |
| Encrypted proof request | required | accepted |

Everything else is the same in both modes.

## Flows

### Prove with indexed inputs

1. The client calls `attestation`. The server answers with its HPKE public key and a Nitro attestation document that contains the key and the enclave's measurements. The client checks the document against the signed TEE policy.
2. The client encrypts an `IndexedProofRequest` to that key and sends it to `prove indexed`.
3. The server decrypts it and fetches the Merkle proofs of the inputs and the non-inclusion proofs of their nullifiers from Photon.
4. The server checks each fetched proof against its leaf and root.
5. The server proves with zopro, verifies the proof and signs it with the attester key.
6. The server returns the encrypted proof, attestation, proving key hash and `ProofResolution`.

Properties:

1. Only the enclave can read the request and the proof. The host and the proxies in front of it see the route and ciphertext.
2. The provider runs Photon, so it learns which UTXOs a request spends. It does not learn amounts or owners.

### Prove with client inputs

1. The client fetches the Merkle proofs of its inputs and the non-inclusion proofs of their nullifiers from Photon.
2. The client attests the server as in step 1 of [Prove with indexed inputs](#prove-with-indexed-inputs).
3. The client encrypts a direct proof request, which contains those proofs, to the HPKE key and sends it to `prove`.
4. The server decrypts it, proves with zopro, verifies the proof and signs it with the attester key.
5. The server returns the encrypted proof, attestation and proving key hash.

Properties:

1. The server makes no call to Photon.
2. The server does not check the Merkle proofs. A Merkle proof that does not match the root in the request fails with `circuit_unsatisfied`.
3. The provider runs Photon, so it learns from the client's calls which UTXOs the client spends.

### Server start

In `aws-nitro` mode:

1. The server derives its routes and starts the forwarders of [Egress](#egress).
2. The server connects to the host over vsock at CID `PARENT_CID`, port `PARENT_CONFIG_PORT`, and reads one JSON line, the `ParentConfig`.
3. It generates an RSA-2048 key pair and requests a Nitro attestation document with `public_key` set to the RSA public key.
4. It calls KMS `Decrypt` with `ciphertext`, the key `KMS_KEY_ARN`, the encryption context `{"zolana-seed": seed_context}`, the credentials from the `ParentConfig`, and the document as recipient with RSAES-OAEP-SHA256. The call uses TLS 1.3 with the key exchange `KMS_TLS_GROUP`. The server offers no other group and exits when KMS does not accept it.
5. It opens KMS's `CiphertextForRecipient` with the RSA private key. The plaintext is the HPKE seed.
6. It calls KMS `Decrypt` again with `ATTESTER_SEED`, the same credentials, document and TLS settings, in the region of `KMS_KEY_ARN`. The call names no key and no encryption context: the ciphertext names its own key, which was made without a context. The plaintext is the attester key.

In `local` mode:

1. The server reads the HPKE seed from `PROVER_HPKE_SEED`, or draws 32 random bytes when it is unset.
2. It reads the attester key from `PROVER_ATTESTER_KEY`.

In both modes:

1. The server derives its HPKE key pair from the seed with the `DeriveKeyPair` of the X-Wing HPKE KEM.
2. It exits unless the attester key is 32 bytes in the range 1 to n-1 of secp256k1.
3. It starts listening: in `aws-nitro` mode on vsock port `INGRESS_PORT`, which the host forwards its own port to, and in `local` mode on a TCP address.
4. It loads the proving keys as in [Proving key loading](#proving-key-loading).

```rust
pub struct ParentConfig {
    /// KMS ciphertext of the HPKE seed.
    pub ciphertext: Vec<u8>,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// 32 bytes of lowercase hex.
    pub seed_context: String,
}
```

| Constant | Value | Use |
|---|---|---|
| `PARENT_CID` | 3 | vsock address of the host. |
| `PARENT_CONFIG_PORT` | 8200 | vsock port the host serves the `ParentConfig` on. |
| `PARENT_CONFIG_TIMEOUT` | 10 s | Limit for reading the `ParentConfig`. |
| `INGRESS_PORT` | 3001 | vsock port the server listens on. |
| `KMS_TIMEOUT` | 30 s | Limit for one KMS `Decrypt` call. |
| `KMS_TLS_GROUP` | X25519MLKEM768 | Only TLS key exchange group the server offers to KMS. |

Properties:

1. In `aws-nitro` mode the seed, the HPKE key and the attester key exist in plaintext only inside the enclave.
2. A loaded proving key stays loaded until the server stops.
3. In `aws-nitro` mode the seed and the attester key leave KMS only inside a TLS session that ends in the enclave and uses a post-quantum hybrid key exchange.
4. The image's measurements cover `ATTESTER_SEED`, so the host cannot give an image another attester key, and every image of a network that carries the same value signs as the same attester. The attester's KMS key is one key for the life of the network. Its policy lists the images KMS decrypts the value for, so the key outlives a prover release and the program needs no upgrade for one.

## Types

The server defines six types of its own: `ParentConfig` in [Server start](#server-start), `AttestationRequest` in [attestation](#attestation), `ImageSettings` in [Enclave image](#enclave-image), `EncryptedResponse` and `ResponsePlaintext` in [Encryption](#encryption), and `ErrorBody` in [Errors](#errors). It uses these:


| Type                                              | Used in                                | Defined in                                               |
| ------------------------------------------------- | -------------------------------------- | -------------------------------------------------------- |
| `IndexedProofRequest`                             | `prove indexed` request                | `sdk-libs/client/src/prover/indexed.rs`                  |
| `IndexedProof`, `ProofResolution`                 | `prove indexed` response               | `sdk-libs/client/src/prover/indexed.rs`                  |
| Direct proof request                              | `prove` request                        | `zopro-zolana` (`request.rs`, `transfer.rs`, `merge.rs`) |
| Proof JSON                                        | `prove` and `prove indexed` response   | `zopro-zolana` (`proof_json.rs`)                         |
| `ProverKeys`, `ProverKeyStatus`                   | `proving-keys` response                | `sdk-libs/client/src/prover/proving_key.rs`              |
| `Attestation`, `EncryptedRequest`                 | `attestation`, every encrypted request | `sdk-libs/prover-tee/src/`                               |
| `getMerkleProofs`, `getNonInclusionProofs`        | calls to Photon                        | `sdk-libs/indexer-api/src/lib.rs`                        |

This server speaks `v2` of `sdk-libs/prover-tee` alone. A client reaches it under a `v2` policy, and a `v1` request fails with `tee_version_unsupported`.


## API

Every route also answers under the `/v1/spr` prefix. Requests and responses are the types listed in [Types](#types).

| # | Method | Route | Description | Access |
|---|---|---|---|---|
| 1 | prove | `POST /prove/<key>` | Proves a direct proof request with proving key `<key>`. | API key, encrypted |
| 2 | prove indexed | `POST /prove/<key>/indexed` | Proves an `IndexedProofRequest` with proving key `<key>`. | API key, encrypted |
| 3 | prove status | `GET /prove/<key>/status` | Answers 404. The server proves inside the request and keeps no jobs. | API key, encrypted |
| 4 | attestation | `GET /attestation?nonce=<nonce>` | Returns the HPKE public key and the Nitro attestation document. | API key |
| 5 | proving-keys | `GET /proving-keys` | Returns `ProverKeys`: every served key with its pinned and loaded SHA-256, and the attester public key. | None |
| 6 | health | `GET /health` | Answers 200 once the server listens. | None |

### attestation

Returns the server's HPKE public key with a Nitro attestation document that contains the key, the enclave's measurements and the caller's nonce.

```
GET /attestation?nonce=<nonce>
```

A client sends `Spr-Tee: TEE_VERSION` with the request. The server does not read the header on this route: a deployment that runs provers of two TEE versions routes the request on it, as it routes every other request of the client.

Request, as the query string:

```rust
pub struct AttestationRequest {
    /// Fresh random value chosen by the client.
    #[serde(with = "hex")]
    pub nonce: [u8; 32],
}
```

Response, `spr_prover_tee::Attestation`:

```rust
pub struct Attestation {
    /// X-Wing key that requests are encrypted to.
    #[serde(with = "hex")]
    pub hpke_public_key: [u8; HPKE_PUBLIC_KEY_LEN],
    #[serde(flatten)]
    pub evidence: Evidence,
}

#[serde(tag = "platform", content = "evidence")]
pub enum Evidence {
    #[serde(rename = "aws-nitro")]
    Nitro(NitroEvidence),
}

pub struct NitroEvidence {
    /// COSE_Sign1 attestation document signed by the Nitro Secure Module.
    #[serde(with = "hex")]
    pub document: Vec<u8>,
}
```

Checks:

1. The API key is valid, else 401 `unauthorized`.
2. `nonce` is 32 bytes of hex, else 400 `invalid_nonce`.

Processing:

1. The server computes the report data:

   ```
   report_data = SHA-512("zolana/prover-tee/v2/report" || nonce || hpke_public_key)
   ```

2. The server requests a Nitro attestation document with `user_data = report_data` and `nonce = nonce`. It sets no `public_key`: that field holds at most 1024 bytes, and `report_data` already contains the HPKE key.
3. The server returns the response.
4. The server answers 429 `attestation_busy` with `Retry-After` when too many documents are being requested at once.
5. The server answers 503 `attestation_unavailable` when the module fails.

The server returns the attestation document as the Nitro Secure Module produced it. The client verifies its signature, compares its PCRs with the signed TEE policy, and recomputes `report_data` from the `hpke_public_key` it received (`sdk-libs/prover-tee/src/verify.rs`).

## Processes

### Indexed resolution

Turns an `IndexedProofRequest` into a direct proof request.

1. The server answers `malformed_body` for a request with more inputs than the widest circuit takes, the 52 of `merge_52_1`, with a tree that is not an account address, or with another number of public inputs than its circuit has.
2. It answers `prover_busy` unless a proof with `<key>` can start, and holds that place through the steps below, so a request it cannot prove asks Photon nothing.
3. It fetches from Photon, per input tree, the Merkle proofs of the real inputs and the non-inclusion proofs of all nullifiers.
4. It fails with `indexer_not_ready` when Photon's context slot is below `minContextSlot`.
5. It checks that each proof is for the requested leaf and tree, hashes to its root, and shares that root with the other proofs of its tree. A failure answers `indexer_proof_invalid`.
6. It writes the proofs and roots into the prepared inputs and computes the public input hash.
7. It proves the result as a direct proof request and returns the roots and root indices as the `ProofResolution`.

The reference is `prover/server/prover/indexed/resolve.go`.

### Proving key loading

The server serves the keys of `zopro-keys.lock`, which is embedded in the binary. `<key>` in a route is an entry's name without `.key`.

1. The server takes the next entry: the key a proof request named that is not loaded, else the next in lockfile order.
2. It downloads `baseUrl || file` over HTTPS into memory.
3. It rejects the bytes unless their length is `size` and their SHA-256 is `sha256`.
4. It loads the key with zopro and rejects it unless the gnark key hash in its metadata is `key_sha256`.
5. It marks the key loaded. Proofs with this key report `key_sha256` as their proving key hash, and `proving-keys` lists it as loaded.
6. A rejected or failed key is tried again after `KEY_RETRY`. A proof request for it gets 503 `proving_key_unavailable`, and the key is the first one tried when its retry is due.
7. A proof request waits up to `KEY_WAIT` for its key, then gets 503 `proving_key_loading`.

| Constant | Value | Use |
|---|---|---|
| `KEY_RETRY` | 30 s | Delay before a failed key is tried again. |
| `KEY_WAIT` | 10 s | Longest a proof request waits for its key to load. |

The server keeps every loaded key resident in memory. The 91 `.zopro` keys (`41` core + `50` EdDSA) total `7.63 GB` on the wire and expand to roughly `22–24 GiB` of resident memory once loaded; size the enclave to at least `32 GiB` to leave headroom for concurrent proof workspaces (the devnet and mainnet `c7a.8xlarge` hosts allocate `56 GiB` / `57,344 MiB` to the enclave).

### Attester signature

The server signs every proof it returns:

```
D = SHA-256("zolana/attester/v1" || vk_delta_g2 || public_input_hash || a || b || c [|| commitment || commitment_pok])
```

| Part | Bytes | Content |
|---|---|---|
| `vk_delta_g2` | 128 | Raw big-endian G2 point from the proving key's verifying key. |
| `public_input_hash` | 32 | The circuit's single public input, big-endian. |
| `a` | 32 | Compressed G1, negated. |
| `b` | 128 | Raw big-endian G2. |
| `c` | 32 | Compressed G1. |
| `commitment` | 32 | Compressed G1 BSB22 commitment (EdDSA circuits only). |
| `commitment_pok` | 32 | Compressed G1 BSB22 proof of knowledge (EdDSA circuits only). |

1. The server signs only a proof that zopro has verified.
2. It signs `D` with ECDSA over secp256k1 under the attester key, with a random nonce and low `s`.
3. It returns the hex of the scheme tag `00` and `r || s || recovery_id` in the proof's `attestation` field: the 66 bytes a proof instruction ends with.
4. A signing failure answers 500 `attester_signing_failed`.

The program's check of the signature is in [Proof Attestation](spec.md#proof-attestation).

### Egress

An enclave has no network. In `aws-nitro` mode every outbound connection goes to a vsock proxy on the host, one proxy per origin.

1. The server lists its origins in this order: the `baseUrl` of `zopro-keys.lock`, `INDEXER_URL` when it is set, and the KMS endpoint of `KMS_KEY_ARN`.
2. It exits unless every origin is an HTTPS URL with a DNS host name and no two origins have the same host.
3. Origin `i`, counted from zero, is a route to vsock port `FIRST_EGRESS_PORT + i` at CID `PARENT_CID`. The host runs a proxy on that port that forwards to the origin's host and port.
4. The server builds each HTTPS client, for KMS, Photon and the proving keys, for one origin. Every connection of that client goes to that route's port.
5. TLS 1.3 runs inside the vsock connection, between the server and the origin, and checks the origin's certificate against its host name. A client sends nothing over an older TLS version or plain HTTP.

| Constant | Value | Use |
|---|---|---|
| `FIRST_EGRESS_PORT` | 8001 | vsock port of the first route. |

Properties:

1. The host learns the origin's host name and carries ciphertext. It can delay or drop a connection.
2. The server connects to no origin outside the list. A request or redirect to another host reaches the route's origin, whose certificate does not name that host, and fails.
3. Every origin comes from the image, so its measurements cover the routes.
4. The host runs its proxies for the same list. The server logs its routes at start.
5. In `local` mode the clients connect directly.

The order and the ports are those of the Go server's image, `prover/server/nitro/config.go`.

### Enclave image

`prover/prover-server/Dockerfile.nitro` builds the image of `aws-nitro` mode, and `publish-nitro.yml` publishes it with the backend `zopro`.

1. The image holds the server binary on a base image without a shell. The enclave starts the binary with the image's environment, and the PCRs measure both.
2. The image sets `KMS_KEY_ARN`, `ATTESTER_SEED`, `INDEXER_URL` and `PROVING_CONCURRENCY` from its build arguments. It sets no API key.
3. The server needs nothing else in the enclave: it listens on vsock, reaches its origins as in [Egress](#egress), keeps the proving keys in memory and uses the certificate roots compiled into it.
4. `spr-prover image-settings` prints the settings and the routes as JSON and exits. It exits with an error for settings the server cannot start with.
5. The image build runs `image-settings`, so a wrong build argument fails the build.
6. `prover/server/nitro/build-eif.sh` runs `image-settings` in the published image and writes the answer to `measurements.json` next to the PCRs. The host configures its proxies from that file.

```rust
/// Printed by `spr-prover image-settings`.
pub struct ImageSettings {
    /// Always `"zopro"`.
    pub backend: String,
    /// `PROVING_CONCURRENCY`.
    pub concurrency: usize,
    pub kms_key_arn: String,
    /// `ATTESTER_SEED`, standard base64.
    pub attester_seed: String,
    /// Empty when the image names no indexer.
    pub indexer_url: String,
    /// One per origin, in the order of [Egress](#egress).
    pub routes: Vec<Route>,
}

pub struct Route {
    pub host: String,
    pub port: u16,
    pub vsock_port: u32,
}
```

## Transport

### Encryption

`prove`, `prove indexed` and `prove status` are encrypted. `attestation` is plaintext. `proving-keys` and `health` answer a plaintext request in plaintext and an encrypted request encrypted. `Spr-Tee` names the client's TEE version and `Spr-Tee-Enc` marks a request as encrypted: a client may send `Spr-Tee` with a plaintext request to any of these three routes, so a deployment that runs provers of two TEE versions routes every request of a client on that one header. To `proving-keys` or `health`, a request with `Spr-Tee-Enc` and no `Spr-Tee` answers `tee_required`. HPKE is base mode with X-Wing, HKDF-SHA256 and AES-256-GCM, with `hpke_public_key` as the recipient.

| Constant | Value | Use |
|---|---|---|
| `TEE_VERSION` | `v2` | Value of `Spr-Tee` in requests and responses. |
| `HEADER_VERSION` | `Spr-Tee` | Names the TEE version of a request, and marks a response as encrypted. |
| `HEADER_ENC` | `Spr-Tee-Enc` | Holds the encapsulated key, `ENC_LEN` bytes as lowercase hex. |
| `HEADER_CIPHERTEXT` | `Spr-Tee-Ciphertext` | Holds the ciphertext of a GET as lowercase hex. |
| `HPKE_KEM_ID` | 0x647a | HPKE KEM identifier of X-Wing. |
| `HPKE_PUBLIC_KEY_LEN` | 1216 bytes | Length of `hpke_public_key`. |
| `ENC_LEN` | 1120 bytes | Length of the encapsulated key. |
| `HPKE_INFO` | `zolana/prover-tee/v2` | HPKE info. |
| `RESPONSE_EXPORT` | `zolana/prover-tee/v2/response` | HPKE export label of the response key. |
| `MAX_DIRECT_BODY` | 1 MiB | Largest direct proof request, about three times the widest one, the 52 inputs of `merge_52_1`. |
| `MAX_INDEXED_BODY` | 1 MiB | Largest `IndexedProofRequest`. |

The server reads no more of a request body than the limit of its route, and 16 bytes more of an encrypted one, its AES-GCM tag. It reads no body of a GET.

AAD of a request:

```
aad = METHOD " " route [ "?" query ]
```

`route` drops trailing slashes and a leading `/v1/spr`. `query` drops empty pairs and `api-key` pairs; `?` is omitted when none remain.

Request, `spr_prover_tee::EncryptedRequest`:

```rust
pub struct EncryptedRequest {
    /// HPKE encapsulated key, sent in `Spr-Tee-Enc`.
    pub enc: String,
    /// HPKE ciphertext of the request body, with `aad` as associated data.
    pub body: Vec<u8>,
}
```

Response:

```rust
/// The response body, as `nonce || ciphertext`.
pub struct EncryptedResponse {
    /// Fresh random AES-256-GCM nonce.
    pub nonce: [u8; 12],
    /// AES-256-GCM of `ResponsePlaintext` with its 16-byte tag, no AAD.
    pub ciphertext: Vec<u8>,
}

/// Serialized as `status || body`, `status` big-endian.
pub struct ResponsePlaintext {
    /// HTTP status, equal to the status of the HTTP response.
    pub status: u16,
    pub body: Vec<u8>,
}
```

The response key is the 32-byte HPKE export with label `RESPONSE_EXPORT`.

### Authorization

`prove`, `prove indexed`, `prove status` and `attestation` require the API key. `proving-keys` and `health` do not.

1. The server reads its API key from `PROVER_API_KEY` at start. Without one it accepts every request.
2. A request carries the key in one of these, checked in order: the `X-API-Key` header, `Authorization: Bearer <key>`, or the `api-key` query parameter.
3. The server compares the key in constant time and answers 401 `unauthorized` when it is missing or wrong.
4. The key is outside the encryption and the AAD, so the host and the proxies in front of it can replace or remove it.
5. An enclave image sets no API key. The image is public, and the host knows whatever it passes to the enclave, so an enclave holds no key that its host does not know. The host's gateway checks the API key.

### Errors

Each cause of failure has its own code.

An error is a JSON body with the HTTP status of its row:

```rust
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}
```

Errors before decryption are plaintext, and so is `response_encryption_failed`:

| Status | Code | Cause |
|---|---|---|
| 404 | `not_found` | The method and path name no route. |
| 401 | `unauthorized` | The API key is missing or wrong. |
| 400 | `tee_required` | A request to an encrypted route, or one with `Spr-Tee-Enc`, has no `Spr-Tee`. |
| 400 | `tee_version_unsupported` | `Spr-Tee` is not `TEE_VERSION`. |
| 400 | `tee_enc_missing` | A request to an encrypted route has `Spr-Tee` and no `Spr-Tee-Enc`. |
| 400 | `tee_enc_malformed` | `Spr-Tee-Enc` is not `ENC_LEN` bytes of hex. |
| 400 | `tee_ciphertext_missing` | A GET has no `Spr-Tee-Ciphertext`. |
| 400 | `tee_ciphertext_malformed` | `Spr-Tee-Ciphertext` is not hex. |
| 400 | `tee_body_too_large` | The body exceeds the limit of its route, `MAX_DIRECT_BODY` or `MAX_INDEXED_BODY`. |
| 408 | `request_timeout` | The body did not arrive within `BODY_READ_TIMEOUT`. |
| 400 | `tee_decryption_failed` | The request does not decrypt with the HPKE key and its AAD. |
| 400 | `invalid_nonce` | `attestation`: the nonce is not 32 bytes of hex. |
| 429 | `attestation_busy` | `attestation`: `ATTESTATION_CONCURRENCY` requests are already in progress. Sent with `Retry-After`. |
| 503 | `attestation_unavailable` | `attestation`: the Nitro Secure Module returned no document. |
| 500 | `response_encryption_failed` | The answer to an encrypted request could not be encrypted. |

Errors after decryption are the `body` of a `ResponsePlaintext`:

| Status | Code | Cause |
|---|---|---|
| 404 | `unknown_proving_key` | `<key>` names no proving key. |
| 404 | `proving_key_not_served` | `<key>` names a proving key the server does not serve. |
| 400 | `proving_key_mismatch` | The circuit and shape of the request belong to a proving key other than `<key>`. |
| 503 | `proving_key_unavailable` | The proving key failed to download or load. Sent with `Retry-After: 30`. |
| 503 | `proving_key_loading` | The proving key did not load within `KEY_WAIT`. Sent with `Retry-After: 5`. |
| 500 | `attester_signing_failed` | The server could not sign the proof. |
| 400 | `malformed_body` | The request does not parse. |
| 400 | `circuit_unsatisfied` | The inputs do not satisfy the circuit. |
| 500 | `proof_verification_failed` | The proof the server produced does not verify. |
| 429 | `prover_busy` | `PROVING_CONCURRENCY` proofs are in progress, or one with `<key>` is. Sent with `Retry-After: 1`. |
| 503 | `indexer_unconfigured` | `prove indexed`: the server has no `INDEXER_URL`. |
| 503 | `indexer_not_ready` | Photon's context slot is below the request's `minContextSlot`. Sent with `Retry-After: 5`. |
| 502 | `indexer_unavailable` | Photon does not answer. |
| 502 | `indexer_proof_invalid` | A proof Photon returned fails the server's checks. |
| 408 | `proof_timeout` | Proving did not finish within `PROOF_TIMEOUT`. |
| 404 | `job_not_found` | `prove status`: always. |

| Constant | Value | Use |
|---|---|---|
| `ATTESTATION_CONCURRENCY` | 4 | Most `attestation` requests in progress at once. |
| `BODY_READ_TIMEOUT` | 60 s | Longest the server waits for a request body. |
| `PROOF_TIMEOUT` | 120 s | Longest a proof may take. |

## Configuration

In `aws-nitro` mode, settings in the enclave image are measured by its PCRs and settings from the host are not.

| Setting | Mode | Source | Use |
|---|---|---|---|
| `KMS_KEY_ARN` | `aws-nitro` | image | KMS key of the HPKE seed. |
| `ATTESTER_SEED` | `aws-nitro` | image | KMS ciphertext of the attester key, standard base64 of 1 to 6144 bytes. The same value in every image of a network. |
| `ParentConfig` | `aws-nitro` | host | HPKE seed ciphertext, KMS credentials and seed context. |
| `PROVER_HPKE_SEED` | `local` | environment | HPKE seed, 32 bytes of hex. Optional. |
| `PROVER_ATTESTER_KEY` | `local` | environment | Attester key, 32 bytes of hex. |
| `INDEXER_URL` | both | image or environment | Photon base URL. In `aws-nitro` mode an HTTPS URL with a DNS host name. |
| `PROVING_CONCURRENCY` | both | image or environment, default 2 | Most proofs in progress at once. Above it, `prove` answers `prover_busy`. |
| `PROVER_API_KEY` | both | image or environment | API key. Optional. The enclave image sets none, as in [Authorization](#authorization). |
| Listen address | `aws-nitro` | fixed | vsock port `INGRESS_PORT`. |
| Listen address | `local` | environment, default `127.0.0.1:3001` | `PROVER_LISTEN_ADDR`. |

## Post-quantum

Recorded requests and proofs stay confidential against a quantum attacker unless that attacker also obtains the HPKE seed from KMS. Nothing that proves identity or validity is post-quantum.

| # | Part | Scheme | Post-quantum |
|---|---|---|---|
| 1 | Request and response encryption | HPKE with X-Wing and AES-256-GCM | Yes |
| 2 | KMS connection | TLS 1.3 with `KMS_TLS_GROUP` | Yes |
| 3 | Seed and attester key at rest | KMS symmetric ciphertext | Yes |
| 4 | Nitro attestation document | ECDSA P-384 | No |
| 5 | KMS recipient encryption | RSAES-OAEP-SHA256, RSA-2048 | No, but inside 2 |
| 6 | Attester signature | ECDSA over secp256k1 | No |
| 7 | Proof | Groth16 over BN254 | No |
| 8 | Photon and proving key connections | TLS 1.3, any group | No |

## Limitations

1. **No runtime-authorized ring circuits.** `zopro-keys.lock` holds no `transfer_ring`, `transfer_ring_authority` or `merge_ring` key, so the server does not serve them.
2. **No forester circuits.** The server does not prove nullifier tree batch updates.
3. **No queued proving.** The server proves inside the request and keeps no jobs. `prove status` always answers 404.
4. **Nitro and local only.** The server runs in an AWS Nitro Enclave or, for tests, in `local` mode. It does not run on dstack or with a GPU.
5. **Spent UTXOs are visible to the provider.** Photon sees which commitments and nullifiers a request asks for.
6. **The attestation does not cover the attester key.** A client learns the attester public key from `proving-keys`. The response proves that the key is the enclave's only when the client requests `proving-keys` encrypted.
7. **Attester rotation needs a program upgrade.** The program holds the attester public key as a constant.
8. **A replayed request is proved again.** The server keeps no record of requests, so resending a captured ciphertext costs a proof. The replayer cannot read the answer.
9. **X-Wing in HPKE is a draft.** `HPKE_KEM_ID` is requested, not assigned, and HPKE libraries follow different versions of the draft. Server and clients must pass the same test vectors.
10. **The attester key's KMS policy stays mutable.** The key outlives every image, so its policy changes with each release to list the images it serves. Whoever can change that policy decides which images sign proofs.

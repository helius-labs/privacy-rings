# Post-quantum encryption

The default confidential encryption becomes symmetric: an output is encrypted with
AES-256-CTR under a 32-byte pair secret that the sender and the recipient share.
The pair secret is shared separately from the output, in a one-time ML-KEM key
exchange published on Solana. A pair secret covers one direction, from one sender
to one recipient. For an unregistered recipient, the decryption service issues a
per-transaction 32-byte `utxo_key` directly in place of `tx_key`.

## Properties

1. **Scheme agnostic.** Symmetric UTXO encryption and separate key exchange. The key exchange can switch independently. 
2. **Security.** AES-256 NIST category 5.  ML-KEM-768: NIST category 3. ML-KEM-1024: NIST category 5.
3. **Per-transaction keys.** One `tx_key` (or enclave-issued `utxo_key`) per owner per transaction, one AES key
 per slot. The sender can decrypt all transaction outputs.

## Table of contents

- [Properties](#properties)
- [Flows](#flows)
  - [1. First payment](#1-first-payment)
  - [2. Later payment](#2-later-payment)
  - [3. Reverse payment](#3-reverse-payment)
  - [4. Wallet restore](#4-wallet-restore)
  - [5. Payment to an unregistered recipient](#5-payment-to-an-unregistered-recipient)
- [Key exchange](#key-exchange)
  - [View root v2](#view-root-v2)
  - [Key exchange message](#key-exchange-message)
- [ConfidentialAes](#confidentialaes)
  - [Sender recovery of enclave-issued keys](#sender-recovery-of-enclave-issued-keys)
- [Registry program](#registry-program)
  - [`publish_event`](#publish_event)
- [Indexer](#indexer)
  - [`getKeyExchanges`](#getkeyexchanges)
- [Limitations](#limitations)
- [TODO](#todo)

## Flows

### 1. First payment

The sender has not sent a key exchange to the recipient.

1. The sender fetches the recipient's registry record with
[`getUserRecords`](spec.md#getuserrecords) and reads its ML-KEM public key.
2. The sender derives the [pair secret](#view-root-v2) and builds the
[key exchange message](#key-exchange-message).
3. The sender publishes the message as a message of the transfer or with
[`publish_event`](#publish_event) before it.
4. The sender encrypts the outputs with [`ConfidentialAes`](#confidentialaes) and
sends the transfer.
5. The recipient fetches the message and the outputs by its owner tag, decrypts
the pair secret and stores it.
6. The recipient decrypts the outputs and checks each against its UTXO hash.

Properties:

1. Public: the sender's owner, the recipient's owner tag and the ML-KEM scheme.
2. Private: the pair secret and the output plaintexts.

### 2. Later payment

The sender has sent a key exchange to the recipient.

1. The sender confirms the key exchange with
[`getKeyExchanges`](#getkeyexchanges) and derives the pair secret.
2. The sender encrypts the outputs with [`ConfidentialAes`](#confidentialaes) and
sends the transfer.
3. The recipient fetches the outputs by its owner tag, decrypts them with the
stored pair secret and checks each against its UTXO hash.

The sender's change outputs use the pair secret for its own owner tag and need
no key exchange.

### 3. Reverse payment

The recipient pays the sender. It follows [first payment](#1-first-payment) with
the roles swapped and its own pair secret.

### 4. Wallet restore

1. The wallet derives `view_root_v2` and `ml_kem_seed` from its
[`derivation_seed`](spec.md#derivation-seed).
2. For outputs it sent to registered recipients, the wallet derives each pair
secret again.
3. For outputs it sent to unregistered recipients via the decryption service,
the wallet decrypts the `utxo_key` entries it encrypted to itself in its sender
ciphertext (see [Sender recovery of enclave-issued keys](#sender-recovery-of-enclave-issued-keys)).
4. For outputs it received, the wallet fetches its key exchange messages with
[`getKeyExchanges`](#getkeyexchanges) and decrypts each pair secret.

### 5. Payment to an unregistered recipient

The recipient has no registry record (no ML-KEM public key on Solana).

1. The sender checks [`getUserRecords`](spec.md#getuserrecords) and confirms the
recipient is unregistered.
2. The sender requests `EncryptionKeys` from the decryption service for every
unregistered recipient in the transaction in one call (1 to 16 distinct Solana
addresses), receiving one 16-byte `salt` and, per recipient, a 32-byte
`utxo_key` and `nullifier_public_key`.
3. The sender uses the returned `salt` as the transaction's `salt`. All outputs
in the transaction — sender change, registered recipients, and unregistered
recipients — share that `salt`.
4. For each unregistered recipient, the sender encrypts its outputs with
[`ConfidentialAes`](#confidentialaes) using `utxo_key` in place of `tx_key` and
sets `owner_tag = recipient_address`.
5. The sender encrypts the issued `(owner_tag, utxo_key)` entries to itself in
its sender ciphertext so it can recover those sent outputs later.
6. If the transaction fails and is rebuilt (same `first_nullifier`), the sender
requests fresh `EncryptionKeys` so `salt` and `utxo_key` are never reused.
7. The recipient syncs by querying outputs tagged with its Solana address,
authorizing `Decrypt` at the decryption service (which re-derives `utxo_key`
from its seed, the owner's address, and `salt`), verifying each UTXO commitment,
and spending with the returned `nullifier_secret`.

Properties:

1. Public: the recipient's owner tag, the transaction `salt`, and the UTXO
ciphertexts (no `KeyExchangeMessage` is published).
2. Private: each `utxo_key` and the output plaintexts (provided client ↔
decryption-service transport uses PQ encryption).

## Key exchange

### View root v2

`view_root_v2` is the root of the post-quantum viewing secrets. It is derived with
HKDF over SHA3-512 from the [`derivation_seed`](spec.md#derivation-seed) and is
64 bytes.

```
view_root_v2 := HKDF-Extract(salt="TSPP/view_root/ml-kem/v2", IKM=derivation_seed)
ml_kem_seed  := HKDF-Expand(view_root_v2, "TSPP/ml-kem/seed/v1", L=64)
pair_secret  := HKDF-Expand(view_root_v2, "TSPP/ml-kem/pair/send/v1" || recipient_owner_tag, L=32)
```

`derivation_seed` is the signature the nullifier and viewing keys derive from. The
wallet signs the off-chain encoding of the payload `"TSPP/derive/v1"` selected by
the record's `derivation_version`:

```
derivation_seed := Ed25519_sign(signing_sk, derivation_message(version))

OffchainV0: "\xffsolana offchain" || version=0 || application_domain || format=0 ||
            signer_count=1 || signing_pk || u16_le(payload_len) || payload
OffchainV1: "\xffsolana offchain" || version=1 || signer_count=1 || signing_pk || payload

application_domain := SHA-256("TSPP/derive/v1")
```

An attacker who recovers the Ed25519 signing scalar from the public key cannot
reproduce `derivation_seed`: the signature's nonce depends on the secret key's
hash prefix, which the public key does not reveal.

### Key exchange message

```rust
enum KemScheme {
    MlKem768 = 0,
    MlKem1024 = 1,
}

struct KeyExchangeMessage {
    scheme: KemScheme,
    kem_ciphertext: Vec<u8>,
    encrypted_pair_secret: [u8; 48],
}

struct KeyExchangePlaintext {
    pair_secret: [u8; 32],
}
```


| `scheme`    | `kem_ciphertext` | Message     |
| ----------- | ---------------- | ----------- |
| `MlKem768`  | 1,088 bytes      | 1,139 bytes |
| `MlKem1024` | 1,568 bytes      | 1,619 bytes |


`kem_ciphertext` has a `u16` length prefix. `scheme` is encoded as a single
byte (`0` for `MlKem768`, `1` for `MlKem1024`). A reader rejects a message whose
`kem_ciphertext` length does not match its `scheme`. The message's view tag is
`recipient_owner_tag`.

```
(kem_ciphertext, shared_secret) = scheme.Encaps(recipient_ml_kem_pk)
okm                   = HKDF-SHA3-512(salt = kem_ciphertext, IKM = shared_secret,
                                      info = "TSPP/ml-kem/pair/wrap/v1" || scheme:u8 || recipient_owner_tag, L = 44)
encrypted_pair_secret = AES-256-GCM(key = okm[0..32], nonce = okm[32..44], aad = ∅, KeyExchangePlaintext)   // 32 B ciphertext || 16 B tag
```

The recipient decapsulates `kem_ciphertext` with its ML-KEM secret key and rejects
the message if AES-256-GCM decryption fails.

## ConfidentialAes

`ConfidentialAes` encrypts the [Transfer](spec.md#transfer) plaintexts with
AES-256-CTR. It replaces the ECDH input of the
[AES key derivation](spec.md#aes-key-derivation) with a per-transaction key
derived from the pair secret (or, for an unregistered recipient, the 32-byte
`utxo_key` issued by the decryption service).

Per ciphertext slot `i`:

```
tx_key        = HKDF-SHA3-512(salt = first_nullifier, IKM = pair_secret,
                              info = "TSPP/aes/tx_key" || owner_tag, L = 32)   // registered recipients & sender change
// For an unregistered recipient paid via the decryption service, set tx_key = utxo_key directly.

okm           = HKDF-SHA3-512(salt = ∅, IKM = tx_key,
                              info = "TSPP/aes/tx" || salt[16] || u32_be(i), L = 44)
key           = okm[0..32]
nonce         = okm[32..44]
counter_start = nonce || 0x00000002
ciphertext    = AES-256-CTR(key, counter_start, plaintext)
```

Wire and key-usage rules:

1. **No viewing public keys on wire.** Unlike X25519 `Confidential`, a
`ConfidentialAes` transaction has no transaction-level `tx_viewing_pk` and no
per-slot 33-byte embedded `viewing_pk`. Each slot is indexed by `owner_tag`.
2. **Counter start.** AES-256-CTR starts at `nonce || 0x00000002`, matching
`spr-keypair`'s `ctr_apply` and the decryption service spec.
3. **Transaction `salt`.** `salt` is 16 bytes. When paying registered
recipients only, the sender draws a fresh 16-byte CSPRNG `salt` for every
transaction build (including rebuilds after failure). When paying one or more
unregistered recipients, `salt` is the 16-byte `salt` returned by the
decryption service's single `EncryptionKeys` call for that transaction.
4. **Sender change and mixed transfers.** The sender ciphertext uses the
sender's own `pair_secret` and `owner_tag`. Sharing the enclave-returned `salt`
with sender change or registered-recipient slots does not expose them to the
enclave because the enclave does not hold those `pair_secret`s.
5. **Unauthenticated cipher.** AES-256-CTR has no authentication tag; every
wallet must recompute each decoded UTXO's commitment and discard any that does
not match the on-chain hash.

**Transaction key:** `tx_key` (or `utxo_key`) opens one owner's slots in one
transaction. Disclosing a transaction takes the `tx_key` of each owner in it.

### Sender recovery of enclave-issued keys

Because an enclave-issued `utxo_key` depends on the enclave's seed and random
`salt`, a sender cannot re-derive it from `view_root_v2` during
[wallet restore](#4-wallet-restore). Whenever a transaction includes
decryption-service recipients, the sender encrypts the list of issued keys
inside its own sender ciphertext (encrypted under the sender's own
`ConfidentialAes` `tx_key`):

```rust
struct IssuedUtxoKey {
    owner_tag: [u8; 32],
    utxo_key: [u8; 32],
}
```

During wallet restore, the sender decrypts its own sender slot first, recovers
each `(owner_tag, utxo_key)`, and uses them to decrypt the unregistered
recipients' slots in that transaction.

## Registry program

### `publish_event`

Publishes a key exchange message as an event. Access: the sender's owner signs.

```rust
struct KeyExchangeEvent {
    sender: Address,
    recipient_owner_tag: [u8; 32],
    message: KeyExchangeMessage,
}
```

The program sets `sender` to the signer and emits the event. It does not check
`message`.

## Indexer

Photon indexes a key exchange from both sources as one record. `sender` is the
owner that signed the transfer or the `publish_event` instruction.

### `getKeyExchanges`

Returns the key exchanges that match `sender`, `recipient_owner_tag`, or both.

```rust
struct GetKeyExchangesRequest {
    sender: Option<Address>,
    recipient_owner_tag: Option<[u8; 32]>,
    pagination_token: Option<String>,
    limit: Option<u32>,
    min_context_slot: Option<u64>,
}

type GetKeyExchangesResponse = Page<KeyExchange>;

struct KeyExchange {
    slot: u64,
    tx_signature: Signature,
    sender: Address,
    recipient_owner_tag: [u8; 32],
    message: KeyExchangeMessage,
}
```

A request with neither `sender` nor `recipient_owner_tag` is rejected.

## Limitations

1. **No key replacement.** A recipient cannot replace its ML-KEM key, and a pair
secret never changes.
2. **Salt uniqueness.** Reusing `(tx_key, salt, slot)` or `(utxo_key, salt, slot)`
across two plaintexts leaks their XOR under AES-256-CTR. Every transaction build
or rebuild must use a fresh 16-byte `salt` (and fresh `EncryptionKeys` when
paying unregistered recipients).
3. **Ring deposits and merges.** `merge_transact` (`PoseidonCtrV1`) is already
symmetric under `nullifier_secret`; a post-quantum `RingDeposit` format is not
defined yet.

## TODO

1. Merge with  PR #670  and instead of a new x25519 key use  ML-KEM public key exclusively.
2. `publish_event`: decide whether it carries a key exchange only or is a general  
event instruction. -&gt; rename to signed event, and we should add a tag for the serialization in the transaction crate serialization so that it is unique and could be used as ciphertext of a dummy utxo.
3. `publish_event` could be agnostic to anonymity or not if we sign inside the ciphertext and just disclose the recipient. Then you see key exchange from x to y. and the ciphertext can include a return tag so that the y to x exchange does not reveal the counterparty.
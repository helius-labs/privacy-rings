# Post-quantum encryption

Confidential outputs use AES-256-CTR. The sender selects the encryption scheme
from the recipient's registry record.

Registered V2 recipients receive a 32-byte pair secret through a one-time
ML-KEM key exchange published on Solana. Each pair secret covers one direction,
from one sender to one recipient. Unregistered recipients receive transaction
keys through a decryption service.

## Properties

1. **Key exchange scheme agnostic.** The key exchange scheme can change
   independently of the output encryption scheme.
2. **Security.** AES-256 NIST category 5. ML-KEM-768 NIST category 3.
   ML-KEM-1024 NIST category 5. ML-KEM-512 (NIST category 1) is reserved and
   not registered.
3. **Per-transaction keys.** One key per recipient per transaction, one AES
   key per ciphertext slot.
4. **Sender recovery.** The sender can decrypt all transaction outputs from
   its view root without contacting the recipient or the decryption service.

## Table of contents

- [Properties](#properties)
- [Flows](#flows)
  - [1. First payment](#1-first-payment)
  - [2. Later payment](#2-later-payment)
  - [3. Reverse payment](#3-reverse-payment)
  - [4. Wallet restore](#4-wallet-restore)
- [Key exchange](#key-exchange)
  - [View root v2](#view-root-v2)
  - [ML-KEM key generation](#ml-kem-key-generation)
  - [Viewing scheme](#viewing-scheme)
  - [Key exchange message](#key-exchange-message)
    - [Serialization](#serialization)
  - [Application keys](#application-keys)
- [Output encryption](#output-encryption)
  - [AES-256-CTR](#aes-256-ctr)
  - [ConfidentialAes](#confidentialaes)
  - [DecryptionServiceAes](#decryptionserviceaes)
  - [Transaction disclosure](#transaction-disclosure)
- [Transaction size](#transaction-size)
- [Registry program](#registry-program)
  - [Registry record V2](#registry-record-v2)
  - [`register_v2`](#register_v2)
  - [`publish_key_exchange`](#publish_key_exchange)
- [Indexer](#indexer)
  - [API versioning](#api-versioning)
  - [`ShieldedTransaction`](#shieldedtransaction)
  - [`getShieldedTransactionsByTags`](#getshieldedtransactionsbytags)
  - [`getEncryptedUtxosByTags`](#getencryptedutxosbytags)
  - [`getUserRecords`](#getuserrecords)
  - [`getKeyExchanges`](#getkeyexchanges)
- [Limitations](#limitations)

## Flows

### 1. First payment

The sender has not sent a key exchange to the recipient.

1. The sender [selects the encryption scheme](#output-encryption) using
   [`/v2/spr/getUserRecords`](#getuserrecords). Only a V2 record requires the
   following key exchange. The sender reads the ML-KEM public key from it.
2. The sender derives the [pair secret](#view-root-v2) and builds the
[key exchange message](#key-exchange-message).
3. The sender publishes the message as a message of the transfer or with
[`publish_key_exchange`](#publish_key_exchange) before it.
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

### 3. Reverse payment

The recipient pays the sender. It follows [first payment](#1-first-payment) with
the roles swapped and its own pair secret.

### 4. Wallet restore

1. The wallet derives viewing and nullifier secrets for both `OffchainV0` and
   `OffchainV1`, independently of the current registry record. It derives
   `view_root_v2` and `ml_kem_seed` from the `OffchainV1` derivation seed.
2. The wallet selects the corresponding keys by ciphertext scheme.
3. For `ConfidentialAes` outputs it sent, the wallet derives each pair secret again.
4. For `ConfidentialAes` outputs received from others, the wallet fetches
   [`getKeyExchanges`](#getkeyexchanges) and decrypts each pair secret.
5. For `DecryptionServiceAes` outputs it sent, the wallet derives `sender_key`
   and unwraps each `utxo_key` without contacting the service.
6. For `DecryptionServiceAes` outputs it received from others, the wallet
   requests decryption from the decryption service and retrieves the nullifier
   secret required to spend those outputs. The wallet still needs this secret
   after the recipient registers a V2 account.

The wallet checks each plaintext against its UTXO hash, including plaintexts
returned by the service.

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
wallet signs the off-chain encoding of the payload `"TSPP/derive/v1"` using
`OffchainV0` for V1 keys and `OffchainV1` for V2 keys. Wallet restore derives
both independently of the registry.

```
derivation_seed := Ed25519_sign(signing_sk, derivation_message(derivation_version))

OffchainV0: "\xffsolana offchain" || version=0 || application_domain || format=0 ||
            signer_count=1 || signing_pk || u16_le(payload_len) || payload
OffchainV1: "\xffsolana offchain" || version=1 || signer_count=1 || signing_pk || payload

application_domain := SHA-256("TSPP/derive/v1")
```

An attacker who recovers the Ed25519 signing scalar from the public key cannot
reproduce `derivation_seed`: the signature's nonce depends on the secret key's
hash prefix, which the public key does not reveal.

### ML-KEM key generation

The wallet derives the ML-KEM keypair deterministically from the 64-byte
[`ml_kem_seed`](#view-root-v2) using `ML-KEM.KeyGen_internal` (FIPS 203).

```
d := ml_kem_seed[0..32]
z := ml_kem_seed[32..64]

(ml_kem_pk, ml_kem_sk) := scheme.KeyGen_internal(d, z)
```

The wallet selects `MlKem768` (the default) or `MlKem1024` at registration.
Every parameter set uses the same seed.

During restore, the wallet reconstructs the keypair for the `scheme` specified
in each [key exchange message](#key-exchange-message) without a registry lookup.

### Viewing scheme

Every viewing public key opens with a one-byte `ViewingScheme` tag. The tag
fixes the key's length, its key version and, for ML-KEM, the length of a key
exchange ciphertext. One tag space covers X25519 and ML-KEM, so a reader
parses any viewing key or key exchange by its first byte.

```rust
enum ViewingScheme {
    X25519 = 4,
    MlKem512 = 5,
    MlKem768 = 6,
    MlKem1024 = 7,
}
```

| Tag | Scheme | Key version | Public key (bytes, with tag) | KEM ciphertext (bytes) | NIST category | Status |
|---:|---|---|---:|---:|---:|---|
| 4 | `X25519` | V1 | 33 | — | — | V1 addresses |
| 5 | `MlKem512` | V2 | 801 | 768 | 1 | Reserved |
| 6 | `MlKem768` | V2 | 1,185 | 1,088 | 3 | Default |
| 7 | `MlKem1024` | V2 | 1,569 | 1,568 | 5 | Supported |

`X25519 = 4` is fixed: V1 addresses encode their viewing key as `4 || u`, and
circuits hash that encoding with `hash_bytes_33`. The value is the SEC1
uncompressed-point prefix of the earlier P-256 viewing key; the owner identity
tag `0x53` stays clear of `0x02..=0x04` for the same reason. The ML-KEM tags
follow in order of security category.

`MlKem512` is reserved so the enum covers every FIPS 203 parameter set.
Wallets do not select it and the registry rejects it. A later version can admit
it without a new tag.

### Key exchange message

```rust
enum KemCiphertext {
    MlKem512([u8; 768]),
    MlKem768([u8; 1088]),
    MlKem1024([u8; 1568]),
}

struct KeyExchangeMessage {
    kem_ciphertext: KemCiphertext,
    encrypted_pair_secret: [u8; 48],
}

struct KeyExchangePlaintext {
    pair_secret: [u8; 32],
}
```

`KemCiphertext` encodes the recipient key's [`ViewingScheme`](#viewing-scheme)
tag followed by the raw ML-KEM ciphertext without a length prefix. The
ciphertext uses the parameter set of the recipient's registered key. `X25519`
has no key exchange.

The `scheme` in the HKDF info is the same tag byte. It binds the wrap to the
parameter set, so a ciphertext cannot be read back as one of another set.

```
(kem_ciphertext, shared_secret) = scheme.Encaps(recipient_ml_kem_pk)
okm                   = HKDF-SHA3-512(salt = kem_ciphertext, IKM = shared_secret,
                                      info = "TSPP/ml-kem/pair/wrap/v1" || scheme || sender || recipient_owner_tag, L = 44)
encrypted_pair_secret = AES-256-GCM(okm[0..32], okm[32..44], KeyExchangePlaintext)   // 32 B ciphertext || 16 B tag
```

`sender` is the 32-byte Solana public key of the owner that signed the transfer
or `publish_key_exchange` instruction. For confidential transactions,
`sender_owner_tag = sender`.

The recipient decapsulates `kem_ciphertext` with its ML-KEM secret key and rejects
the message if AES-256-GCM decryption fails.

**Duplicate exchanges.** The sender may publish multiple key exchanges for the
same recipient. Each exchange yields the same deterministic pair secret.

#### Serialization

A transfer carries the key exchange as a message with `view_tag = recipient_owner_tag`.
The outer scheme byte is `EncryptedScheme::KeyExchange = 15`. The next byte
is the [sender index](#shieldedtransaction).

```
body = scheme || kem_ciphertext || encrypted_pair_secret
data = Borsh(OutputDataEncoding::Encrypted(15 || sender_index || body))
```

| Body field | Bytes | Description |
|---|---:|---|
| `scheme` | 1 | `ViewingScheme` tag: `MlKem512 = 5`, `MlKem768 = 6`, `MlKem1024 = 7` |
| `kem_ciphertext` | 768, 1,088 or 1,568 | ML-KEM ciphertext |
| `encrypted_pair_secret` | 48 | 32-byte ciphertext and 16-byte authentication tag |

| Scheme | Body (bytes) | With scheme byte and sender index | `data` (bytes) |
|---|---:|---:|---:|
| `MlKem512` | 817 | 819 | 824 |
| `MlKem768` | 1,137 | 1,139 | 1,144 |
| `MlKem1024` | 1,617 | 1,619 | 1,624 |

A reader:

1. Reads `scheme` and rejects `X25519` (4) and every tag other than 5, 6 and 7
   as an unknown scheme.
2. Requires the body to be exactly `1 + kem_ciphertext_len(scheme) + 48`
   bytes, rejecting a shorter or longer body.
3. Decapsulates with the keypair of `scheme`, derived from the view root
   without a registry lookup, and rejects the message if AES-256-GCM
   decryption fails.

### Application keys

An application can establish a symmetric key with the holder of an ML-KEM
viewing key for its own encryption. The protocol does not use these keys.

```
(kem_ciphertext, shared_secret) = scheme.Encaps(recipient_ml_kem_pk)
key = HKDF-SHA3-512(salt = kem_ciphertext, IKM = shared_secret,
                    info = "TSPP/ml-kem/encapsulate/v1" || scheme || context, L = 32)
```

`scheme` is the recipient key's [`ViewingScheme`](#viewing-scheme) tag. The
wallet library returns `kem_ciphertext`, without the tag, and `key`. It never
returns `shared_secret`. The fixed label keeps every application key distinct
from the keys of a [key exchange](#key-exchange-message), whatever the
`context`.

The application:

1. Chooses `context`. It starts with a label of the application and binds what
   the key is for. Every variable-length field carries its length.
2. Encrypts with an authenticated cipher. Decapsulation with another key,
   another `context` or a modified ciphertext yields an unrelated key, not an
   error.
3. Authenticates the sender by other means. Anyone can encapsulate to a public
   key.

## Output encryption

This section defines output encryption for confidential transactions. Anonymous
output formats are defined in the custom rings repository.

The sender selects the encryption scheme from the recipient's entry in a
successful [`/v2/spr/getUserRecords`](#getuserrecords) response.

- **No record (`None`).** Use `DecryptionServiceAes`. No key exchange is required.
- **V1 record.** Use `Confidential` with the registered X25519 public key.
- **V2 record.** Use `ConfidentialAes` with the pair secret shared through ML-KEM.

Change always uses `ConfidentialAes` and the sender's `OffchainV1` nullifier
public key, regardless of registration.

The wallet reads the scheme byte to select the output format and key source.

| Scheme | Byte | Key | Body |
|---|---:|---|---|
| `Confidential` | 3 | X25519 ECDH | `recipient_viewing_pk \|\| ciphertext` |
| `ConfidentialAes` | 14 | `tx_key` | `sender_index \|\| ciphertext` |
| `DecryptionServiceAes` | 16 | `utxo_key` | `sender_index \|\| encrypted_utxo_key \|\| ciphertext` |

`recipient_viewing_pk` is 33 bytes, [`sender_index`](#shieldedtransaction) is
one byte and `encrypted_utxo_key` is 32 bytes.

Every encrypted transfer carries a 16-byte transaction `salt`. All encrypted
outputs share that salt, including transfers that mix V1 and V2 recipients.
If any output uses X25519 encryption, `tx_viewing_pk` contains the transaction's
X25519 public key. Otherwise, `tx_viewing_pk` is `[0; 33]`.

A transaction may mix `ConfidentialAes` and `DecryptionServiceAes` outputs.
If any output uses `DecryptionServiceAes`, the service supplies the salt.
Otherwise, the sender draws the salt.

### AES-256-CTR

`ConfidentialAes` and `DecryptionServiceAes` use the same per-slot key derivation
to encrypt [Transfer](spec.md#transfer) plaintexts. For ciphertext slot `i` the
wallet computes

```
okm        = HKDF-SHA3-512(salt = ∅, IKM = key,
                           info = "TSPP/aes/tx" || salt || u32_be(i), L = 44)
aes_key    = okm[0..32]
nonce      = okm[32..44]
ciphertext = AES-256-CTR(aes_key, nonce, plaintext)
```

Slot numbering, counter initialization and plaintext verification follow
[AES key derivation](spec.md#aes-key-derivation).

### ConfidentialAes

```
tx_key = HKDF-SHA3-512(salt = first_nullifier, IKM = pair_secret,
                       info = "TSPP/aes/tx_key" || owner_tag, L = 32)
key    = tx_key
```

`pair_secret` is the sender's pair secret for the slot's owner tag. The sender
ciphertext uses the sender's own owner tag. The sender derives every `tx_key`
from its view root, so the output carries no wrapped key.

### DecryptionServiceAes

The decryption service issues one `utxo_key` per recipient per transaction.
It draws the `salt` published as the transaction salt.

```
key = utxo_key
```

The sender wraps the UTXO key in each output using the same `sender_key`
that encrypts its change outputs.

```
sender_key         = pair_secret(sender_owner_tag).tx_key(first_nullifier, sender_owner_tag)
mask               = HKDF-SHA3-512(salt = ∅, IKM = sender_key,
                                    info = "TSPP/aes/utxo_key" || salt || u32_be(i), L = 32)
encrypted_utxo_key = utxo_key XOR mask
```

The separate HKDF label keeps the wrapping mask distinct from the output
keystream even when the salt and slot coincide. Each slot for the same
recipient carries the same UTXO key wrapped with a different mask.

The sender derives the mask from its view root and transaction data without
contacting the service. It XORs `encrypted_utxo_key` with the mask, decrypts
the output and checks its UTXO hash. The wrap has no authentication tag.

### Transaction disclosure

| Scope | `ConfidentialAes` | `DecryptionServiceAes` |
|---|---|---|
| Sender-recipient pair across transactions | `pair_secret` | `tag_key` |
| One recipient in one transaction | `tx_key` | `utxo_key` |

Disclosing a `tx_key` or `utxo_key` opens only that recipient's slots in that
transaction.

## Transaction size

These estimates add up the [component sizes](#component-sizes). Sizes include
the full signed transaction with two inputs, one sender who also pays, one tree,
empty UTXO data and compact padding. Output 0 is change. Each additional output
has a distinct recipient.

The X25519 column is the legacy baseline. The exchange columns include
`ConfidentialAes` outputs and the indicated number of embedded exchanges.
Bold values exceed 4,096 bytes. A dash means there are too few recipients.

### ML-KEM-768

| Outputs | X25519 `Confidential` | `ConfidentialAes` | 1 key exchange | 2 key exchanges |
|---:|---:|---:|---:|---:|
| 1 | 808 | 776 | — | — |
| 2 | 965 | 901 | 2,079 | — |
| 3 | 1,122 | 1,026 | 2,204 | 3,382 |
| 4 | 1,279 | 1,151 | 2,329 | 3,507 |
| 8 | 1,907 | 1,651 | 2,829 | 4,007 |
| 9 | 2,064 | 1,776 | 2,954 | **4,132** |
| 16 | 3,163 | 2,651 | 3,829 | **5,007** |

### ML-KEM-1024

| Outputs | X25519 `Confidential` | `ConfidentialAes` | 1 key exchange | 2 key exchanges |
|---:|---:|---:|---:|---:|
| 1 | 808 | 776 | — | — |
| 2 | 965 | 901 | 2,559 | — |
| 3 | 1,122 | 1,026 | 2,684 | **4,342** |
| 4 | 1,279 | 1,151 | 2,809 | **4,467** |
| 8 | 1,907 | 1,651 | 3,309 | **4,967** |
| 9 | 2,064 | 1,776 | 3,434 | **5,092** |
| 16 | 3,163 | 2,651 | **4,309** | **5,967** |

### Component sizes

| Component | Bytes |
|---|---:|
| Fixed transaction overhead | 651 |
| `Confidential` output | 157 |
| `ConfidentialAes` output | 125 |
| `DecryptionServiceAes` output | 157 |
| ML-KEM-512 exchange | 858 |
| ML-KEM-768 exchange | 1,178 |
| ML-KEM-1024 exchange | 1,658 |

## Registry program

### Registry record V2

```rust
struct RecordV2 {
    version: u8,
    derivation_version: DerivationVersion,
    owner: Address,
    nullifier_pk: [u8; 32],
    ml_kem_pk: KemPublicKey,
    merge_encryption: MergeEncryptionScheme,
}

enum KemPublicKey {
    MlKem512([u8; 800]),
    MlKem768([u8; 1184]),
    MlKem1024([u8; 1568]),
}

enum DerivationVersion {
    OffchainV0 = 0,
    OffchainV1 = 1,
}
```

The first byte, `version`, serves as the account discriminator. In V2 the
second byte, `derivation_version`, selects the off-chain message format.
V1 records implicitly use `OffchainV0`.

`KemPublicKey` encodes the [`ViewingScheme`](#viewing-scheme) tag followed by
the raw ML-KEM encapsulation key without a length prefix: the same bytes as
the V2 viewing public key of a shielded address.

V1 and V2 use the same PDA derivation, so each owner has at most one record.
Senders select the encryption scheme from the recipient's record version.

A V2 record is permanent. Only `merge_encryption` can change.

### `register_v2`

The owner signs `register_v2` (instruction tag `3`) to create a V2 record
or upgrade a V1 record in place.

```rust
struct RegisterV2Request {
    nullifier_pk: [u8; 32],
    ml_kem_pk: KemPublicKey,
}
```

The wallet derives `nullifier_pk` and `ml_kem_pk` using `OffchainV1`.
The registry rejects a `KemPublicKey` tagged `X25519`, `MlKem512` or an
unknown scheme, a key whose length does not match its tag, and
`nullifier_pk >= Fr`. The sender validates the ML-KEM public key (the FIPS 203
encapsulation key check) before encapsulation.

1. **No record.** Create a V2 record with `merge_encryption = Disabled`.
2. **V1 record.** Resize the account in place and preserve `owner` and
   `merge_encryption`. The payer covers the additional rent.
3. **V2 record.** Reject the instruction.

On creation or upgrade, the registry stores the supplied keys and sets
`version = 2` and `derivation_version = OffchainV1`.

Migration is irreversible. A transaction can spend V1, V2 and decryption
service UTXOs together. For each input, the wallet uses the nullifier secret
from `OffchainV0`, `OffchainV1` or the decryption service, respectively, as
described in [Wallet restore](#4-wallet-restore).

Permissionless merging requires the registered `nullifier_pk`. After migration,
only V2 UTXOs are eligible for permissionless merging.

### `publish_key_exchange`

The sender's owner signs `publish_key_exchange` (instruction tag `4`).

```rust
struct PublishKeyExchangeRequest {
    recipient_owner_tag: [u8; 32],
    message: KeyExchangeMessage,
}

struct KeyExchangeEvent {
    sender: Address,
    recipient_owner_tag: [u8; 32],
    message: KeyExchangeMessage,
}
```

The `message` field uses the [serialized body](#serialization) directly,
without the outer scheme byte, `sender_index` or the `OutputDataEncoding` wrapper.

The program sets `sender` to the signer and emits the event. It does not
validate the message or modify registry state.

## Indexer

### API versioning

Methods with breaking request or response changes use `/v2/spr/`. Existing
`/v1/spr/` methods retain their request and response layouts. JSON-RPC
method names remain unchanged.

All methods defined in this section use `/v2/spr/`.

### `ShieldedTransaction`

Each `ShieldedTransaction` lists distinct `owner_signers` in the instruction's
account order, followed by the in-circuit `owner_pk` for `ConfidentialEddsa`.

Outputs (schemes 14 and 16) and embedded key exchanges (scheme 15) use a
zero-based `sender_index: u8` into `senders`. Readers reject out-of-range indices.

```
sender = transaction.senders[sender_index]
```

Photon returns an empty `senders` list for transactions indexed before sender
indexing was enabled. These transactions can only match output or message tags.

### `getShieldedTransactionsByTags`

```rust
type GetShieldedTransactionsByTagsResponse =
    Page<TransactionEvents<ShieldedTransaction>>;

struct ShieldedTransaction {
    slot: u64,
    tx_signature: Signature,
    event_index: Option<u16>,
    tx_viewing_pk: Option<X25519Pubkey>,
    salt: Option<[u8; 16]>,
    output_slots: Vec<RingsOutputSlot>,
    messages: Vec<RingsMessage>,
    nullifiers: Vec<Hash>,
    senders: Vec<Address>,
    proofless: bool,
    ring_config: Option<Address>,
    ring_program_id: Option<Address>,
}
```

`getShieldedTransactionsByNullifiers` returns the same paginated response.
`getShieldedTransactionsBySignature` uses the same event layout inside
`transactions[].transaction`.

Photon returns a transaction if any requested tag matches one of the following:

1. An output's `view_tag`.
2. A message's `view_tag`.
3. A public key in `senders`.

Photon returns each matching transaction once, with all outputs, messages,
nullifiers and senders.

A wallet queries its owner public key to discover both incoming and outgoing
confidential transactions, including transactions without change.

### `getEncryptedUtxosByTags`

Each matching output includes the transaction context needed to decrypt it
without fetching the full transaction.

```rust
struct EncryptedUtxoMatch {
    slot: u64,
    tx_signature: Signature,
    output_slot: RingsOutputSlot,
    tx_viewing_pk: Option<X25519Pubkey>,
    salt: Option<[u8; 16]>,
    first_nullifier: Option<Hash>,
    ciphertext_index: u32,
    sender: Option<Address>,
}
```

`output_slot.payload` contains the ciphertext. `ciphertext_index` is its
[ciphertext ordinal](spec.md#aes-key-derivation) within the transfer.

For schemes 14 and 16, Photon resolves `sender_index` against the event's
[`senders`](#shieldedtransaction) and returns the referenced public key in
`sender`. For schemes without a sender index, `sender` is `None`.

### `getUserRecords`

`/v2/spr/getUserRecords` returns both V1 and V2 registry records. The request
and response ordering follow [`getUserRecords`](spec.md#getuserrecords).

```rust
enum Record {
    V1(RecordV1),
    V2(RecordV2),
}

struct GetUserRecordsResponse {
    context: Context,
    records: Vec<Option<Record>>,
}
```

Photon reads the first byte of each account to determine the record version.
It returns `None` for an owner without a registry record.

`/v1/spr/getUserRecords` retains its existing response format and returns
`None` for V2 accounts.

### `getKeyExchanges`

Photon resolves `sender` from [`sender_index`](#shieldedtransaction) for an
embedded exchange and from the signer for `publish_key_exchange`. Both
sources use the same record format.

Photon stores each exchange in a separate row in `key_exchanges`, including
duplicate exchanges. Each row contains `slot`, `tx_signature`, `event_index`,
`message_index`, `sender`, `recipient_owner_tag` and `message`. For both
sources, `message` contains the [serialized body](#serialization) directly.
Embedded exchanges omit the outer scheme byte, `sender_index` and the
`OutputDataEncoding` wrapper from storage.

Photon indexes the table by `(sender, slot)`, `(recipient_owner_tag, slot)`
and `(sender, recipient_owner_tag, slot)`.

`getKeyExchanges` returns the key exchanges that match `sender`, `recipient_owner_tag`, or both.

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

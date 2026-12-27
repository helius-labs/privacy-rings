import encodingVector from "../../../test-vectors/public_withdraw_encoding.json" with { type: "json" };
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { address, getAddressEncoder, getBase58Decoder } from "@solana/kit";
import { beforeAll, describe, expect, it, vi } from "vitest";

import { SprClient } from "../src/client/index.js";
import { initializePoseidon } from "../src/hasher/index.js";
import { getPublicWithdrawInstructionAsync } from "../src/instructions.js";
import {
  InstructionTag,
  NULLIFIER_TREE_HEIGHT,
  STATE_HEIGHT,
  encodePublicWithdrawInstructionData,
  type Bytes31,
  type Bytes32,
} from "../src/interface/index.js";
import { treeAddress } from "../src/interface/pda/index.js";
import { ZERO_NULLIFIER_PK } from "../src/interface/program.js";
import { NullifierKey, ShieldedKeypair, ShieldedPublicKey } from "../src/keypair/index.js";
import { zeroKeyNullifier } from "../src/keypair/nullifier-key.js";
import {
  Data,
  LocalShieldedKeys,
  SOL_MINT,
  Utxo,
  Wallet,
  type WalletUtxo,
} from "../src/transaction/index.js";
import { decryptTransactions } from "../src/transaction/wallet/sync.js";

const base58 = getBase58Decoder();
const addressEncoder = getAddressEncoder();
const PAYER = address("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi");
const OTHER_OWNER = address("8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR");
const RECIPIENT = address("8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR");
const MINT = address("So11111111111111111111111111111111111111112");
const TOKEN_PROGRAM = address("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const TREE = treeAddress(0);

function bytes32(fill: number): Bytes32 {
  return new Uint8Array(32).fill(fill) as Bytes32;
}

describe("publicWithdrawInstruction & shared wire vector", () => {
  it("matches the pinned Rust wire encoding SHA-256 byte-for-byte for SOL and SPL", async () => {
    const utxoPath = Array.from({ length: STATE_HEIGHT }, (_, i) =>
      bytes32(encodingVector.utxo_path_fill_start + i),
    );
    const nfPath = Array.from({ length: NULLIFIER_TREE_HEIGHT }, (_, i) =>
      bytes32(encodingVector.nullifier_low_path_fill_start + i),
    );
    const baseData = {
      amount: BigInt(encodingVector.amount),
      dataHash: bytes32(encodingVector.data_hash_fill),
      blinding: bytes32(encodingVector.blinding_fill),
      nullifierSecret: bytes32(encodingVector.nullifier_secret_fill),
      utxoLeafIndex: encodingVector.utxo_leaf_index,
      utxoTreeRootIndex: encodingVector.utxo_tree_root_index,
      utxoPath,
      nullifierLowValue: bytes32(encodingVector.nullifier_low_value_fill),
      nullifierNextValue: bytes32(encodingVector.nullifier_next_value_fill),
      nullifierLowPathIndex: BigInt(encodingVector.nullifier_low_path_index),
      nullifierTreeRootIndex: encodingVector.nullifier_tree_root_index,
      nullifierLowPath: nfPath,
    };

    const solEncoded = encodePublicWithdrawInstructionData({
      ...baseData,
      asset: { kind: "sol" },
    });
    expect(solEncoded).toHaveLength(encodingVector.sol_payload_len);
    expect(bytesToHex(sha256(solEncoded))).toBe(encodingVector.sol_payload_sha256);

    const splEncoded = encodePublicWithdrawInstructionData({
      ...baseData,
      asset: { kind: "spl", splInterfaceBump: encodingVector.spl_interface_bump },
    });
    expect(splEncoded).toHaveLength(encodingVector.spl_payload_len);
    expect(bytesToHex(sha256(splEncoded))).toBe(encodingVector.spl_payload_sha256);

    const solIx = await getPublicWithdrawInstructionAsync({
      payer: PAYER,
      owner: PAYER,
      tree: TREE,
      nullifier: bytes32(7),
      settlement: { kind: "sol", recipient: RECIPIENT },
      data: baseData,
    });
    expect(solIx.data?.[0]).toBe(InstructionTag.publicWithdraw);
    expect(solIx.data).toHaveLength(1 + encodingVector.sol_payload_len);
    expect(solIx.accounts).toHaveLength(8);
    expect(solIx.accounts?.[7]?.address).toBe(RECIPIENT);

    const splIx = await getPublicWithdrawInstructionAsync({
      payer: PAYER,
      owner: PAYER,
      tree: TREE,
      nullifier: bytes32(8),
      settlement: {
        kind: "spl",
        accounts: {
          mint: MINT,
          recipientTokenAccount: RECIPIENT,
          tokenProgram: TOKEN_PROGRAM,
        },
      },
      data: baseData,
    });
    expect(splIx.data?.[0]).toBe(InstructionTag.publicWithdraw);
    expect(splIx.data).toHaveLength(1 + encodingVector.spl_payload_len);
    expect(splIx.accounts).toHaveLength(11);
    // The settlement accounts follow transact's SPL withdrawal order.
    expect(splIx.accounts?.[7]?.address).toBe(MINT);
    expect(splIx.accounts?.[9]?.address).toBe(RECIPIENT);
    expect(splIx.accounts?.[10]?.address).toBe(TOKEN_PROGRAM);
  });
});

/** An indexer that answers one state and one non-inclusion proof for `hash` and `nullifier`. */
function proofServer(hash: Bytes32, nullifier: Bytes32) {
  const methods: string[] = [];
  const fetchMock = vi.fn(async (_input: string | URL | Request, init?: RequestInit) => {
    const parsed = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as {
      id?: string | number;
      method?: string;
    };
    if (parsed.method !== undefined) methods.push(parsed.method);
    if (parsed.method === "getMerkleProofs") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: {
            context: { blockTime: 1, slot: 10 },
            proofs: [
              {
                leaf: base58.decode(hash),
                merkleContext: { tree: TREE, treeType: 0 },
                path: Array.from({ length: STATE_HEIGHT }, () => base58.decode(bytes32(0))),
                leafIndex: 3,
                root: base58.decode(bytes32(0x09)),
                rootSeq: 1,
                rootIndex: 4,
              },
            ],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (parsed.method === "getNonInclusionProofs") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: parsed.id,
          result: {
            context: { blockTime: 1, slot: 10 },
            proofs: [
              {
                leaf: base58.decode(nullifier),
                merkleContext: { tree: TREE, treeType: 1 },
                path: Array.from({ length: NULLIFIER_TREE_HEIGHT }, () =>
                  base58.decode(bytes32(0)),
                ),
                lowElement: base58.decode(bytes32(0)),
                lowElementIndex: 0,
                highElement: base58.decode(bytes32(0x2f)),
                highElementIndex: 1,
                root: base58.decode(bytes32(0x0a)),
                rootSeq: 1,
                rootIndex: 0,
              },
            ],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    throw new Error(`unexpected method: ${String(parsed.method)}`);
  });
  return { fetchMock, methods };
}

describe("SprClient.buildPublicWithdrawInstruction", () => {
  beforeAll(async () => {
    await initializePoseidon();
  });

  it("verifies locally, fetches proofs, and rejects invalid inputs before contacting indexer", async () => {
    const nullifierKey = NullifierKey.fromSecret(new Uint8Array(31).fill(0x06) as Bytes31);
    const otherNullifierKey = NullifierKey.fromSecret(new Uint8Array(31).fill(0x07) as Bytes31);
    const blinding = bytes32(0x05);
    const ownerPkBytes = new Uint8Array(addressEncoder.encode(PAYER)) as Bytes32;
    const utxoOwner = ShieldedPublicKey.fromEd25519(ownerPkBytes);
    const utxoValue = new Utxo({
      owner: utxoOwner,
      asset: SOL_MINT,
      amount: 2_000_000n,
      blinding,
    });
    const hash = utxoValue.hash(nullifierKey.publicKey(), 0);
    const nullifier = nullifierKey.nullifier(hash, blinding);
    const utxo: WalletUtxo = {
      utxo: utxoValue,
      outputContext: { hash, tree: TREE, leafIndex: 3n },
      nullifier,
      spent: false,
    };

    const { fetchMock, methods } = proofServer(hash, nullifier);

    const client = new SprClient({
      indexerUrl: "http://127.0.0.1:8784",
      fetch: fetchMock,
    });

    const ix = await client.buildPublicWithdrawInstruction({
      utxo,
      secret: { kind: "wallet", nullifierKey },
      payer: PAYER,
      owner: PAYER,
      settlement: { kind: "sol", recipient: RECIPIENT },
    });
    expect(ix.data?.[0]).toBe(InstructionTag.publicWithdraw);
    expect(ix.data).toHaveLength(2_490);
    expect(methods.sort()).toEqual(["getMerkleProofs", "getNonInclusionProofs"]);

    const callsAfterValid = fetchMock.mock.calls.length;

    // Spent UTXO rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo: { ...utxo, spent: true },
        secret: { kind: "wallet", nullifierKey },
        payer: PAYER,
        owner: PAYER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "spent" },
    });

    // Wrong nullifier key rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo,
        secret: { kind: "wallet", nullifierKey: otherNullifierKey },
        payer: PAYER,
        owner: PAYER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "commitment_mismatch" },
    });

    // Wrong owner rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo,
        secret: { kind: "wallet", nullifierKey },
        payer: PAYER,
        owner: OTHER_OWNER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "owner_mismatch" },
    });

    // SPL settlement for SOL UTXO rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo,
        secret: { kind: "wallet", nullifierKey },
        payer: PAYER,
        owner: PAYER,
        settlement: {
          kind: "spl",
          accounts: {
            mint: MINT,
            recipientTokenAccount: RECIPIENT,
            tokenProgram: TOKEN_PROGRAM,
          },
        },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "asset_mismatch" },
    });

    // Ring UTXO rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo: { ...utxo, ringDataHash: bytes32(0x07) },
        secret: { kind: "wallet", nullifierKey },
        payer: PAYER,
        owner: PAYER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "ring_utxo" },
    });

    // UtxoData without dataHash rejected locally
    await expect(
      client.buildPublicWithdrawInstruction({
        utxo: {
          ...utxo,
          utxo: new Utxo({
            owner: utxoOwner,
            asset: SOL_MINT,
            amount: 2_000_000n,
            blinding,
            data: new Data([{ kind: "utxoData", bytes: new Uint8Array([1, 2, 3]) }]),
          }),
        },
        secret: { kind: "wallet", nullifierKey },
        payer: PAYER,
        owner: PAYER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "missing_data_hash" },
    });

    // None of the local pre-flight rejections hit the indexer.
    expect(fetchMock.mock.calls.length).toBe(callsAfterValid);
  });

  it("reveals the zero secret for a PDA owner and refuses a wallet key for it", async () => {
    const blinding = bytes32(0x05);
    const utxoValue = new Utxo({
      owner: ShieldedPublicKey.fromPda(OTHER_OWNER),
      asset: SOL_MINT,
      amount: 2_000_000n,
      blinding,
    });
    const hash = utxoValue.hash(ZERO_NULLIFIER_PK, 0);
    const nullifier = zeroKeyNullifier(hash, blinding);
    const utxo: WalletUtxo = {
      utxo: utxoValue,
      outputContext: { hash, tree: TREE, leafIndex: 3n },
      nullifier,
      spent: false,
    };
    const { fetchMock } = proofServer(hash, nullifier);
    const client = new SprClient({ indexerUrl: "http://127.0.0.1:8784", fetch: fetchMock });

    await expect(
      client.buildPublicWithdrawInstruction({
        utxo,
        secret: {
          kind: "wallet",
          nullifierKey: NullifierKey.fromSecret(new Uint8Array(31).fill(0x06) as Bytes31),
        },
        payer: PAYER,
        owner: OTHER_OWNER,
        settlement: { kind: "sol", recipient: RECIPIENT },
      }),
    ).rejects.toMatchObject({
      code: "CLIENT_INVALID_PUBLIC_WITHDRAW",
      details: { reason: "commitment_mismatch" },
    });
    expect(fetchMock).not.toHaveBeenCalled();

    const ix = await client.buildPublicWithdrawInstruction({
      utxo,
      secret: { kind: "pdaZero" },
      payer: PAYER,
      owner: OTHER_OWNER,
      settlement: { kind: "sol", recipient: RECIPIENT },
    });
    // tag(1) + asset kind(1) + amount(8) + data hash(32) + blinding(32), then the secret.
    expect(ix.data?.slice(74, 106)).toEqual(new Uint8Array(32));
  });

  it("records a withdrawal history row in Wallet sync for a spend-only public_withdraw", async () => {
    const keypair = ShieldedKeypair.generateV1();
    const keys = LocalShieldedKeys.fromKeypair(keypair);
    const wallet = new Wallet({ identity: keypair.shieldedAddress() });
    const blinding = bytes32(0x05);
    const utxoValue = new Utxo({
      owner: keypair.signingPublicKey(),
      asset: SOL_MINT,
      amount: 500_000n,
      blinding,
    });
    const hash = utxoValue.hash(keypair.v1().nullifierKey().publicKey(), 0);
    const nullifier = keypair.v1().nullifierKey().nullifier(hash, blinding);
    wallet._replace({
      ...wallet._state(),
      utxos: [
        {
          utxo: utxoValue,
          outputContext: { hash, tree: TREE, leafIndex: 0n },
          nullifier,
          spent: false,
        },
      ],
    });

    const report = await decryptTransactions({
      wallet,
      keys,
      transactions: [
        {
          slot: 55n,
          txSignature: "1111111111111111111111111111111111111111111111111111111111111111" as never,
          proofless: false,
          outputSlots: [],
          messages: [],
          nullifiers: [nullifier],
        },
      ],
    });

    expect(report.unparsedTransactions).toBe(0);
    expect(wallet.utxos().every((u) => u.spent)).toBe(true);
    const rows = wallet._state().transactions;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      kind: "publicWithdrawal",
      direction: "outbound",
      asset: SOL_MINT,
      amount: 500_000n,
    });
    keys.destroy();
  });
});

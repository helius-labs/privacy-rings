// Clone public programs and policy, then exercise the entire lifecycle with local-only signers.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import {
  Connection,
  Keypair,
  SystemProgram,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import * as squads from "@sqds/multisig";
import {
  program,
  programData,
  vault,
  multisigPda,
  loader,
  verifier,
  metadata,
  createProposal,
  shouldInitialize,
  recipe,
} from "./proposal.mjs";

const remote = process.env.MAINNET_RPC_URL || "https://api.mainnet-beta.solana.com";
const live = new Connection(remote, "confirmed");
const policy = await squads.accounts.Multisig.fromAccountAddress(live, multisigPda);
const actor = Keypair.generate(),
  member = actor.publicKey;
const adapter = Keypair.generate().publicKey;
const buffers = Array.from({ length: 3 }, () => Keypair.generate().publicKey);
const adapterFile = fileURLToPath(
  new URL("../../target/deploy/spp_slot_adapter.so", import.meta.url),
);
const binary = readFileSync(adapterFile);
const dir = mkdtempSync(join(tmpdir(), "spp-local-"));
const args = [
  "--quiet",
  "--ledger",
  join(dir, "ledger"),
  "--rpc-port",
  "18899",
  "--gossip-port",
  "18998",
  "--faucet-port",
  "18999",
  "--dynamic-port-range",
  "19000-19050",
  "--url",
  remote,
  "--bpf-program",
  adapter.toBase58(),
  adapterFile,
];
for (const id of [program, squads.PROGRAM_ID, verifier])
  args.push("--clone-upgradeable-program", id.toBase58());
function fixture(address, owner, data = Buffer.alloc(0)) {
  const file = join(dir, address + ".json");
  writeFileSync(
    file,
    JSON.stringify({
      pubkey: address,
      account: {
        owner,
        lamports: 10_000_000_000,
        executable: false,
        rentEpoch: 0,
        data: [data.toString("base64"), "base64"],
      },
    }),
  );
  args.push("--account", address.toBase58(), file);
}
fixture(
  multisigPda,
  squads.PROGRAM_ID,
  squads.accounts.Multisig.fromArgs({
    ...policy,
    threshold: 1,
    transactionIndex: 0,
    staleTransactionIndex: 0,
    members: [{ key: member, permissions: { mask: 7 } }],
  }).serialize()[0],
);
fixture(member, SystemProgram.programId);
fixture(vault, SystemProgram.programId);
// Use a small valid SBF binary in place of a release artifact.
for (const buffer of buffers)
  fixture(buffer, loader, Buffer.concat([Buffer.from([1, 0, 0, 0, 1]), vault.toBuffer(), binary]));
const validator = spawn("solana-test-validator", args, { stdio: "inherit" });
const connection = new Connection("http://127.0.0.1:18899", "confirmed");
async function send(build, expectFailure = false) {
  const latest = await connection.getLatestBlockhash();
  const tx = await build(latest.blockhash);
  tx.sign([actor]);
  const signature = await connection.sendTransaction(tx, { skipPreflight: expectFailure });
  for (let attempt = 0; attempt < 120; attempt++) {
    const { value } = await connection.getSignatureStatus(signature);
    if (value && value.confirmationStatus !== "processed") {
      if (expectFailure) {
        assert.ok(value.err);
        const result = await connection.getTransaction(signature, {
          maxSupportedTransactionVersion: 0,
        });
        const logs = result.meta.logMessages.join("\n");
        assert.ok(logs.includes(`Program ${loader} success`), logs);
        assert.ok(logs.includes(`Program ${verifier} failed`), logs);
      } else assert.equal(value.err, null);
      return;
    }
    await sleep(250);
  }
  throw Error("Timed out waiting for " + signature);
}
function sendInstruction(instruction, expectFailure = false) {
  return send(
    (recentBlockhash) =>
      new VersionedTransaction(
        new TransactionMessage({
          recentBlockhash,
          payerKey: member,
          instructions: [instruction],
        }).compileToV0Message(),
      ),
    expectFailure,
  );
}
try {
  for (let i = 0; i < 90; i++) {
    await sleep(500);
    assert.equal(validator.exitCode, null);
    if (await connection.getSlot().catch(() => 0)) break;
  }
  assert.notEqual(
    await connection.getGenesisHash(),
    "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
  );
  for (const [i, buffer] of buffers.entries()) {
    const transactionIndex = BigInt(i + 1),
      commit = String(i).repeat(40),
      initialize = i !== 1;
    const common = { multisigPda, transactionIndex, member };
    await send((blockhash) =>
      createProposal({
        creator: member,
        transactionIndex,
        blockhash,
        buffer,
        adapter,
        commit,
        initialize,
      }),
    );
    await sendInstruction(squads.instructions.proposalApprove(common));
    const execute = (await squads.instructions.vaultTransactionExecute({ ...common, connection }))
      .instruction;
    if (i === 2) {
      // A stale proposal that tries to initialize again must roll back the upgrade.
      const addresses = [programData(program), metadata, buffer];
      const before = await connection.getMultipleAccountsInfo(addresses);
      await sendInstruction(execute, true);
      assert.deepEqual(await connection.getMultipleAccountsInfo(addresses), before);
      console.log("Verified rollback on duplicate initialization");
      continue;
    }
    await sendInstruction(execute);
    const [data, pda] = await connection.getMultipleAccountsInfo([programData(program), metadata]);
    assert.equal(shouldInitialize(pda), false);
    assert.deepEqual(data.data.subarray(45, 45 + binary.length), binary);
    assert.deepEqual(
      pda.data.subarray(72, -1),
      Buffer.concat([recipe(commit, initialize).subarray(8), data.data.subarray(4, 12)]),
    );
    console.log(
      initialize ? "Created" : "Updated",
      "at deployment slot",
      data.data.readBigUInt64LE(4),
    );
  }
} finally {
  if (validator.exitCode === null && validator.signalCode === null) {
    const stopped = new Promise((resolve) => validator.once("exit", resolve));
    validator.kill();
    await stopped;
  }
  rmSync(dir, { recursive: true, force: true });
}

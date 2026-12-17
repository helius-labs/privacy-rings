import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Keypair, VersionedTransaction } from "@solana/web3.js";
import * as squads from "@sqds/multisig";
import {
  createProposal,
  loader,
  metadata,
  program,
  programData,
  shouldInitialize,
  recipe,
  upgradeInstructions,
  vault,
  verifier,
} from "./proposal.mjs";

const random = () => Keypair.generate().publicKey;
const input = { adapter: random(), buffer: random(), commit: "a".repeat(40), initialize: true };

test("upgrade precedes slot adapter, with the vault as signer and spill recipient", () => {
  const [upgrade, publish] = upgradeInstructions(input);
  assert.equal(upgrade.programId, loader);
  assert.equal(upgrade.data.readUInt32LE(), 3);
  assert.deepEqual(
    upgrade.keys.slice(0, 4).map((k) => k.pubkey),
    [programData(program), program, input.buffer, vault],
  );
  assert.equal(upgrade.keys[6].pubkey, vault);
  assert.ok(upgrade.keys[6].isSigner);
  assert.equal(publish.programId, input.adapter);
  assert.equal(publish.keys[5].pubkey, verifier);
  assert.equal(publish.keys[0].pubkey, metadata);
  assert.equal(metadata.toBase58(), "CKVnWP7A7f1vwxvkkXiV5wbsFLpcajBwb1mCCdZbZYM9");
  assert.equal(vault.toBase58(), "CuZ42BsoBcLaNTUboJpGhekGmrYMZ7sRhwVki4frz1FB");
});

test("both recipes match pinned release settings and omit the slot until execution", () => {
  const build = readFileSync(new URL("../build-verifiable.sh", import.meta.url), "utf8");
  const init = recipe(input.commit, true),
    update = recipe(input.commit, false);
  assert.equal(init.subarray(0, 8).toString("hex"), "afaf6d1f0d989bed");
  assert.equal(update.subarray(0, 8).toString("hex"), "dbc858b09e3ffd7f");
  assert.deepEqual(init.subarray(8), update.subarray(8));
  assert.ok(init.includes(build.match(/^image=(.+)$/m)[1]));
  assert.ok(init.includes(build.match(/--cargo-build-sbf-args='([^']+)'/)[1]));
  assert.ok(init.toString().endsWith("bpf-entrypoint"));
  assert.throws(() => recipe("HEAD", true));
});

test("one v0 packet creates the vault transaction and proposal without a vote", () => {
  const signer = Keypair.generate();
  const tx = createProposal({
    ...input,
    creator: signer.publicKey,
    transactionIndex: 8n,
    blockhash: random().toBase58(),
  });
  tx.sign([signer]);
  assert.ok(tx.serialize().length <= 1232);
  const { message } = VersionedTransaction.deserialize(tx.serialize());
  assert.equal(message.header.numRequiredSignatures, 1);
  assert.equal(message.compiledInstructions.length, 2);
  for (const ix of message.compiledInstructions)
    assert.ok(message.staticAccountKeys[ix.programIdIndex].equals(squads.PROGRAM_ID));
});

test("reject malformed metadata instead of proposing an update", () => {
  assert.equal(shouldInitialize(null), true);
  const data = Buffer.alloc(100);
  program.toBuffer().copy(data, 8);
  vault.toBuffer().copy(data, 40);
  assert.throws(
    () => shouldInitialize({ owner: verifier, data }),
    /Unexpected verification account/,
  );
});

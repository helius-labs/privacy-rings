import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { Connection, PublicKey, SystemProgram, VersionedTransaction } from "@solana/web3.js";
import * as squads from "@sqds/multisig";
import {
  createProposal,
  program,
  programData,
  loader,
  vault,
  multisigPda,
  metadata,
  verifier,
  recipe,
} from "./proposal.mjs";

const [phase, artifact, bufferAddress, commit, adapterAddress, member, output, signedFile] =
  process.argv.slice(2);
const connection = new Connection(process.env.MAINNET_RPC_URL, "confirmed");
const adapter = new PublicKey(adapterAddress),
  creator = new PublicKey(member),
  buffer = new PublicKey(bufferAddress);
const binary = readFileSync(artifact);
const artifactSha256 = createHash("sha256").update(binary).digest("hex");
check(
  readFileSync(artifact + ".release", "utf8").trim() === commit + " " + artifactSha256,
  "Release record does not match the commit and artifact. Rebuild with tools/build-verifiable.sh.",
);
const helper = readFileSync(
  new URL("slot-adapter/target/deploy/spp_slot_adapter.so", import.meta.url),
);
function check(condition, message) {
  if (!condition) throw Error(message);
}
function matches(data, bytes) {
  return data.subarray(0, bytes.length).equals(bytes) && !data.subarray(bytes.length).some(Boolean);
}
function loaderState(account, tag) {
  return account?.owner.equals(loader) && account.data.readUInt32LE(0) === tag;
}
function hasAuthority(account, offset) {
  return (
    account.data[offset] === 1 &&
    account.data.subarray(offset + 1, offset + 33).equals(vault.toBuffer())
  );
}
check(
  (await connection.getGenesisHash()) === "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
  "Expected mainnet",
);
const [spp, helperProgram, helperData, policy, pda, staged] =
  await connection.getMultipleAccountsInfo([
    programData(program),
    adapter,
    programData(adapter),
    multisigPda,
    metadata,
    buffer,
  ]);
check(loaderState(spp, 3) && hasAuthority(spp, 12), "Unexpected SPP upgrade authority");
check(binary.length <= spp.data.length - 45, "Extend ProgramData before proposing");
check(!matches(spp.data.subarray(45), binary), "Artifact already deployed");
check(
  loaderState(helperProgram, 2) &&
    helperProgram.executable &&
    helperProgram.data.subarray(4).equals(programData(adapter).toBuffer()) &&
    loaderState(helperData, 3) &&
    helperData.data[12] === 0 &&
    matches(helperData.data.subarray(45), helper),
  "Expected immutable slot adapter matching the local build",
);
check(policy?.owner.equals(squads.PROGRAM_ID), "Invalid Squad");
const [squad] = squads.accounts.Multisig.deserialize(policy.data);
check(
  squad.members.some((m) => m.key.equals(creator) && m.permissions.mask & 1),
  "Member cannot initiate proposals",
);
const transactionIndex = BigInt(squad.transactionIndex.toString()) + 1n;
const initialize = !pda || (pda.owner.equals(SystemProgram.programId) && !pda.data.length);
check(
  initialize ||
    (pda.owner.equals(verifier) &&
      pda.data.subarray(8, 40).equals(program.toBuffer()) &&
      pda.data.subarray(40, 72).equals(vault.toBuffer())),
  "Unexpected verification account",
);
recipe(commit, initialize);
console.log({
  multisig: multisigPda.toBase58(),
  vault: vault.toBase58(),
  transactionIndex,
  creator: member,
  program: program.toBase58(),
  buffer: bufferAddress,
  artifactSha256,
  adapter: adapterAddress,
  metadata: metadata.toBase58(),
  operation: initialize ? "initialize" : "update",
  commit,
});
if (phase === "preflight") process.exit(0);
check(
  loaderState(staged, 1) && hasAuthority(staged, 4) && matches(staged.data.subarray(37), binary),
  "Buffer must match the artifact and be controlled by the upgrade vault",
);
const signed = signedFile && VersionedTransaction.deserialize(readFileSync(signedFile));
const blockhash = signed
  ? signed.message.recentBlockhash
  : (await connection.getLatestBlockhash()).blockhash;
const tx = createProposal({
  creator,
  transactionIndex,
  blockhash,
  buffer,
  adapter,
  commit,
  initialize,
});
if (signed) {
  check(
    Buffer.from(signed.message.serialize()).equals(Buffer.from(tx.message.serialize())),
    "Signed proposal differs from current expected transaction. Prepare again.",
  );
}
const simulation = await connection.simulateTransaction(signed || tx, {
  sigVerify: Boolean(signed),
});
check(!simulation.value.err, JSON.stringify(simulation.value));
if (!signed) {
  writeFileSync(output, tx.serialize(), { flag: "wx", mode: 0o600 });
  console.log("Simulated. Sign the raw v0 transaction before its blockhash expires:", output);
} else {
  const signature = await connection.sendTransaction(signed, { preflightCommitment: "confirmed" });
  console.log("Proposal submission signature:", signature);
  const result = await connection.confirmTransaction(signature, "confirmed");
  check(!result.value.err, JSON.stringify(result.value.err));
  console.log("Proposal created. After approval and execution, run:");
  console.log(
    "solana-verify remote submit-job --program-id",
    program.toBase58(),
    "--uploader",
    vault.toBase58(),
  );
}

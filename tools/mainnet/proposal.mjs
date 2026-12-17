import { createHash } from "node:crypto";
import * as squads from "@sqds/multisig";
import {
  PublicKey,
  SystemProgram,
  SYSVAR_CLOCK_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";

export const multisigPda = new PublicKey("FrpA4WXdhukNMaZ3hwtu1WTPdR35xZM5TZJ2iUfYSjkB");
export const [vault] = squads.getVaultPda({ multisigPda, index: 0 });
export const program = new PublicKey("ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW");
export const loader = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
export const verifier = new PublicKey("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");
export const programData = (key) => PublicKey.findProgramAddressSync([key.toBuffer()], loader)[0];
export const [metadata, bump] = PublicKey.findProgramAddressSync(
  [Buffer.from("otter_verify"), vault.toBuffer(), program.toBuffer()],
  verifier,
);
const discriminator = (name) =>
  createHash("sha256")
    .update("global:" + name)
    .digest()
    .subarray(0, 8);
export function shouldInitialize(pda) {
  if (!pda || (pda.owner.equals(SystemProgram.programId) && !pda.data.length)) return true;
  const tag = createHash("sha256").update("account:BuildParams").digest().subarray(0, 8);
  if (
    !pda.owner.equals(verifier) ||
    pda.data.length < 81 ||
    !pda.data.subarray(0, 8).equals(tag) ||
    pda.data.at(-1) !== bump ||
    !pda.data.subarray(8, 40).equals(program.toBuffer()) ||
    !pda.data.subarray(40, 72).equals(vault.toBuffer())
  )
    throw Error("Unexpected verification account");
  return false;
}

function size(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value);
  return b;
}
function string(value) {
  const b = Buffer.from(value);
  return Buffer.concat([size(b.length), b]);
}

export function recipe(commit, initialize) {
  if (!/^[a-f0-9]{40}$/.test(commit)) throw Error("Expected full release commit SHA");
  // Match tools/build-verifiable.sh and solana-verify 0.5.2 InputParams.
  const args = [
    "--mount-path",
    ".",
    "--workspace-path",
    ".",
    "--library-name",
    "shielded_pool_program",
    "--base-image",
    "solanafoundation/solana-verifiable-build@sha256:b970a392e4ad5170680f7d1b37b1f25c75675f095e8309b5cb0a7d18bc314eec",
    '--cargo-build-sbf-args="--tools-version v1.54 --arch v3"',
    "--",
    "--features",
    "bpf-entrypoint",
  ];
  return Buffer.concat([
    discriminator(initialize ? "initialize" : "update"),
    string("0.5.2"),
    string("https://github.com/helius-labs/privacy-rings"),
    string(commit),
    size(args.length),
    ...args.map(string),
  ]);
}

const key = (pubkey, isWritable = false, isSigner = false) => ({ pubkey, isWritable, isSigner });
export function upgradeInstructions({ buffer, adapter, commit, initialize }) {
  const data = programData(program);
  return [
    new TransactionInstruction({
      programId: loader,
      data: size(3),
      keys: [
        key(data, true),
        key(program, true),
        key(buffer, true),
        key(vault, true),
        key(SYSVAR_RENT_PUBKEY),
        key(SYSVAR_CLOCK_PUBKEY),
        key(vault, false, true),
      ],
    }),
    new TransactionInstruction({
      programId: adapter,
      data: recipe(commit, initialize),
      keys: [
        key(metadata, true),
        key(vault, true, true),
        key(program),
        key(SystemProgram.programId),
        key(data),
        key(verifier),
      ],
    }),
  ];
}

export function createProposal({ creator, transactionIndex, blockhash, ...upgrade }) {
  const common = { multisigPda, creator, transactionIndex };
  const transactionMessage = new TransactionMessage({
    payerKey: vault,
    recentBlockhash: blockhash,
    instructions: upgradeInstructions(upgrade),
  });
  const instructions = [
    squads.instructions.vaultTransactionCreate({
      ...common,
      vaultIndex: 0,
      ephemeralSigners: 0,
      transactionMessage,
    }),
    squads.instructions.proposalCreate({ ...common, isDraft: false }),
  ];
  const tx = new VersionedTransaction(
    new TransactionMessage({
      payerKey: creator,
      recentBlockhash: blockhash,
      instructions,
    }).compileToV0Message(),
  );
  if (tx.serialize().length > 1232) throw Error("Proposal exceeds packet limit");
  return tx;
}

import { beforeAll, describe, expect, it, vi } from "vitest";

import { LocalKeys } from "../src/client/index.js";
import type { ProofService } from "../src/client/index.js";
import {
  ShieldedKeypair,
  type ShieldedAddress,
  ViewingScheme,
  randomBlinding,
} from "../src/keypair/index.js";
import {
  AssetRegistry,
  ConfidentialTransfer,
  LocalShieldedKeys,
  ProofInputUtxo,
  SOL_MINT,
  Utxo,
  Wallet,
  createProofOutput,
  decryptToBalances,
} from "../src/transaction/index.js";
import { trackNullifierKeys } from "./helpers/nullifier-keys.js";
import { createDeposit } from "../src/wallet/deposit.js";
import { buildKeyUpdateTransaction, buildRegistrationTransaction } from "../src/wallet/registry.js";

const ML_KEM = [ViewingScheme.MlKem512, ViewingScheme.MlKem768, ViewingScheme.MlKem1024] as const;
const UNSUPPORTED = "KEYPAIR_UNSUPPORTED_VIEWING_SCHEME";

const proofs: ProofService = {
  prove: () => Promise.reject(new Error("unused")),
  proveMerge: () => Promise.reject(new Error("unused")),
};

function publishedInput(keypair: ShieldedKeypair, amount: bigint): ProofInputUtxo {
  return ProofInputUtxo.fromKeypair(
    new Utxo({
      owner: keypair.signingPublicKey(),
      asset: SOL_MINT,
      amount,
      blinding: randomBlinding(),
    }),
    keypair,
  );
}

it("a V1 keypair holds one identity across keys, wallet and transfer", () => {
  const keypair = ShieldedKeypair.generateV1();
  const identity = keypair.shieldedAddress();
  const shielded = LocalShieldedKeys.fromKeypair(keypair);
  const local = LocalKeys.fromKeypair(keypair, proofs);
  expect(shielded.address().toBytes()).toEqual(identity.toBytes());
  expect(local.address().toBytes()).toEqual(identity.toBytes());
  expect(new Wallet({ identity }).viewingKeyHistory).toHaveLength(1);
  const transfer = new ConfidentialTransfer(
    identity,
    [publishedInput(keypair, 5n)],
    identity.solanaAddress(),
  );
  transfer.send(ShieldedKeypair.generateV1().shieldedAddress(), SOL_MINT, 5n);
  const signed = transfer.sign(keypair, new AssetRegistry());
  expect(signed.outputs.some((output) => output.amount === 5n)).toBe(true);
  shielded.destroy();
  local.destroy();
});

it.each(["generateV1", "generate"] as const)(
  "an input names the nullifier key a %s keypair publishes",
  (create) => {
    const keypair = ShieldedKeypair[create]();
    expect(publishedInput(keypair, 5n).nullifierPublicKey).toEqual(
      keypair.shieldedAddress().nullifierPublicKey,
    );
  },
);

it("a keypair that publishes ML-KEM is refused before any key is copied", async () => {
  const keypair = ShieldedKeypair.generate();
  const copies = trackNullifierKeys(keypair);
  const viewing = vi.spyOn(keypair, "v1");
  const refused = expect.objectContaining({ code: "TRANSACTION_KEYPAIR" });
  expect(() => LocalShieldedKeys.fromKeypair(keypair)).toThrow(refused);
  expect(() => LocalKeys.fromKeypair(keypair, proofs)).toThrow(refused);
  await expect(
    decryptToBalances({ keypair, registry: new AssetRegistry(), transactions: [] }),
  ).rejects.toMatchObject({ code: "TRANSACTION_KEYPAIR" });
  expect(copies).toHaveLength(0);
  expect(viewing).not.toHaveBeenCalled();
});

describe.each(ML_KEM)("an address with viewing scheme %i", (scheme) => {
  let address: ShieldedAddress;
  beforeAll(() => {
    address = ShieldedKeypair.generate().withScheme(scheme).shieldedAddress();
  });

  it("is refused as an output owner", () => {
    expect(() => createProofOutput({ ownerAddress: address, asset: SOL_MINT, amount: 1n })).toThrow(
      expect.objectContaining({
        code: "TRANSACTION_KEYPAIR",
        details: expect.objectContaining({ keypair: UNSUPPORTED }),
      }),
    );
  });

  it("is refused as a transfer recipient before anything is sealed", () => {
    const keypair = ShieldedKeypair.generateV1();
    const owner = keypair.shieldedAddress();
    const transfer = new ConfidentialTransfer(
      owner,
      [publishedInput(keypair, 5n)],
      owner.solanaAddress(),
    );
    transfer.send(address, SOL_MINT, 5n);
    expect(() => transfer.prepare()).toThrow(
      expect.objectContaining({ code: "TRANSACTION_KEYPAIR" }),
    );
  });

  it("is refused as a wallet identity", () => {
    expect(() => new Wallet({ identity: address })).toThrow(
      expect.objectContaining({ code: "TRANSACTION_KEYPAIR" }),
    );
  });

  it("is refused as a deposit recipient", async () => {
    await expect(
      createDeposit({ recipient: address, asset: SOL_MINT, amount: 1n }),
    ).rejects.toMatchObject({ code: "WALLET_CREATE_DEPOSIT", causeCode: UNSUPPORTED });
  });

  it("is refused by registration and never reaches a transaction", async () => {
    const getLatestBlockhash = vi.fn(() => Promise.reject(new Error("unused")));
    const client = { getAccount: () => Promise.resolve(undefined), getLatestBlockhash };
    const input = { client, owner: address.solanaAddress(), address };
    await expect(buildRegistrationTransaction(input)).rejects.toMatchObject({
      code: "WALLET_BUILD_REGISTRATION",
      causeCode: UNSUPPORTED,
    });
    await expect(buildKeyUpdateTransaction(input)).rejects.toMatchObject({
      code: "WALLET_BUILD_KEY_UPDATE",
    });
    expect(getLatestBlockhash).not.toHaveBeenCalled();
  });
});

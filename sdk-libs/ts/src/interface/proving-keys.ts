import { InterfaceError } from "./errors.js";

/**
 * The sha256 of every proving key the program's verifying keys were
 * generated from, by key file name as `proving-keys.lock` and the prover's
 * `GET /proving-keys` name them. Mirrors the `PROVING_KEY_SHA256S` tables of
 * the Rust interface and nullifier-tree crates;
 * `test/proving-keys.test.ts` pins it to
 * `prover/server/prover/provingkeys/proving-keys.lock`. A proving-key
 * rotation updates this table in the same change.
 */
export const PROVING_KEY_SHA256S: Readonly<Record<string, string>> = Object.freeze({
  "batch_address-append_40_10.key":
    "589c90ea00bc771e7b61c28c20290c4dfaa9a33790d7231261d7bbe621459843",
  "batch_address-append_40_4999.key":
    "367fd7d2f534810ec684b7dbbadfd90dc65550d26989a2f2945d4719702001de",
  "merge_24_1.key": "be917f00eb2f0436e8083ff5b32ffab5f4d6d360c189e84e6022bdad4658167d",
  "merge_52_1.key": "2b0a595827d9e4a0c9f643e8b197e964a772c69ae50ba3e02109f0b372ecbebd",
  "merge_8_1.key": "cb59ca915a79b1abf49b9f9fa997835e7da185c8b6293f5a4a977cf603a4d380",
  "merge_ring_24_1.key": "b5a78cd55963e4fca5ec43d2906354ef4c41faeb694329d24fe6d32f6e22e43a",
  "merge_ring_52_1.key": "fc28d50730080aa20764dff3f161377214ae57a8c91242e1f6a3632bfd940677",
  "merge_ring_8_1.key": "496d7d39d16077f30599354c2b0b0dd8ebd3106fd504da62b0301510cd567745",
  "transfer_confidential_12_2.key":
    "663d0de50bc0e6947492cad785ea5d34db51bfddeb59a5ed22d4722cf16a9190",
  "transfer_confidential_12_4.key":
    "cecc67b4395dd1476d6a1c9d59d42c43b3f22ddb93f329892d4e8f8ebcebc7ed",
  "transfer_confidential_12_8.key":
    "6637d73f12bb2255019a487910e9804bab103b4324e108bc520dd6c0b6ba09fc",
  "transfer_confidential_16_2.key":
    "11951e7ef3f79f163a2c8aa9555651d9fba23424150da4701b7cc56f5b45d83f",
  "transfer_confidential_16_4.key":
    "841988d4b2fc5f7366b7b823ec8abb58bf0b051b30319040935a5597f1681bce",
  "transfer_confidential_16_8.key":
    "f8420af31bfb34ea029c5646769065ffc261c499b517f868542af0e0577c2676",
  "transfer_confidential_1_16.key":
    "17c0f2a1d4494a3db56b332b2adc6a989a798c59f4683b649c4dac412bc82e26",
  "transfer_confidential_1_2.key":
    "c0b5c1a1081136911a6ad5496fb989ed26d85b09e983a4d5048cff96e0833d85",
  "transfer_confidential_1_4.key":
    "4dea477eb3accc708975c4f258a9a58b8d5e21d2cc0dfa28ad47ba46b0fe7bff",
  "transfer_confidential_1_8.key":
    "8bbdb200e1d6147ad03ef55e13e8271eca2973bf2ae59fe2f10f9e21b1def490",
  "transfer_confidential_24_2.key":
    "07d52d5f44e69013a47da95507c99dc2c4d0d1a3b16cd5d988bdacce069f6332",
  "transfer_confidential_24_4.key":
    "694d6414fcc0392512eb7e071a3b28f30c8bb82adcb56962ccbf79807dc22c83",
  "transfer_confidential_2_16.key":
    "cebe6bb76188f3989dc011f7839f04867a8e8d448b6faa2a15a5f5f6e6a23901",
  "transfer_confidential_2_2.key":
    "51380b1264737ebd4d31f40ebf6874db039078ce998d4fa187c049ace99798bb",
  "transfer_confidential_2_4.key":
    "835d0d4c5ff4d4be96902faa4cb2fe2ee2e413afe678729e853351e6c31c156b",
  "transfer_confidential_2_8.key":
    "0b38f1f375024c6109c6b9027da8778c1140fc499ae45f52d5997f3d7e3f7529",
  "transfer_confidential_32_2.key":
    "7cb3a9c9662eee23effcfa495e0346fc30f383968ec1f3b7f330926f753dcd44",
  "transfer_confidential_3_2.key":
    "72379691c3b515ff939a9e57fa52204489bdae376642a4e675c0b8830118b097",
  "transfer_confidential_3_4.key":
    "e6ed1362e59289b59bc11b93c85df9ebfbe7dfc8ba5f99a254273320ca07e7c9",
  "transfer_confidential_3_8.key":
    "c41930ae5c21f8c582eb6c0c597e13b3bb249efcb85a756e4289cbb5c70e5a0b",
  "transfer_confidential_40_2.key":
    "1c307ca4ff52000e4e85f06e93437de826a2796b77233d5728d84216fdf6b2d4",
  "transfer_confidential_48_2.key":
    "f429ba983f78510004cdbba9eeb8d26c494d1f1e13a943408ff6badf78025218",
  "transfer_confidential_49_2.key":
    "3534fc22d19956fe1f1f897f316cf37310350a1678e58dc84a2cfce6989f449c",
  "transfer_confidential_4_16.key":
    "8fbd730435bc5a5467b2184254f7080a7f75e135c5bcc5c633d76b0744e75bb4",
  "transfer_confidential_4_2.key":
    "d9298a68c83261700a4d3eab6a1922aab19e625a843d9df50628c3ec86e43aee",
  "transfer_confidential_4_4.key":
    "99e9a089100e820d8b539e45e24e48d61b113a43ea0e86ecbe979167b92d6a2b",
  "transfer_confidential_4_8.key":
    "900598583206f654dd29cbe26d973cd258775b9c9c7413d061fa0616c1dbb3e3",
  "transfer_confidential_5_16.key":
    "086961ca937381318413976c4e9b508541d2ab2bc758e1b28d9d9a99d66f27a4",
  "transfer_confidential_5_2.key":
    "c5dfa2067fec93936aef24b748378516c40ef0a4f6987118e36285893864d45a",
  "transfer_confidential_5_4.key":
    "9cb1497158d00e87dec62de29886f5d91fd0359ce15e77a9b3e0e26008e724cb",
  "transfer_confidential_5_8.key":
    "54e80daa5cfda22be5f1e82541fa0b798c83ccd34591e3b8b90104c8cb372577",
  "transfer_confidential_6_2.key":
    "226387d770058209d40029988d6f3ab154c42a0802ee066284db4c8db886ca40",
  "transfer_confidential_6_4.key":
    "c5ada6e9644e4853fc91a56cef7318fec9026c08475b8794a0e8026c80310171",
  "transfer_confidential_6_8.key":
    "801717d5356cc171cb2b560562c292b21ccdef00c8e7deda6e827235d4cd8a6d",
  "transfer_confidential_8_16.key":
    "88a98eee4be2853492e70dbbfb17a1e80bdedbe4d33b5cea9fe9ece97c945d19",
  "transfer_confidential_8_2.key":
    "b64dcce8e5a55ae0f120bd32118f5bfdaf88f48bb3a3860e9cae9bac1611135e",
  "transfer_confidential_8_4.key":
    "74638c0bdf583defcf094fb7188e1fec98bedc2451680a850495e8015bb4384b",
  "transfer_confidential_8_8.key":
    "501577f4062fe597a80ed22831c5b0e65e0a7a524283ce5e2f98c5868f7e8296",
  "transfer_confidential_eddsa_16_16.key":
    "8a2de229176e3e5dcb7e33c8bad5d87f7e44bb99524cdda5e07d223da8c6d832",
  "transfer_confidential_eddsa_16_8.key":
    "3aae19b896e41e0d86651e99f8e87090800a781ba5f3b69785cc15e89f7d14bd",
  "transfer_confidential_eddsa_24_16.key":
    "f7453669040cb6c609509b29cd299b4d487a58a8940a9f378321239af60d7b43",
  "transfer_confidential_eddsa_24_8.key":
    "b7e7726903a5a8a6f89f9cf4d19e5733a643b7688fefff23a94de585d1af9470",
  "transfer_confidential_eddsa_2_16.key":
    "75ed5d598da41eea54a12c0f8b912f5bc58b97272f70c99df722894c8a360794",
  "transfer_confidential_eddsa_2_8.key":
    "4b2c05db2bebb28bc6fb7659c6ccf8be0b4302ace59a398fa8f81159693ebea7",
  "transfer_confidential_eddsa_48_16.key":
    "bad49e731fae8d9c9205045bb86435a8bb8480f810021abdbb6648a43cac2273",
  "transfer_confidential_eddsa_48_8.key":
    "449c6a773307e2b02c95ca93042527cb41816ac4ec3e3e40582ed9142753663e",
  "transfer_confidential_eddsa_4_16.key":
    "9d80c4b79329fb32f2a91d08f46c1c37a3e24f87e0de9d612897af60df3faa9a",
  "transfer_confidential_eddsa_4_8.key":
    "63bb29f37a459c2c8a48f860bb12233408641c7abddb1ee01ac5afda1f791bce",
  "transfer_confidential_eddsa_8_16.key":
    "097e8c0e8aa9451ebee052abefd96863a577684912644fe824501ca6a8b013f3",
  "transfer_confidential_eddsa_8_8.key":
    "cb771f592791fdab046287e7ceb147b3ad41a2ca987df122fb294bcee48618ee",
  "transfer_eddsa_ring_12_2.key":
    "d4fed1c16d580e48e693dd0a37d1c4b15ea37353119cb6ce646cceddc4790b20",
  "transfer_eddsa_ring_12_4.key":
    "cefbc8f9719c7b43f9a4056b85771cb1c66d1cbd3089414c240d4193dc30b4b9",
  "transfer_eddsa_ring_12_8.key":
    "73742b4d7ea2c8ef5d5ca701998ca3d49f295799ac98f86bb939e2802a62c40e",
  "transfer_eddsa_ring_16_2.key":
    "b44abdf8bd86c7c23dcd5bde89a59aafc4b6c35ab0bc978376ab39c9b68f1dd4",
  "transfer_eddsa_ring_16_4.key":
    "2b03521e592f86f1faf46489cd7781bb8bcf6c7d7cd8acc4eeb7e6aa2e4c6814",
  "transfer_eddsa_ring_16_8.key":
    "3b540b42a7bcc981bf2328e6cc379745999ba1de50868bc12fd66ca63bf35a95",
  "transfer_eddsa_ring_1_16.key":
    "a0a9d150a232f413c79d2e4b8818529bb5c29b1f2d15285b81142946685b6775",
  "transfer_eddsa_ring_1_2.key": "7c1279993d4dbf7001fb53d772aaedd5e3298cc921c07172007d7a1aa1b073fe",
  "transfer_eddsa_ring_1_4.key": "36d04b56398fc310a66864942e4c4e35e761fdb62b42869883f176dc55871186",
  "transfer_eddsa_ring_1_8.key": "7ed7d35fb4da37dca392c2b513353190a7ea806468eac3b8e56ebf8d5c7dc8aa",
  "transfer_eddsa_ring_24_2.key":
    "d001bbd6adbd5f851276b9f5798deef08e47ff24e4df46e2ae71a230b6c74d93",
  "transfer_eddsa_ring_24_4.key":
    "835e09675de5c52fd558ae50f8ecfaf04a3e6070e6575e32ba52083c68b576a6",
  "transfer_eddsa_ring_2_16.key":
    "226ea7ab1db481c4a4d87d75a3f98c8e100076c2d92660dd16f3aa11155dbd78",
  "transfer_eddsa_ring_2_2.key": "ff4561d38da49ebc4115e73b0599452158872bd1c369c79b84fd8c2fda194a7f",
  "transfer_eddsa_ring_2_4.key": "fecbd77a799b2c761d9e254cb366c8722a91a8a2d786b75a41039d0a467ad816",
  "transfer_eddsa_ring_2_8.key": "400ca7eacf4cda0976921a79f52779fe61d46b7bf0bbb68725f195d72c41b887",
  "transfer_eddsa_ring_32_2.key":
    "ae13824fa7429e7441770b66239281c39568665d87a9f30dedcfe06d7973bd63",
  "transfer_eddsa_ring_3_2.key": "2fe13c223ff95365d5a48069e0f4c2aa961a1a5a1a39155e073b29c04eb60381",
  "transfer_eddsa_ring_3_4.key": "25bbf71a4624aab641e71a31a5e1ba2b4a0e4b4d8cca65d1e00fb870bb6031c9",
  "transfer_eddsa_ring_3_8.key": "da8de224a135481035e8581a9a72f75d3764fdbc0a9b7d77c7600c030d16800c",
  "transfer_eddsa_ring_40_2.key":
    "ff05cc4be22d788b7d4a4de8114be3510162ed2f8374ed4b50f8326d6b542823",
  "transfer_eddsa_ring_48_2.key":
    "4b4b2aa3cbf2848547b78b647b709643ffd91f2f8ccca2acab7a3bc23ee7f35f",
  "transfer_eddsa_ring_49_2.key":
    "d6313ad879d42dd14d83eae3b63a8b926633762f40a6507d688612360453267b",
  "transfer_eddsa_ring_4_16.key":
    "4dadf4fcc970accbdb3e158ea276c703881b252c5737406679eea221a7467a24",
  "transfer_eddsa_ring_4_2.key": "8e6e3942c94e4fc793d0c55dc2e8183c3d1d06967bf5cde600b0b7abd387df16",
  "transfer_eddsa_ring_4_4.key": "9410f09981b6d7bdf07c04864afdc08795dd64dd361d32371803b2b10f2fe5f3",
  "transfer_eddsa_ring_4_8.key": "94d2bd4ce4e314b7b86fba67c110ef54ea4cab6bc85270493b219c732ed965ea",
  "transfer_eddsa_ring_5_16.key":
    "9d97975c89237334c13a0c324c58d5b86770f7e5e9c48875232c13978c6a8dd7",
  "transfer_eddsa_ring_5_2.key": "c9e1be53afa7f2832f9da5c2e4147206b3b0d86f108ecaa2a1e36c60e2719b40",
  "transfer_eddsa_ring_5_4.key": "715df6298f002316b448ba39e27de27b792bdf809678fa5f7a60fc3351f0d822",
  "transfer_eddsa_ring_5_8.key": "19f7359f7fb069271e587cc628d49ea7daffe9c944ffbc24195857229cae7554",
  "transfer_eddsa_ring_6_2.key": "3b35242244984266c5ed9a32a5085d88c9177e92ed9cf08e49fcda2e4b871464",
  "transfer_eddsa_ring_6_4.key": "f136c143bb9bbb0136099781d650873e147d3cb6e83c3951eb54e65bbbe3a7ec",
  "transfer_eddsa_ring_6_8.key": "ae42431b44e47433661af8ff4b6fd1a65e84cfbee2c297a9e772f4fac282bfe4",
  "transfer_eddsa_ring_8_16.key":
    "3b8b5a92a44ad4810ee6e1e35cc4a1f494eb89e73411c11a5bbcb08b365cc56d",
  "transfer_eddsa_ring_8_2.key": "54ea0bc7aa25e6bfde2029ddc6a8f0319481193c3242ce0a96c7cadd81f51daa",
  "transfer_eddsa_ring_8_4.key": "5b7f2b9c2466e1a15e86ca3811695ac371ae805fbc8167eaaf35e05b7a7c2c59",
  "transfer_eddsa_ring_8_8.key": "63f2aa91cdf916f0cf072d867c49f22a39f3d540cf592cd585bdb45e90fcd5c6",
  "transfer_ring_12_2.key": "becb28977f6cbebb7aad2593ce63ba520b70474a49137d7da17b82aae0a728f4",
  "transfer_ring_12_4.key": "05e199dfbe05c22c947ddfa3b55cdb24c7c8fdaac9c40a99d14195790c87d64f",
  "transfer_ring_12_8.key": "278219fbd6ebc0fbe93c8fbfce84304fb8b6e444ac35acef73433fbd6f9a4e6e",
  "transfer_ring_16_2.key": "521103bebf280bb5269ce7532bbd3e9b5006a8d2c0f481c640055645368a73c1",
  "transfer_ring_16_4.key": "e057659edbb44cbc938dfe173018f02b1d8f2ed45c224601f05316767e59022b",
  "transfer_ring_16_8.key": "70ceb3f23cb761855a2315cc9b8fabf55f2f1532f0611fa5f5563b06a3e366e1",
  "transfer_ring_1_16.key": "d3801512a80d6f733c473ea46d6ff3c046e2fea36b98ef5f88749e85fce67246",
  "transfer_ring_1_2.key": "4b8aef1041505021e293579fdb44b68a3d045b86a1136632b0b80e87ab33c858",
  "transfer_ring_1_4.key": "fd875dbdf940162ca54eaff0cbe244a380fc779e66d45b89b4991005c3a13504",
  "transfer_ring_1_8.key": "e68c9f570b01d6817cbc946a8b27994551ef06dc843992e05cff696a32b19462",
  "transfer_ring_24_2.key": "2b423422625356e95514dd1e577a4fdceeac8f6222721b84b7cebe5bea223f79",
  "transfer_ring_24_4.key": "2aa8fa491d649a9a5d7e145240f09fab2fbbd029350abfda2fdc86a2c42428b1",
  "transfer_ring_2_16.key": "2e9cb62c17a2322912ddbaab10904c626f19dd00a59c062d7477556ad904c2f1",
  "transfer_ring_2_2.key": "d7b516e2e7dad49c4923b732b66e9af7ccb742c7cfbd29e0f36cef4aa456d826",
  "transfer_ring_2_4.key": "dcf605014f0f692c266fb0fc6d8c00e6ed314fdf44aa08ef3b0260aaa7c860ce",
  "transfer_ring_2_8.key": "b529b1be53d9485af411dd6d15f1c5743b2876d8aa64d28d7cc6aacd4c834c90",
  "transfer_ring_32_2.key": "ab4b81b3e190054834daad94e80e48050779d2bc7bdda2f30c2b0fd7745e6d51",
  "transfer_ring_3_2.key": "67fda2fa96f33b761127d10db7e016c496454862888e325d056bbb5c4d78fc8c",
  "transfer_ring_3_4.key": "173e11da31931b66f3819e7dd5620de68560655faf88de9439e272ddaa4566e7",
  "transfer_ring_3_8.key": "a3b813e1eb9bdb8b658cf6ff08371ee9d4ff99f4cc9c495b7e96e226f6bb406e",
  "transfer_ring_40_2.key": "09a20b4479d25e40d37c262a0279d8a3aac0fbb736ae1de4fe9d79e37406e95c",
  "transfer_ring_48_2.key": "d706bed981cccbfbcba0a2832bbe7d295d8c69bfd0ae1cb6b862f9a03d922f26",
  "transfer_ring_49_2.key": "0be4556825a430a7e980280edea5a4494230cc4b2fdd3ae97b4da19b6d617a64",
  "transfer_ring_4_16.key": "42210c50206e702dbacd3804ce3541da8e38864c7aa44436216fb9945e53adad",
  "transfer_ring_4_2.key": "fedf030ed6336a9b5b620e0ca7cc02cc29ea58868f58e62545a8e41412c05514",
  "transfer_ring_4_4.key": "7a715303ab616d895ee49c8178889235c90db540a3956aa080f6f1e2b77c6bd3",
  "transfer_ring_4_8.key": "2b483ce368a4ea0916c83edb9b6915bbfb703f691a61916d7f786d1b94b82ad2",
  "transfer_ring_5_16.key": "4fe0895717bccc09754998c87e74bc85690c6f1a0bf57930c8b0241c621011b4",
  "transfer_ring_5_2.key": "bf1f5736514a20447afefe1ff8c73343f766c6ad719fdb473ef36b9a09c34f92",
  "transfer_ring_5_4.key": "3e42befc10df4c14294504cce9cc3fcefd6a9ac54e3b303e1a2c19de8889c9f1",
  "transfer_ring_5_8.key": "cfcdeacb56f767e35cd505eb793edc3df053ce5e3152d8bd2223c3caf7cbde2d",
  "transfer_ring_6_2.key": "4655f8845ae2a37c694f84134ee4c31cd51c2ce0682c6bee6547e9123b42ffab",
  "transfer_ring_6_4.key": "6670bd41d9aefcb9347104b2c4bbc368555f3750e2033785fafaa2808b8bcb81",
  "transfer_ring_6_8.key": "8a760dc47268def3f5be6d9de4e17b8b221937e3a91a389a087f37a4139758ee",
  "transfer_ring_8_16.key": "3fbc9aab95a208d90717b235914c30550e1bf739cf5ae1b9ecf61d3d298df137",
  "transfer_ring_8_2.key": "6f5d03270ff35bfaa08df3a984d421628252e812f4cfa5810e11f223ae55f782",
  "transfer_ring_8_4.key": "01ba0ea7e460bc02c1f05a73f60ff5c8c1d812b5ac006030e8bd622daea950d4",
  "transfer_ring_8_8.key": "c90a7044e5ba12008f991456e460294f7ab7ab92e0abef63b6f366d682aa1630",
  "transfer_ring_authority_2_2.key":
    "a041e1763fa1d95ed5c3a88e6535b13a7dc09264b99baea66ca055009e63872e",
  "transfer_ring_authority_4_4.key":
    "1506a20ec146042d931b52b9e5c216a2678c86a5684b9ac70ad58efc80531fb5",
});

/** A prove request's circuit, as the prover names its key file. */
export type ProvingKeyCircuit =
  | {
      readonly circuit: "transfer-confidential";
      readonly nInputs: number;
      readonly nOutputs: number;
    }
  | {
      readonly circuit: "transfer-confidential-eddsa";
      readonly nInputs: number;
      readonly nOutputs: number;
    }
  | {
      readonly circuit: "transfer-eddsa-ring";
      readonly nInputs: number;
      readonly nOutputs: number;
    }
  | {
      readonly circuit: "transfer-ring";
      readonly nInputs: number;
      readonly nOutputs: number;
    }
  | {
      readonly circuit: "transfer-ring-authority";
      readonly nInputs: number;
      readonly nOutputs: number;
    }
  | { readonly circuit: "merge"; readonly nInputs: number }
  | { readonly circuit: "merge-ring"; readonly nInputs: number };

/** The proving key a proof must come from. */
export type ExpectedProvingKey = Readonly<{ name: string; sha256: string }>;

/**
 * The key file the prover proves `request` with and the sha256 its verifying
 * key pins, mirroring the prover's `determineTransferKeyPath` and
 * `mergeKeyPath`. A shape without a committed verifying key throws
 * `INTERFACE_INVALID_SHAPE`: the program could not verify its proof.
 */
export function expectedProvingKey(request: ProvingKeyCircuit): ExpectedProvingKey {
  const name = provingKeyName(request);
  const sha256 = Object.hasOwn(PROVING_KEY_SHA256S, name) ? PROVING_KEY_SHA256S[name] : undefined;
  if (sha256 === undefined) {
    throw new InterfaceError("INTERFACE_INVALID_SHAPE", {
      circuit: request.circuit,
    });
  }
  return Object.freeze({ name, sha256 });
}

function provingKeyName(request: ProvingKeyCircuit): string {
  switch (request.circuit) {
    case "transfer-confidential":
      return `transfer_confidential_${request.nInputs}_${request.nOutputs}.key`;
    case "transfer-confidential-eddsa":
      return `transfer_confidential_eddsa_${request.nInputs}_${request.nOutputs}.key`;
    case "transfer-eddsa-ring":
      return `transfer_eddsa_ring_${request.nInputs}_${request.nOutputs}.key`;
    case "transfer-ring":
      return `transfer_ring_${request.nInputs}_${request.nOutputs}.key`;
    case "transfer-ring-authority":
      return `transfer_ring_authority_${request.nInputs}_${request.nOutputs}.key`;
    case "merge":
      return `merge_${request.nInputs}_1.key`;
    case "merge-ring":
      return `merge_ring_${request.nInputs}_1.key`;
  }
}

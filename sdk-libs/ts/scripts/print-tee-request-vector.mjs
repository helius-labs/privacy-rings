// Prints prover/tee/testdata/xwing_request_ts.json: the request of
// xwing_request.json sealed by this client, which the Rust prover's tests
// open. Run after a build:
// `npm run build && node scripts/print-tee-request-vector.mjs > ../../prover/tee/testdata/xwing_request_ts.json`.
import { readFileSync } from "node:fs";

import { encryptRequest } from "../dist/client/prover/tee/encryption.js";

const vector = JSON.parse(
  readFileSync(new URL("../../../prover/tee/testdata/xwing_request.json", import.meta.url), "utf8"),
);
const { method, request_uri, plaintext } = vector;
const request = await encryptRequest(
  Uint8Array.from(Buffer.from(vector.public_key, "hex")),
  method,
  request_uri,
  new TextEncoder().encode(plaintext),
  "v2",
);
console.log(
  JSON.stringify(
    {
      description:
        "The request of xwing_request.json sealed by the TypeScript client to the same key. Regenerate with `npm run build && node scripts/print-tee-request-vector.mjs` in sdk-libs/ts.",
      method,
      request_uri,
      plaintext,
      enc: request.enc,
      body: Buffer.from(request.body).toString("hex"),
    },
    null,
    2,
  ),
);

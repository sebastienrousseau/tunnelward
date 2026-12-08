// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// The verifier side of the receipt interop check
// (crates/tw-audit/tests/sdk_receipts.rs): with the gateway's receipt key
// in argv[2] (base64url), reads one receipt per line and prints
// `ok <payload JSON>` or `error <kind>`.

import { createInterface } from "node:readline";
import { ReceiptError, verifyReceipt } from "./receipt.ts";

const publicKey = Buffer.from(process.argv[2] ?? "", "base64url");
for await (const line of createInterface({ input: process.stdin })) {
  try {
    console.log(`ok ${JSON.stringify(verifyReceipt(publicKey, line))}`);
  } catch (e) {
    if (!(e instanceof ReceiptError)) {
      throw e;
    }
    console.log(`error ${e.kind}`);
  }
}

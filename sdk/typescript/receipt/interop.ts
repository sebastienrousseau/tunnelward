// SPDX-FileCopyrightText: 2026 Sebastien Rousseau
// SPDX-License-Identifier: MIT OR Apache-2.0

// The verifier side of two interop checks, printing per line read
// `ok <payload JSON>` or `error <kind>`:
//   <receipt key, base64url>  reads one receipt per line
//                             (crates/tw-audit/tests/sdk_receipts.rs)
//   answer                    reads `<key> <token> <request> <answer>`,
//                             key and bodies in base64url
//                             (crates/tw-mcp/tests/answer_vectors.rs)

import { createInterface } from "node:readline";
import { AnswerError, verifyAnswer } from "./answer.ts";
import { ReceiptError, verifyReceipt } from "./receipt.ts";

/** The verdict on one receipt. */
function receipt(publicKey: Buffer, line: string): string {
  try {
    return `ok ${JSON.stringify(verifyReceipt(publicKey, line))}`;
  } catch (e) {
    if (!(e instanceof ReceiptError)) {
      throw e;
    }
    return `error ${e.kind}`;
  }
}

/** The verdict on one answer case. */
function answer(line: string): string {
  const [key, token, request, body] = line.split(" ");
  const bytes = (text: string | undefined) => Buffer.from(text ?? "", "base64url");
  try {
    return `ok ${JSON.stringify(verifyAnswer(bytes(key), token ?? "", bytes(request), bytes(body)))}`;
  } catch (e) {
    if (!(e instanceof AnswerError)) {
      throw e;
    }
    return `error ${e.kind}`;
  }
}

const mode = process.argv[2] ?? "";
const receiptKey = Buffer.from(mode, "base64url");
for await (const line of createInterface({ input: process.stdin })) {
  console.log(mode === "answer" ? answer(line) : receipt(receiptKey, line));
}

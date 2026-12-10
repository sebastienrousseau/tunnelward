<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Call receipts: TypeScript verifier

`verifyReceipt` checks a `tw-receipt` header offline, the way
`tunnelward receipt verify` does
([ADR 0008](../../../docs/adr/0008-audit-log-and-receipts.md)): the
composite signature (Ed25519 and ML-DSA-65, both must verify,
[ADR 0007](../../../docs/adr/0007-composite-signatures.md)), the format
version and the key id. Node 24.7 or later, nothing else: `node:crypto`
has Ed25519, ML-DSA-65 and SHA-256.

```ts
import { readFileSync } from "node:fs";
import { ReceiptError, verifyReceipt } from "./receipt.ts";

// The gateway's audit.key.pub, in hex, from its operator: never from the answer.
const key = Buffer.from(readFileSync("audit.key.pub", "utf8").trim(), "hex");
try {
  const receipt = verifyReceipt(key, response.headers.get("tw-receipt")!);
  console.log(receipt.request_id, receipt.decision, receipt.status);
} catch (e) {
  if (e instanceof ReceiptError) console.error(e.kind, e.message); // malformed, signature, payload or key
  else throw e;
}
```

A receipt proves what the gateway saw and decided, not the answer's
body: the gateway signs it before the answer is sent, so the result
digest is only in its audit log. Browsers have no ML-DSA in WebCrypto
yet, so this runs on Node only. Checked against receipts the Rust gateway
issues by `scripts/sdk-interop.sh`.

## Connector-signed answers

`verifyAnswer` (in `answer.ts`) checks a `tw-answer` header the way
`tunnelward answer verify` does
([ADR 0023](../../../docs/adr/0023-connector-signed-answers.md)): a
connector with an `[answers]` key signs the SHA-256 of the request it got
and of the answer it sent, so a gateway that changed either is caught.
Pass the exact bytes you sent and got:

```ts
import { readFileSync } from "node:fs";
import { AnswerError, verifyAnswer } from "./answer.ts";

// The connector's answers.key.pub, in hex, from the server's owner: never from the gateway.
const key = Buffer.from(readFileSync("answers.key.pub", "utf8").trim(), "hex");
const request = Buffer.from(JSON.stringify(call));
const response = await fetch(url, { method: "POST", body: request, headers });
const body = Buffer.from(await response.arrayBuffer());
try {
  const said = verifyAnswer(key, response.headers.get("tw-answer")!, request, body);
  console.log(said.request_id, said.status);
} catch (e) {
  if (e instanceof AnswerError) console.error(e.kind, e.message); // malformed, signature, payload, key, request or answer
  else throw e;
}
```

No `tw-answer` header means the answer was not signed: a stream, an
answer over the connector's limit, or a connector without a key. Refuse
it if you expect one. Checked against the vectors in
`crates/tw-mcp/tests/vectors/answer-v1.txt` by `scripts/sdk-interop.sh`.

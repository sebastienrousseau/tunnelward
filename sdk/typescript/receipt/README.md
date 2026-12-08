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

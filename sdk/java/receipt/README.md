<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Call receipts: Java verifier

`TunnelwardReceipt.verify` checks a `tw-receipt` header offline, the way
`tunnelward receipt verify` does
([ADR 0008](../../../docs/adr/0008-audit-log-and-receipts.md)): the
composite signature (Ed25519 and ML-DSA-65, both must verify,
[ADR 0007](../../../docs/adr/0007-composite-signatures.md)), the format
version and the key id. JDK 25 or later, nothing else: Ed25519, ML-DSA
and SHA-256 are all in the JDK.

The JDK has no JSON parser, so `verify` returns the signed payload as
JSON text; read its fields with your own JSON library:

```java
// The gateway's audit.key.pub, in hex, from its operator: never from the answer.
byte[] key = HexFormat.of().parseHex(Files.readString(Path.of("audit.key.pub")).strip());
try {
  String json = TunnelwardReceipt.verify(key, response.headers().firstValue("tw-receipt").orElseThrow());
  // json is {"v":1,"issued":...,"key":"...","request_id":"...",...,"decision":"forwarded","status":200}
} catch (TunnelwardReceipt.InvalidReceiptException e) {
  // e.kind(): MALFORMED, SIGNATURE, PAYLOAD or KEY
}
```

A receipt proves what the gateway saw and decided, not the answer's
body: the gateway signs it before the answer is sent, so the result
digest is only in its audit log. Checked against receipts the Rust
gateway issues by `scripts/sdk-interop.sh`; not yet published to Maven
Central.

## Connector-signed answers

`TunnelwardAnswer.verify` checks a `tw-answer` header the way
`tunnelward answer verify` does
([ADR 0023](../../../docs/adr/0023-connector-signed-answers.md)): a
connector with an `[answers]` key signs the SHA-256 of the request it got
and of the answer it sent, so a gateway that changed either is caught.
Pass the exact bytes you sent and got:

```java
// The connector's answers.key.pub, in hex, from the server's owner: never from the gateway.
byte[] key = HexFormat.of().parseHex(Files.readString(Path.of("answers.key.pub")).strip());
try {
  String json = TunnelwardAnswer.verify(
      key, response.headers().firstValue("tw-answer").orElseThrow(), requestBytes, response.body());
  // json is {"v":1,"issued":...,"key":"...","request_id":"...",...,"status":200}
} catch (TunnelwardAnswer.InvalidAnswerException e) {
  // e.kind(): MALFORMED, SIGNATURE, PAYLOAD, KEY, REQUEST or ANSWER
}
```

No `tw-answer` header means the answer was not signed: a stream, an
answer over the connector's limit, or a connector without a key. Checked
against the vectors in `crates/tw-mcp/tests/vectors/answer-v1.txt`.

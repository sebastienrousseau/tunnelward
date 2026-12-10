<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0023: Answers the connector signs, so the gateway cannot rewrite them unseen

- Status: Accepted, implemented in 0.0.38
- Date: 2026-12-10

## Context

A receipt (ADR 0008) is the gateway's word: it names the request, the
calls, the decision and the status, signed with the gateway's key. It
says nothing of the answer's body, and the gateway could not sign that
anyway: the receipt goes out with the headers, before the body. So a
compromised gateway can change a tool's answer on its way to the agent,
and every receipt and log line still verifies (plan F14, research [S4]
and [S8] on tampered tool results). The party that knows the answer is
the connector, which sits beside the server inside the owner's network
and does not trust the gateway's word for anything else either.

The owner chose (plan decision D31, 2026-12-10) that the connector's
signature travel in its own header beside `tw-receipt`, not inside it
(one header of about 10 KB, which some proxies cap at 8 KB) and not
only in the log (an agent could not check it without a dispute bundle).

## Decision

- **The connector signs what the agent can check itself.** The token
  names the SHA-256 of the request body as the connector received it,
  the SHA-256 of the answer body as the connector sent it, and the
  status. An agent hashes the body it sent and the body it got: if the
  gateway changed either, a digest differs, and no key the gateway holds
  can sign a new token. The request id rides along for correlation
  only; the gateway assigns it, so it proves nothing by itself.
- **`tw-answer` is the receipt's shape with its own label.** Base64url
  of a JSON payload, a dot, and base64url of the composite ML-DSA-65 +
  Ed25519 signature (ADR 0007) over `tunnelward answer v1\0` followed by
  the payload bytes. The payload:

  ```json
  {"v":1,"issued":1765324800000,"key":"<connector key id>",
   "request_id":"01JC...","request_digest":"<hex>",
   "answer_digest":"<hex>","status":200}
  ```

  `key` is the key id of ADR 0008 over the connector's public key.
  Verifying reuses each SDK's receipt code: only the label and the
  fields differ.
- **The connector signs the answers it holds whole.** With
  `[answers] key = "<path>"` in its file, it reads every answer to a
  `tools/call` whole, up to `[answers] max_bytes` (by default the
  result checks' limit of ADR 0020, 1 MiB), and
  signs the body it sends, after any withheld result is replaced; in
  gateway-blind mode (ADR 0016) it signs the sealed body. An answer
  over the limit, a stream, or an answer to anything but `tools/call`
  goes out unsigned; a stdio server's answers are signed the same way,
  by the bridge, with no `tw-answer`. A missing header is
  something an agent that expects one can refuse; it is never a
  signature over a part of the body.
- **The key is the connector's own.** A composite key written by
  `tunnelward answer keygen --out <path>` (owner-only, its public
  half beside it in `<path>.pub`, as for receipt keys), separate from the connector's TLS identity,
  which may be an ECDSA SPIFFE SVID and rotates hourly. The agent's
  operator gets the public half from the server's owner, as they get
  the gateway's receipt key: out of band, never from the gateway.
- **The gateway passes `tw-answer` on and records it.** It never
  strips or rewrites the header. The log entry and the receipt gain the
  token's `answer_digest` and connector key id (`answer_key`), so a
  dispute bundle carries both. The receipt stays format version 1 with
  two optional fields: the SDK verifiers read the fields they need and
  ignore the rest, so an agent on an older SDK still accepts a new
  receipt, and every new verifier accepts an old one. The Rust verifier
  of 0.0.37 and earlier refuses fields it does not know, so `tunnelward
  receipt verify` must be 0.0.38 or later for a receipt with them. A
  version bump would have made every older agent refuse every receipt.
- **Checking is offline.** `tunnelward answer verify --key <connector
  public key> --request <file> --answer <file> <token>` checks the
  signature, the key id and both digests, and the SDKs gain the same
  call (`verifyAnswer` and its Java and .NET forms).
- **Test vectors** in `crates/tw-mcp/tests/vectors/answer-v1.txt`,
  written by `crates/tw-mcp/examples/answer_vectors.rs`: a composite
  public key, a request and answer body, tokens they make, and the
  same token after each change that must break it (a byte of the
  answer, of the request, of the payload, of either signature half,
  another key, an unreadable key, the receipt label, a lying key id),
  with payloads of each field's wrong type and text that is no token
  at all: 32 cases. Each verifier must reach the first of malformed,
  signature, payload, key, request and answer that applies, in that
  order; `answer_vectors.rs` holds Rust to every verdict, and each SDK
  through `scripts/sdk-interop.sh`.

## What this does not do

- It does not make the gateway honest about anything else: what it
  forwards, refuses or logs is still its word, signed by its key.
- An answer the connector did not hold whole is not covered. Signing a
  stream needs its digest after the last byte, in an HTTP trailer,
  which neither every proxy nor the agents' HTTP clients pass on.
- A connector that is itself compromised signs whatever it is told:
  the token moves the trust from the gateway to the connector, which
  the server's owner runs.
- RFC 3161 timestamps on checkpoints, the rest of plan item P1.9,
  wait for decision D16 (an in-house ASN.1 codec or a new dependency).

## Consequences

- An answer to `tools/call` carries a 4.9 KB header more when signing
  is on. Up to 64 KiB, signing takes the time of one receipt (145 to
  224 µs against 154 to 164 µs for a receipt, in one session on the
  development laptop); at the 1 MiB limit hashing dominates and it takes
  0.7 to 1.0 ms (`tunnelward-bench answers`, docs/BENCHMARKS.md). The
  connector pays it, not the gateway.
- With signing on, every `tools/call` answer is read whole before it
  goes on, as with the result checks; a server that streams long
  results should keep them under the limit or accept them unsigned.
- Old agents ignore the header and still verify receipts; only an agent
  with a 0.0.38 SDK can check the answer.

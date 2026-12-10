<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Threat model

What Tunnelward protects, from whom, where the trust boundaries are,
and which control answers each threat. A control is listed as **built**
only when code and a test enforce it, with the test named; anything else
is **planned**, with the release it is planned for in the
implementation plan. The external review's scope is
[REVIEW-SCOPE.md](REVIEW-SCOPE.md).

## What is protected

- **The services behind the connector**: internal MCP servers and
  HTTP APIs that must not be reachable except through the gateway, and
  only by the callers policy allows.
- **Tool calls and their answers**: confidential in transit; in
  gateway-blind mode, confidential from the gateway too.
- **Routes**: a route (`mcp/payments`) must reach only the connector
  that owns it.
- **The audit log**: a complete, tamper-evident record of who called
  what, which holds up in a dispute.
- **Keys**: connector SVID keys, the gateway's TLS and enrolment CA
  keys, the composite signing keys, gateway-blind keys.

## Trust boundaries

```text
 agent ──(1)── gateway ingress ── gateway ──(2)── connector ──(3)── target service
                    │                                 │
                 admin API (4)                  SPIRE agent or
                                                enrolment CA (5)
```

1. **Agent to gateway**: the internet or a corporate network. The agent
   is untrusted: it may be an attacker, or a real assistant steered by
   prompt injection. TLS 1.3; OAuth bearer tokens when `[agents]` is set.
2. **Connector to gateway**: the connector dials out. Mutual TLS 1.3,
   ALPN `tw/1`, one register frame, then HTTP/2 with reversed roles. The
   gateway trusts a connector only for what its certificate proves.
3. **Connector to target**: loopback, a Unix socket, or a child process
   over stdio. The connector trusts its target as much as the operator
   who configured it, and no further for the tools the target describes.
4. **Admin API**: a separate listener; a bearer token is required
   unless it is bound to loopback. It serves the read-only console
   (`/console`) under the same check.
5. **Identity issuance**: the SPIFFE Workload API over a local Unix
   socket, or the gateway's enrolment endpoints with a one-time token.

## Adversaries

- **A malicious or injected agent**: sends anything the ingress accepts,
  replays tokens it has seen, tries tools it should not have.
- **A rogue connector**: holds a valid certificate for some identity and
  tries to claim another identity's route, or floods the gateway.
- **A malicious or compromised MCP server** behind a legitimate
  connector: rewrites its tool descriptions (rug pull), hides
  instructions in them (tool poisoning), or puts instructions in its
  answers.
- **A network attacker** on any hop, including one recording traffic to
  decrypt later with a quantum computer.
- **A curious or compromised gateway operator**, for gateway-blind
  routes only: otherwise the gateway is trusted with what it routes.

Out of scope: a compromised host running the connector or gateway (it
holds the keys), the model's own behaviour, and the target service's
own logic.

## Threats and controls

| Threat | Example | Control | Status |
| :--- | :--- | :--- | :--- |
| Spoofing a connector | A rogue connector registers `mcp/payments` | Mutual TLS with an X.509-SVID; the register frame's SPIFFE ID must be the certificate's (`admit.rs`); a route belongs to the identity holding it or to those `[[connectors.owners]]` names (FR-3) | Built: `tw-gateway/tests/ownership.rs`, `admission.rs` |
| Admitting an untested server | A connector fronts a server nobody reviewed | Admission by a signed passmcp statement about the route's target, recent enough, not revoked (FR-5, ADR 0009), signed by a key the route names when it names any (`keys`); the connector reports its server's name and version (ADR 0017) | Built: `tw-gateway/tests/attestation.rs`, `registration_audit.rs`, `tw-attest/tests/rules.rs`, `tw-cli/tests/attest_commands.rs` |
| Rug pull | A reviewed tool comes back with a rewritten description or schema | Per-tool SHA-256 digests pinned at registration; a new or changed tool, or another server, is replaced with a JSON-RPC error before the agent sees it (ADR 0017) | Built: `tw-connector/tests/pinned.rs` |
| Tool poisoning | A tool description tells the agent to read a key file | Enforcement outside the model: per-tool policy, deny by default (FR-4), approval of high-impact calls (FR-17). Deterministic checks on tool metadata at registration (ADR 0019): hidden Unicode, instructions, encoded text, links, names. Heuristic: plain polite English instructions can pass ([tool-checks.md](../tool-checks.md)) | Built: `tw-gateway/tests/policy.rs`, `approval.rs`; `tw-mcp/tests/corpus.rs`, `tw-connector/tests/pinned.rs` |
| Tool squatting and shadowing | Two servers expose `transfer`, or a homoglyph of it | Routes owned by identity. Normalised tool names, one definition per name across route sets, kept routes included (`tw/2`); homoglyph and non-ASCII names refused at the connector (ADR 0019) | Built: `ownership.rs`, `tw-gateway/tests/tools.rs`. A `tw/1` connector sends no names |
| Injection through results | A tool's answer carries instructions for the agent's next call | Policy decides each call on its own. The connector's result checks (ADR 0020) withhold a `tools/call` result with hidden Unicode or text addressed to the model, gateway-blind routes included, as the connector checks before it seals. Each finding (tool, kind, where; never the text) is written to the audit log, except on gateway-blind routes; a server cannot forge one. Heuristic: 7 of 24 poisoned results pass, plain English among them, and none of InjecAgent's 1,054 plain-English attacks is withheld; the policy on each call is the control ([tool-checks.md](../tool-checks.md#results)) | Built: `tw-connector/tests/results.rs`, `tw-gateway/tests/result_findings.rs`, `blind.rs`, `tw-mcp/tests/results_corpus.rs` |
| Tampering in transit | Rewriting a call between agent and service | TLS 1.3 on every hop, no TLS 1.2 compiled in | Built: `tw-crypto/tests/handshake.rs` |
| Tampering by a compromised gateway | The gateway rewrites a tool's answer, or the call it forwards | Gateway-blind mode seals the call and its answer (ADR 0016, experimental). A connector with an `[answers]` key signs the SHA-256 of the request it got and of the answer it sent to each `tools/call` (ADR 0023) in a `tw-answer` header; the agent checks both against what it sent and got with its SDK's verifier or `tunnelward answer verify`, and the receipt records the answer's digest and key. Not covered: streams, answers over `[answers] max_bytes` and other methods go unsigned, so an agent must refuse an answer without the header when it expects one; and a gateway that drops the header is seen only that way | Built: blind mode (`tw-gateway/tests/blind.rs`); signed answers (`tw-mcp/tests/answer.rs`, `answer_vectors.rs` with each SDK, `tw-connector/tests/answers.rs`, `tw-gateway/tests/audit.rs`, `tw-cli/tests/answer_files.rs`) |
| Repudiation | "The agent never called that tool" | Hash-chained audit log with composite ML-DSA-65 + Ed25519 signed checkpoints and per-call receipts; registrations recorded (FR-10, FR-15) | Built: `tw-audit/tests/log.rs`, `tw-gateway/tests/audit.rs`, `registration_audit.rs` |
| Harvest now, decrypt later | Recording connector traffic for a future quantum computer | X25519MLKEM768 offered first on every hop; `HybridOnly` refuses classical-only peers | Built: `tw-crypto/tests/handshake.rs` |
| Disclosure to the gateway operator | The operator reads payment arguments | Gateway-blind mode: HPKE with X-Wing to the connector's key; the gateway routes and polices by tool name but reads neither call nor answer | Built, experimental: `tw-gateway/tests/blind.rs` |
| Disclosure through the admin API | The inventory leaks peer addresses | Admin token required off loopback; addresses redacted unless `?redaction=internal` | Built: `tw-gateway/tests/admin.rs` |
| Script injection through the console | A tool name, path or client id in the log carries markup that runs in the operator's browser | Every value escaped; a Content-Security-Policy allowing no script and no framing; `nosniff`, `no-store`; the console only reads (any other method is 405) | Built: `tw-gateway/tests/console.rs` |
| A false record shown as evidence | A console search or dispute bundle shows an entry the signed log does not back | Search verifies the whole log first and refuses one that fails; a bundle is checked against the gateway's key before it is served, and its reader checks it again with a key they hold | Built: `tw-audit/tests/search.rs`, `tw-gateway/tests/console.rs` |
| Exhausting the gateway through the console | Many searches each read the whole log | Searches run off the request path, at most `[admin] console_searches` at once; more get 503 | Built: `tw-gateway/src/admin/console/mod.rs` (unit test) |
| Tampering through the admin API | A holder of the admin token swaps in a signing key of their own, or a weaker policy | `POST /keys/rotate` and `POST /policy/reload` carry no key or policy: they re-read the gateway's own file, which must pass every check; both are audited, and `audit verify` trusts only the public keys the verifier names | Built: `tw-cli/tests/admin_actions.rs` |
| Spoofing an agent | A script sets `User-Agent` or MCP `clientInfo` to a known assistant | Declared fields never count as identity; provider address ranges, HTTP message signatures and the OAuth client id decide (FR-12, FR-14) | Built: `tw-gateway/tests/mismatch.rs`, `providers.rs`, `bot_auth.rs` |
| Choosing one's own address | A forged `X-Forwarded-For` | Forwarding and PROXY headers believed only from `[ingress] trusted_proxies`; those a sender adds are removed | Built: `tw-gateway/tests/ingress.rs` |
| Token replay | A leaked bearer token used from another host | Tokens bound to a TLS certificate (RFC 8705), `jti` cache, idempotency keys on high-impact tools (FR-13) | Built: `tw-gateway/tests/cert_bound.rs`, `dpop.rs`, `idempotency.rs` |
| Elevation of privilege | An agent with a read scope calls a write tool | Per-tool policy (FR-4, ADR 0006); OAuth scopes and resource indicators (RFC 8707) checked per call | Built: `tw-gateway/tests/policy.rs`, `agent_auth.rs` |
| Delegation confusion | An agent acting for a user calls what the user may not | OAuth subject and client per call. RFC 8693 `act` chains with a depth limit; user and client subjects told apart, and tools that act for a user denied to a client acting for itself (`user_tools`); rules on the actor (ADR 0021). The agent never exceeding its user rests on the authorisation server's exchange policy | Built: `tw-gateway/tests/delegation.rs`, `agent_auth.rs`; Keycloak live (`scripts/identity-e2e.sh keycloak`). An issuer outside the known conventions names its client claim (`client_claim`); one that marks clients no way at all has them read as users |
| Abuse through allowed tools | An injected agent exports data one permitted call at a time | Risk score, canaries, out-of-band approval (FR-16, FR-17) | Built: `tw-gateway/tests/risk.rs`, `approval.rs` |
| Credential exposure | A static key for the downstream system sits in the agent's config | Agent tokens are never forwarded to connectors. The connector holds the downstream key (`[target.credential]`, a file or a Vault or OpenBao secret, rotated in place) and sets it on every request to the target in place of any copy the agent sent; it never crosses the tunnel (ADR 0022). HTTP targets only | Built: `tw-gateway/tests/credential.rs` (each hop captured), `tw-cli/tests/credential_files.rs`, Vault and OpenBao live (`scripts/identity-e2e.sh`) |
| Tools seen but not allowed | An agent reads the name and description of tools it may not call, and an instruction injected into what it reads names them | `filter_lists`: `tools/list` holds only the tools the policy lets this caller call; an unreadable list is withheld, `TW-P009` (ADR 0022). Opt-in per path; not on gateway-blind paths | Built: `tw-gateway/tests/listed.rs` |
| Headers that name another call | An MCP 2026-07-28 request whose `Mcp-Method` or `Mcp-Name` header names one call while its body makes another, so a proxy, a WAF or a log that reads headers sees the wrong tool | The gateway holds both headers to the body before policy, on `tools/call`, `resources/read` and `prompts/get` (values compared decoded, case-sensitive); a mismatch is refused with 400 and -32020, `TW-I015`. A batch cannot be mirrored | Built: `tw-mcp/src/headers_tests.rs`, `tw-gateway/tests/mcp.rs` |
| Denial of service | Header floods, stream floods, slow peers, registration storms | Hard limits checked before allocation (`tw-proto/src/limits.rs`), `h2`'s rapid-reset mitigation, timeouts on every wait, per-address token buckets; per-OAuth-client buckets (`[limits.per_client]`) | Built: `tw-gateway/tests/ingress_limits.rs`, `per_client.rs`, `cranker.rs`, `tw-proto/tests/properties.rs` |
| A stolen connector key | An SVID key copied from a host | Short-lived SVIDs (enrolment default 3,600 s); revoking an enrolment stops renewal; drain by connector, route or peer | Built: `tw-gateway/tests/enrolment.rs`, `drain.rs` |

## Known gaps

The planned rows above, and:

- No certificate revocation lists or OCSP: a stolen SVID stays valid
  until it expires (at most one lifetime).
- passmcp statements name the server, not its tools, so an attestation
  cannot pin the tool set yet: it waits for passmcp statements that name
  each tool's digest (none does as of passmcp v0.0.11).
- Audit checkpoints are signed but not anchored to an outside timestamp
  authority (RFC 3161): it waits for the choice of authority (plan
  decision D16).
- No formal model of the register handshake or gateway-blind mode.

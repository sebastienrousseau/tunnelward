<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Architecture

Tunnelward has two running parts. The **gateway** is the one public
process: agents send it requests, connectors dial into it. A
**connector** runs next to the service it fronts, dials out to the
gateway, and serves the requests that come back over the connection it
opened. The service needs no inbound port. The terms are defined in
[the manual's concepts chapter](manual/01-concepts.md); the decisions
behind each part are in the [ADRs](adr/README.md).

```text
 AI agent ──HTTPS (X25519MLKEM768)──▶ ┌────────────── gateway ──────────────┐
                                      │ ingress ─▶ judge ─▶ route ─▶ pool    │
 operator ──admin API (token)───────▶ │ admin      audit log, receipts       │
                                      └──────────────────▲───────────────────┘
                                                         │ TLS 1.3, mutual, X25519MLKEM768,
                                                         │ dialled OUT by the connector;
                                                         │ HTTP/2 with the roles reversed
                                      ┌──────────────────┴───────────────────┐
                                      │ connector: register, serve, guard    │
                                      └──────────────────┬───────────────────┘
                                                         │ loopback HTTP, Unix socket or stdio
                                                    target service (MCP server, API)
```

## The two connections

**Connector to gateway.** The connector opens TLS 1.3 with its X.509-SVID
(mutual TLS, ALPN `tw/1`) and sends one length-prefixed `Register` frame:
its routes, domains, capacity and, optionally, a passmcp attestation and
its MCP server's description. The gateway reads the SPIFFE ID from the
certificate it verified, checks route ownership and the attestation, and
answers `Accept` or `Reject`. After `Accept` the same stream becomes
HTTP/2 with the gateway as client and the connector as server
([ADR 0001](adr/0001-reverse-http2.md)). The register frame is the only
input Tunnelward parses itself before the peer's identity is known: it is
bounded to 64 KiB, fuzzed, run under Miri and proved with Kani. Everything
after it is framed by `h2`. The lease that `Accept` grants ends with a
drain and a fresh dial ([ADR 0005](adr/0005-leases-renew-by-reconnecting.md)),
which is how renewed SVIDs and revocations take effect.

**Agent to gateway.** The ingress is a hyper service per client
connection. For each request it:

1. resolves the client address (PROXY protocol and trusted forwarders)
   and applies the per-address limits;
2. authorises the agent when `[agents]` is set: an OAuth 2.1 bearer JWT,
   with DPoP or certificate binding where a path asks for it, and Web Bot
   Auth signatures; this sets the request's *evidence level*;
3. buffers the body up to `max_body` and reads the MCP JSON-RPC envelope
   (method, tool, argument digest), never the rest;
4. judges the call: risk score, then tool policy, then out-of-band
   approval for a high-impact tool (`ingress/judge.rs`);
5. routes it by host and longest path prefix to a connector's pool, where
   it waits in arrival order if every connection is at capacity;
6. streams the answer back, writing the audit entry and, when
   `receipts = true`, a signed `tw-receipt` header.

A refusal at any step is the gateway's own answer, with an error id from
[errors.md](errors.md), and is audited like a forwarded call.

## Crates

The licence boundary follows what an embedder needs
([D8, GOVERNANCE.md](../GOVERNANCE.md)): the protocol and SDK closure is
permissive, the gateway and its controls are GPL.
`scripts/licence-boundary.sh` fails the gate if a permissive crate
depends on a GPL one.

| Crate | Licence | Holds | Depends on (workspace) |
| :--- | :--- | :--- | :--- |
| `tunnelward-proto` | MIT OR Apache-2.0 | register frames, limits, error codes | none |
| `tunnelward-crypto` | MIT OR Apache-2.0 | TLS configuration (hybrid PQ first), composite signatures, X-Wing, HPKE | none |
| `tunnelward-identity` | MIT OR Apache-2.0 | X.509-SVIDs, SPIFFE IDs, the Workload API, enrolment | proto |
| `tunnelward-mcp` | MIT OR Apache-2.0 | the MCP envelope parser, gateway-blind sealing | crypto |
| `tunnelward-connector` | MIT OR Apache-2.0 | registration, the HTTP/2 server, forwarding, the stdio bridge, the tool-list guard | crypto, mcp, proto |
| `tunnelward-conformance` | MIT OR Apache-2.0 | protocol checks any implementation can run against a gateway | crypto, proto |
| `tunnelward-testpki` | MIT OR Apache-2.0 | test-only certificates and keys | crypto |
| `tunnelward-policy` | GPL-3.0-only | per-tool policy and evidence levels | none |
| `tunnelward-audit` | GPL-3.0-only | the hash-chained log, checkpoints, pseudonyms, receipts, OCSF | crypto |
| `tunnelward-risk` | GPL-3.0-only | velocity, sequence drift, canaries | audit |
| `tunnelward-attest` | GPL-3.0-only | passmcp attestation: DSSE and Sigstore bundles, per-route rules | audit, crypto, proto |
| `tunnelward-gateway` | GPL-3.0-only | ingress, registry, routing, pools, admission, admin API, approval | attest, audit, crypto, identity, mcp, policy, proto, risk |
| `tunnelward` | GPL-3.0-only | the command-line tool, control plane alpha and operator alpha | all of the above |
| `tunnelward-bench` | GPL-3.0-only, unpublished | latency, memory and scaling benchmarks | audit, connector, crypto, gateway, proto, testpki |

The SDKs in `sdk/` are permissive too: gateway-blind helpers and receipt
verifiers in TypeScript and Java, and a Testcontainers module for Java.

## State

A gateway keeps its live connectors, routes and wait queues in memory
(`registry.rs`). What must hold across several gateways (replay caches,
rate-limit counters, risk velocity) goes to a Redis-compatible store when
`[state]` is set ([ADR 0004](adr/0004-state-shared-across-gateways.md));
replay checks fail closed and rate limits fail open when the store is
down. The audit log is a local JSON Lines file written by its own thread
through a bounded queue ([ADR 0008](adr/0008-audit-log-and-receipts.md));
a full queue drops and records the gap rather than slow a request.

## Trust boundaries

- **The internet to the ingress**: every agent request is untrusted until
  its token and evidence are checked; nothing but the envelope is parsed.
- **The connector listener**: nothing is trusted before the TLS handshake
  verifies the certificate chain; the register frame is the only
  pre-identity parser.
- **The gateway to the connector**: the gateway is trusted to route, not
  to read: in gateway-blind mode it sees the tool name but not the
  arguments or the answer ([ADR 0016](adr/0016-gateway-blind-mode.md)),
  and the connector pins its server's tool list
  ([ADR 0017](adr/0017-server-descriptor-and-tool-guard.md)).
- **The operator**: the admin API needs a bearer token or loopback.

The full list of threats, each with its control and the test that
enforces it, is the [threat model](security/THREAT-MODEL.md).

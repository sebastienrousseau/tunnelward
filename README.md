<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!--
README template. Global rules: see ~/Code/AGENTS.md and ~/Code/REPO-STANDARD.md.
Releases adhere strictly to https://github.com/sebastienrousseau/passmcp/releases/tag/v0.0.5
-->

<p align="center">
  <img src=".github/logo.svg" alt="Tunnelward logo: an arch-shaped tunnel entrance" width="128" />
</p>

<h1 align="center">Tunnelward</h1>

<p align="center">
  Serve AI agents from behind a firewall: services dial out to a gateway, prove what they are, and need no inbound port.
</p>

<p align="center">
  <a href="https://github.com/sebastienrousseau/tunnelward/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/sebastienrousseau/tunnelward/ci.yml?branch=main&style=for-the-badge&logo=github&label=Build" alt="Build" height="28" /></a>
  <a href="https://crates.io/crates/tunnelward"><img src="https://img.shields.io/crates/v/tunnelward.svg?style=for-the-badge&color=fc8d62&logo=rust" alt="Registry" height="28" /></a>
  <a href="https://docs.rs/tunnelward"><img src="https://img.shields.io/badge/docs.rs-tunnelward-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs" alt="Docs" height="28" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sebastienrousseau/tunnelward"><img src="https://img.shields.io/ossf-scorecard/github.com/sebastienrousseau/tunnelward?style=for-the-badge&label=OpenSSF%20Scorecard&logo=openssf" alt="OpenSSF Scorecard" height="28" /></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-GPL--3.0--only%20%7C%20MIT%20OR%20Apache--2.0-blue.svg?style=for-the-badge" alt="License: GPL-3.0-only for the gateway and binaries, MIT OR Apache-2.0 for the SDK crates" height="28" /></a>
  <a href="https://github.com/sebastienrousseau/tunnelward/blob/main/docs/POLICIES.md"><img src="https://img.shields.io/badge/MSRV-1.89-93450a.svg?style=for-the-badge&logo=rust" alt="Minimum supported Rust version 1.89" height="28" /></a>
</p>

<p align="center">
  <img src=".github/demo.gif" alt="A terminal prints the tunnelward version, then runs tunnelward dev with an audit key in front of a local web server; curl through the tunnel prints hello from a private service, and the admin API shows one connector with two connections. Then a tool policy permits one agent to read and transfer, marks transfer high impact and forbids calls whose claimed provider the gateway did not see, and tunnelward policy test passes four cases: a read allowed, a transfer denied without cryptographic evidence, a claimed Claude the gateway did not see denied, another agent denied. Last, a request's tw-receipt header is checked offline with tunnelward receipt verify, which prints the request id, method, host, path, evidence, request digest, decision and status, and tunnelward audit verify reports the log of 4 lines signed to its end" width="100%" />
</p>

---

## Contents

**Getting started**

- [Install](#install): from source with cargo
- [Requirements](#requirements): toolchain floor, platforms
- [Quick Start](#quick-start): build the workspace and run the gate

**The Tunnelward ecosystem**

- [The Tunnelward ecosystem](#the-tunnelward-ecosystem): tunnelward-proto, tunnelward-crypto, tunnelward-identity, tunnelward-attest, tunnelward-policy, tunnelward-mcp, tunnelward-audit, tunnelward-risk, tunnelward-gateway, tunnelward-connector, tunnelward-conformance, tunnelward-guard, tunnelward

**Library reference**

- [Capabilities at a glance](#capabilities-at-a-glance): the current surface by theme
- [Ecosystem comparison](#ecosystem-comparison): short matrix; full table at [`docs/COMPARISON.md`](docs/COMPARISON.md)
- [Benchmarks](#benchmarks): headline numbers; full table at [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
- [Features](#features): module-level capability list
- [Configuration](#configuration): core options
- [Examples](#examples): runnable example index

**Operational**

- [When not to use Tunnelward](#when-not-to-use-tunnelward): limitations
- [Development](#development): make targets, fuzzing, CI
- [Security](#security): guarantees and compliance
- [Documentation](#documentation): all reference docs
- [Stability guarantees](#stability-guarantees): SemVer axis, output stability, minimum toolchain discipline
- [License](#license)

---

## Install

### The `tunnelward` binary

```bash
cargo install --locked tunnelward
```

Pre-built binaries for Linux (static musl), macOS and Windows, with
checksums, an SBOM and build provenance, are on each
[GitHub Release](https://github.com/sebastienrousseau/tunnelward/releases).
A container image is at `ghcr.io/sebastienrousseau/tunnelward`.
From 0.0.31 each release also carries `.deb` and `.rpm` packages, and
the repository is a Nix flake (`nix profile install
github:sebastienrousseau/tunnelward`); [docs/PACKAGING.md](docs/PACKAGING.md)
lists every way to install it, and which registries are still to come.

From a checkout, `make install` puts the binary, its manual page and
bash, zsh and fish completions under `PREFIX` (default `/usr/local`;
`DESTDIR` stages it for a package). Any copy of the binary prints them
too: `tunnelward man` and `tunnelward completions
bash|zsh|fish|powershell`.

### As a Rust library

```toml
[dependencies]
tunnelward-connector = "0.0.39"   # embed a connector in your service
tunnelward-gateway = "0.0.39"     # embed a gateway in your server
```

`tunnelward-proto` and `tunnelward-crypto` are the wire protocol and
the TLS configuration underneath; `tunnelward-identity` reads a
connector's SPIFFE ID from its X.509-SVID, fetches SVIDs from the
SPIFFE Workload API, and holds the CA a gateway enrols connectors with;
`tunnelward-mcp` parses MCP
envelopes. API documentation is on
[docs.rs](https://docs.rs/tunnelward-connector).

---

## Requirements

- Rust 1.89 or newer ([policy](docs/POLICIES.md)).
- CI tests Linux (x86_64 and aarch64), macOS and Windows on stable, and
  Linux on 1.89.

---

## Quick Start

Put a stdio MCP server behind a tunnel on your machine, or a local HTTP
service with `--to http://127.0.0.1:8080`:

```bash
curl -fsSLO https://raw.githubusercontent.com/sebastienrousseau/tunnelward/main/examples/hello-mcp/server.py
tunnelward dev -- python3 server.py   # gateway and connector, one process
```

Agents now reach the server's `hello` tool at `http://127.0.0.1:8000/mcp`.
The [five-minute quickstart](docs/QUICKSTART.md) goes on to call it,
connect an agent and check the signed audit log; the gate runs it as
written on every change.

`tunnelward dev` runs a gateway and a connector together. The connector
dials the gateway over the same mutual TLS, with post-quantum key
exchange, that a real deployment uses, using throwaway certificates made
at startup, and every listener stays on loopback. Add
`--admin 127.0.0.1:9000` to see `/inventory` and `/metrics`.

---

## The Tunnelward ecosystem

One crate per concern, so the protocol core can be fuzzed and audited on
its own.

| Component | Purpose | Use case |
| :--- | :--- | :--- |
| `tunnelward-proto` | Register frames, limits, error codes | Parsing what a connector sends before its identity is known |
| `tunnelward-crypto` | rustls configuration with hybrid post-quantum key exchange | X25519MLKEM768 on every TLS hop |
| `tunnelward-identity` | The SPIFFE ID in an X.509-SVID; the Workload API client; the enrolment CA and signing requests | Proving which workload a connector is |
| `tunnelward-attest` | passmcp attestations in DSSE envelopes or Sigstore bundles, checked offline; per-route rules and revocation | Admitting only connectors whose MCP server passed passmcp |
| `tunnelward-policy` | Per-tool policy and evidence levels (Cedar later, behind the same trait) | Allowing or denying each `tools/call` |
| `tunnelward-mcp` | MCP envelope parsing, Streamable HTTP, SSE | Reading the method and tool name without parsing the body |
| `tunnelward-audit` | Hash-chained log with signed checkpoints, pseudonyms, signed call receipts, offline verifier, OCSF export | Proving what was allowed, after the fact |
| `tunnelward-risk` | A 0 to 100 risk score from velocity, tool-sequence drift, canary tools and canary records | Refusing a scripted bulk export, ending a session that touched a canary |
| `tunnelward-gateway` | Ingress, routing, admission, admin API | The public side agents connect to |
| `tunnelward-connector` | Outbound registration, stdio bridge | The private side next to the MCP server |
| `tunnelward-conformance` | Protocol checks run against a gateway as a connector, conformance 1.0 | Showing a gateway, ours or another, speaks `tw/1` and refuses what it must |
| `tunnelward-guard` | A guard between an agent and one MCP server on the same computer: pinned tools, a question to the person, a locked server, a signed list | Letting a desktop agent use a tool without trusting it |
| `tunnelward` | The `tunnelward` binary | Operating all of the above |

---

## Capabilities at a glance

| Area | Capability | Status |
| :--- | :--- | :--- |
| CLI | `tunnelward --version`, `--help` | Shipped in 0.0.1 |
| Protocol | Register, Accept, Reject frames; length-prefixed CBOR codec | Shipped in 0.0.2 |
| Transport | Reverse HTTP/2 over the connector's outbound TLS connection | Shipped in 0.0.4 |
| Routing | Domain (exact or `*.` wildcard), longest route, catch-all `*`; pluggable resolver | Shipped in 0.0.4, resolver in 0.0.5 |
| Load | Pools, least-loaded of two random picks, capacity per connector, bounded wait queue with `Retry-After`, routes kept after connectors leave | Shipped in 0.0.5 |
| Forwarding | Connector forwards to a local HTTP/1.1 server over TCP, TLS with a pinned CA, or a Unix socket; request hook | Shipped in 0.0.5, hook in 0.0.6 |
| Resilience | Several connections to several gateways, DNS discovery, jittered reconnects, lease renewal with no lost request, keep-alive pings | Shipped in 0.0.6 |
| Operations | Drain by connector, route or address with a deadline; graceful connector shutdown; connector source allowlist | Shipped in 0.0.6 |
| Ingress | HTTP/1.1 and HTTP/2 (TLS, ALPN) for agents; streaming responses with backpressure; client address from trusted proxies only, PROXY v1/v2; URL, body, timeout and rate limits; observer hooks | Shipped in 0.0.7 |
| Crypto | TLS 1.3 only; hybrid PQ key exchange (X25519MLKEM768) first, optional hybrid-only; mutual TLS | Shipped in 0.0.3 |
| Operating | Admin API on its own listener (health, readiness, inventory with redaction, metrics, drain); `tunnelward dev`, `gateway`, `config check` and `doctor`; stable error ids | Shipped in 0.0.8 |
| MCP and provenance | MCP envelope parsing (method, tool, declared client); a request id on every request; declared User-Agent and `traceparent` recorded | Shipped in 0.0.9 |
| Live changes | Dark mode per connector, route or address; certificates reloaded from disk without a restart; `tunnelward connector`; CORS per path | Shipped in 0.0.9 |
| Connector identity | The registered SPIFFE ID must be the one in the connector's X.509-SVID; routes owned by identities; registrations per source, domains per gateway and routes per identity enforced | Shipped in 0.0.10 |
| Agent authorisation | OAuth 2.1 resource server per the MCP authorisation spec: bearer JWTs (ES256, RS256, PS256, EdDSA) checked against each issuer's JWK Set, audience, expiry and scopes; protected-resource metadata (RFC 9728); tokens never passed to connectors | Shipped in 0.0.11 |
| SVID rotation | Connector SVIDs from the SPIFFE Workload API or from files, rotated without a restart; an SVID for another identity is refused | Shipped in 0.0.11 |
| Enrolment | A connector with no SVID redeems a one-time token bound to a SPIFFE ID for a short-lived SVID from the gateway's CA, then renews with a new key before it expires; `tunnelward enrol ca`, `token` and `revoke` | Shipped in 0.0.11 |
| Provider identification | Requests from Anthropic's and OpenAI's published egress ranges tagged with the provider, from a signed, versioned snapshot (`tunnelward providers`); Web Bot Auth signatures (RFC 9421) from listed agents raise the tag to signature level, with a nonce replay check | Shipped in 0.0.11 |
| Shared state | Replay caches and rate limits shared by several gateways through a Redis-compatible store (`[state]`), so a replay is caught whichever gateway it reaches; replay checks fail closed and rate limits fail open when the store is down | Shipped in 0.0.12 |
| Token replay defences | DPoP-bound tokens (RFC 9449) work only with a proof by their key; certificate-bound tokens (RFC 8705) only from their certificate; paths can demand bound or single-use tokens (`[[agents.paths]]`); replays refused across gateways | Shipped in 0.0.12 |
| Tool policy | Permit or forbid each MCP call by agent, provider, path, method, tool and evidence level, with the D6 baseline; a denied call gets a JSON-RPC error and never reaches the connector; hot reload and `tunnelward policy test`; idempotency keys on high-impact tools | Shipped in 0.0.12 |
| Post-quantum signatures | Provider snapshots signed with a composite ML-DSA-65 + Ed25519 key; both halves must verify; ML-DSA-65 checked against NIST ACVP vectors | Shipped in 0.0.12 |
| Claim mismatches | A `User-Agent` or MCP `clientInfo` naming a provider the gateway did not see is recorded as a mismatch, and policy can forbid such calls | Shipped in 0.0.13 |
| stdio bridge | A connector serves a local stdio MCP server as Streamable HTTP through the tunnel: one process per session, an event stream with `Last-Event-ID` resumption (`[target] stdio`); checked in CI against the MCP reference server, server-everything 2.0.1 | Shipped in 0.0.13 |
| Benchmarks | Added latency, memory per connection and scaling measured against NFR-1 to NFR-3, with method and caveats (`docs/BENCHMARKS.md`, `cargo xtask bench`) | Shipped in 0.0.13 |
| Audit log | Every request, admin action and connector registration (accepted or refused, with the identity the certificate proves and the attestation it was admitted with) in a hash-chained JSON Lines log with composite ML-DSA-65 + Ed25519 signed checkpoints; client addresses and certificates as keyed-hash pseudonyms, arguments and results as digests; raw addresses only on opt-in, beside the chain, for at most 30 days (`[audit]`, `tunnelward audit verify`, `audit export` to OCSF 1.3.0) | Shipped in 0.0.14; registrations Shipped in 0.0.18 |
| Call receipts | An opt-in signed `tw-receipt` on every answer, naming the request, caller, calls, decision and status, checked offline with `tunnelward receipt verify` | Shipped in 0.0.14 |
| .NET SDK | Receipt verification and the agent side of gateway-blind mode for .NET 10, with no NuGet dependency (`sdk/dotnet`); ML-DSA and ML-KEM from the platform (Windows, or Linux with OpenSSL 3.5), Ed25519 and X25519 written in-house and checked against aws-lc ([ADR 0018](docs/adr/0018-dotnet-sdk-crypto.md)) | Shipped in 0.0.27 |
| Receipt verifiers in the SDKs | A caller checks a `tw-receipt` in its own code with only its runtime: TypeScript on Node 24.7 or later, Java on JDK 25 or later (`sdk/*/receipt`); both halves of the composite signature must verify, with the same verdicts as the CLI | Shipped in 0.0.26 |
| Live reload and key rotation | `POST /policy/reload` and `POST /keys/rotate` on the admin API: the file's certificates, policy and attestation rules swapped in at once, and the audit log and receipts signed by a new key with no unsigned gap; both audited | Shipped in 0.0.26 |
| Per-route Web Bot Auth rule | `[[providers.routes]]` sets `on_invalid` for one route, so a sensitive route refuses a failing signature while the rest downgrade | Shipped in 0.0.26 |
| Manual page and completions | `tunnelward man` and `tunnelward completions bash\|zsh\|fish\|powershell`, generated from the help text, and `make install` with `PREFIX` and `DESTDIR` | Shipped in 0.0.26 |
| SLOs, alerts and runbooks | A per-route availability and latency objective, seven Prometheus alerts in the Helm chart (`prometheusRule.enabled`) that defend them, and a runbook per alert in [`docs/runbooks/`](docs/runbooks/README.md) | Shipped in 0.0.26 |
| Admission by attestation | A route can admit only connectors that present a passmcp statement about one of its targets, signed (cosign or DSSE) by a key the gateway trusts, recent enough and with the checks the route requires; revoking a statement drains its connections (`[attestation]`, `tunnelward attest verify`) | Shipped in 0.0.15 |
| Risk scoring | Every request scored 0 to 100 from velocity per client, tool and IP prefix (counted across gateways), tool-sequence drift, canary tools and canary records; policy can forbid by score (`risk = 70`); a canary refuses the call and ends the session (`TW-I013`); the score is in the audit entry and the span (`[risk]`) | Shipped in 0.0.16 |
| Telemetry | RED metrics per route on `/metrics` (exemplars in OpenMetrics) and a Grafana dashboard; a span per request as OTLP/HTTP JSON, continuing the client's trace, with route, tools, identities, TLS group and risk (`[telemetry]`); no OpenTelemetry SDK | Shipped in 0.0.16 |
| Conformance kit | `tunnelward conformance` runs six protocol checks against a gateway as a connector (ALPN, malformed and over-long frames, version, identity, registration and HTTP/2), each with a permanent id, as text or a versioned JSON report ([`docs/conformance.md`](docs/conformance.md)) | Shipped in 0.0.17; 1.0 in 0.0.32 |
| Kubernetes | Helm chart for the gateway (non-root, read-only root, Secrets for TLS and the admin token, optional ServiceMonitor), published as a signed OCI chart | Shipped in 0.0.17 |
| Testcontainers | Java module starting a gateway and a connector with a throwaway PKI, for integration tests through Tunnelward | Shipped in 0.0.17 |
| Control plane (alpha) | `tunnelward control` signs tool policies operators publish with OIDC tokens (roles `viewer`, `operator`, `admin` from a token claim) and serves them to gateways over mutual TLS; a gateway with `[control]` applies each newer signed bundle and denies every call until its first; publishes and rollbacks are in the audit log with who made them (ADR 0012) | Shipped in 0.0.19 |
| SIEM export | Each audit entry as its OCSF event, live, to syslog (RFC 5424 over TLS, octet-counted) and OTLP logs; a bounded queue that drops and counts rather than slow the log, which stays the record (`[audit.export]`, ADR 0013) | Shipped in 0.0.20 |
| Approval of high-impact calls | A call to a `high_impact` tool runs only with a person's approval of exactly that call (agent, path, tool, arguments): the agent gets MCP's URL elicitation, the approver signs in with OIDC (PKCE), and the approved call runs once (`[approval]`, FR-17, ADR 0014) | Shipped in 0.0.20 |
| Crypto inventory | `tunnelward crypto report` lists each connector connection's TLS version, key exchange, cipher suite and certificate key, and counts the hybrid post-quantum ones | Shipped in 0.0.20 |
| Kubernetes operator (alpha) | `tunnelward operator` keeps `TunnelwardGateway` resources running, with route ownership from `ConnectorBinding`s and the tool policy from a `RoutePolicy`; it checks each change with the gateway's own parsers and leaves the running gateway as it is when one fails, saying why in the resource's status (`deploy/operator`, ADR 0015) | Shipped in 0.0.21 |
| Tool-list guard | The connector reports its MCP server's name, version and tool digest at registration, so an attestation pins the version, and refuses any `initialize` or `tools/list` answer showing a new or rewritten tool, or another server, before an agent sees it (`[register.describe]`, ADR 0017) | Shipped in 0.0.23 |
| Policy shadow mode | `shadow` paths in a policy file forward what the policy would deny and log why (`would_deny`), to try a stricter policy on live traffic | Shipped in 0.0.23 |
| Graceful shutdown | On SIGTERM or SIGINT the gateway stops accepting and drains its connections (`[listen] drain_secs`), the connector sends GOAWAY and lets requests finish; both exit 0 | Shipped in 0.0.23 |
| Gateway-blind mode (experimental) | An agent seals a tool call's arguments to the connector's key (HPKE with X-Wing, hybrid post-quantum); the gateway routes, polices and audits by tool name without reading or changing them, and the answer comes back sealed (`[blind]`, `tunnelward blind keygen`, ADR 0016). Agent helpers in TypeScript (Node, browsers) and Java (`sdk/*/blind`) | Shipped in 0.0.22 |
| Offline provenance | Each release carries its signed SLSA provenance as an asset, so a binary is checked with `gh attestation verify --bundle` without GitHub's attestation store | Shipped in 0.0.24 |
| Supply-chain evidence | OpenVEX statements for every advisory the project has dealt with, as a document per release (`scripts/openvex.sh`); the release signing keys in `docs/security/allowed_signers`; a release build that carries no builder path and reproduces (`scripts/release-build.sh`, `scripts/reproduce.sh --remap`) | Shipped in 0.0.28 |
| Identity integrations | Connector SVIDs from SPIRE's Workload API, Vault or OpenBao PKI roles, or cert-manager Secrets, the first three tested against the real servers (`scripts/identity-e2e.sh`); agents' tokens from Keycloak, Entra ID and Okta (manual chapter 9); release binaries built and attested in an isolated workflow, SLSA Build Level 3 | Shipped in 0.0.29 |
| Operations | Kubernetes Gateway API routes in the Helm chart (`gatewayAPI`), tested on k3s with Traefik and cert-manager (`scripts/k8s-e2e.sh`); Splunk and Sentinel alerts on the OCSF events (`deploy/siem/`); upgrades one release apart tested both ways (`scripts/skew.sh`); a multi-region reference architecture (manual chapter 10) | Shipped in 0.0.30 |
| Developer experience | A five-minute quickstart run as written by the gate (`docs/QUICKSTART.md`), `tunnelward dev -- <stdio server>`, tested `examples/`, deb and rpm packages built in-house, a Nix flake, AUR, Homebrew and winget files, NuGet and Maven Central packages ready to publish (`docs/PACKAGING.md`) | Shipped in 0.0.31 |
| Readiness | `tunnelward audit search` and offline-checkable dispute bundles; a read-only console on the admin listener, checked against WCAG 2.2 AA on every change; conformance kit 1.0 with permanent check ids; signed rpms, and NuGet, Maven Central and AUR publishing from the release workflow | Shipped in 0.0.32 |
| Tool checks | The connector refuses a server whose tools carry hidden Unicode, instructions aimed at the model, prompt markup, key file names or encoded text; on protocol `tw/2` the gateway refuses a tool name another route serves with another definition; `tunnelward tools check` vets a saved tool list; measured rates in [`docs/tool-checks.md`](docs/tool-checks.md) (ADR 0019) | Shipped in 0.0.33 |
| Result checks | The connector withholds a tool result carrying hidden Unicode or instructions aimed at the model, from whatever the tool read, before the agent sees it (TW-C011); `tunnelward tools check-results` runs the checks on saved answers; measured rates, misses included, in [`docs/tool-checks.md`](docs/tool-checks.md#results) (ADR 0020) | Shipped in 0.0.34 |
| Delegated identity and client limits | Tools that act for a user (`user_tools`) refuse a client-credentials token; RFC 8693 `act` chains read, bounded by `max_delegation`, named in policy rules and audited as pseudonyms; a rate per OAuth client (`[limits.per_client]`, TW-I014); every ingress limit set in `[limits]` (ADR 0021) | Shipped in 0.0.35 |
| Result findings audited | Each finding of the result checks (tool, kind, where; never the text) is written to the signed audit log and found with `audit search --finding`; the checks measured on untuned text, where plain-English injection passes ([`docs/tool-checks.md`](docs/tool-checks.md#results)); an issuer's own client claim; every protocol limit in `[limits.protocol]` | Shipped in 0.0.36 |
| Only the tools an agent may call | `filter_lists` in the policy: `tools/list` holds only the tools the caller may call; `[target.credential]`: the connector holds the downstream key, from a file or Vault and OpenBao, so agents never do ([ADR 0022](docs/adr/0022-listed-tools-and-held-credentials.md)) | Shipped in 0.0.37 |
| Signed answers and MCP 2026-07-28 | With an `[answers]` key the connector signs what the server answered to each `tools/call` (`tw-answer`, ML-DSA-65 and Ed25519), checked offline by `tunnelward answer verify` and the three SDKs; MCP 2026-07-28 through the gateway (`Mcp-Method` and `Mcp-Name` held to the body, `TW-I015`) and the connector (stateless stdio clients, `server/discover`); passmcp keys scoped to routes (`[[attestation.routes]] keys`) | Shipped in 0.0.38 |
| A guard on the desktop | `tunnelward-guard` stands between an agent and one MCP server on the same computer: it starts the server locked in with bubblewrap on Linux, shows the agent only the tools the person has seen, asks before a call, keeps back answers with clear orders to the model, and signs a list of what was done ([ADR 0024](docs/adr/0024-a-guard-on-the-desktop.md)) | Shipped in 0.0.39 |

---

## Ecosystem comparison

Tunnelward's own column, with the test that shows each. A comparison
with other tunnels and MCP gateways needs a sourced claim for each of
them, and is not written yet.

| Project | Inbound port needed | Connector identity checked | Admission by attestation | Self-hosted |
| :--- | :---: | :---: | :---: | :---: |
| **Tunnelward** | No: connectors dial out (`tests/tunnel.rs`) | Yes: SPIFFE ID from the SVID (`tests/ownership.rs`) | Yes: a signed passmcp statement per route (`tests/attestation.rs`) | Yes |

See [`docs/COMPARISON.md`](docs/COMPARISON.md) for the evidence and complete matrix.

---

## Benchmarks

Measured with `cargo xtask bench`. A number appears here only after a benchmark anyone can rerun has measured it; the p99 latency (NFR-1) and scaling across cores (NFR-3) are not measured yet, because the laptop used is too noisy for them.

| Scenario | Result | Environment |
| :--- | ---: | :--- |
| Latency added to a 1 KiB MCP call, p50 (NFR-1, budget 500 µs) | 125 to 160 µs over 5 runs | Apple A18 Pro, macOS 27.2, loopback |
| Gateway heap per idle connector connection (NFR-2, budget 64 KiB) | 58.9 KiB | Apple A18 Pro, macOS 27.2, 500 connectors |
| Gateway heap per request in flight (NFR-2, budget 16 KiB + 256 KiB window) | 25.8 KiB | Apple A18 Pro, macOS 27.2, 500 requests |
| Signing one call receipt (opt-in, on the request path) | 90 to 100 µs over 5 runs | Apple A18 Pro, macOS 27.2, 1,000 per run |
| Checking one call receipt | 66 to 71 µs over 5 runs | Apple A18 Pro, macOS 27.2, 1,000 per run |

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for methodology and full results.

---

## Features

The workspace has no Cargo features yet.

---

## Configuration

`tunnelward gateway --config tunnelward.toml` runs a gateway from a TOML
file: its listeners, its TLS certificates (picked up again when renewed),
the agent ingress with CORS rules, the connector allowlist and route
owners, the admin token, and the OAuth issuers agents' tokens must come
from (`[agents]`, documented in [`agents.rs`](crates/tw-cli/src/agents.rs)),
the signed provider snapshot requests are tagged with (`[providers]`,
documented in [`providers.rs`](crates/tw-cli/src/providers.rs)), and the
audit log (`[audit]`, documented in [`audit.rs`](crates/tw-cli/src/audit.rs)), and the routes
that admit only attested connectors (`[attestation]`, documented in
[`attest.rs`](crates/tw-cli/src/attest.rs)), the risk score and span
export (`[risk]` and `[telemetry]`, documented in
[`observe.rs`](crates/tw-cli/src/observe.rs)). RED metrics are on the
admin API's `/metrics`; [`deploy/grafana/tunnelward.json`](deploy/grafana/tunnelward.json)
is a dashboard for them. `tunnelward connector --config connector.toml` runs a connector
in front of a local service. Each format, with every key, is documented
at the top of [`config.rs`](crates/tw-cli/src/config.rs) and
[`connector.rs`](crates/tw-cli/src/connector.rs).
`tunnelward control --config control.toml` runs the control plane
([`control/file.rs`](crates/tw-cli/src/control/file.rs)); a gateway pulls
its policy from it with `[control]`
([`control/pull.rs`](crates/tw-cli/src/control/pull.rs)), and operators
use the API in [`control/api.rs`](crates/tw-cli/src/control/api.rs).
The audit log's live export to a SIEM is `[audit.export]`
([`export.rs`](crates/tw-cli/src/export.rs)), and approval of
high-impact calls is `[approval]`
([`approval.rs`](crates/tw-cli/src/approval.rs)).
On Kubernetes, `tunnelward operator` (manifests in
[`deploy/operator`](deploy/operator)) renders the gateway file from
custom resources instead.
[`docs/DPIA.md`](docs/DPIA.md) is a template for the data protection
impact assessment, stating what each of these records.
Check a file before deploying it:

```bash
tunnelward config check tunnelward.toml   # every problem, or "ok"
tunnelward doctor --config tunnelward.toml
```

On Kubernetes, the chart in [`deploy/helm/tunnelward`](deploy/helm/tunnelward)
writes `[listen]`, `[tls]`, `[ingress]` and `[admin]` from its values and
appends the rest of the file from `config`; its
[`values.yaml`](deploy/helm/tunnelward/values.yaml) documents each value.

```bash
helm install tunnelward oci://ghcr.io/sebastienrousseau/charts/tunnelward \
  --set tls.connectorsSecret=gateway-tls --set admin.tokenSecret.name=gateway-admin
```

Errors carry stable ids (`TW-S001` and so on), explained in
[docs/errors.md](docs/errors.md).

---

## Examples

The [Quick Start](#quick-start) is the first example: a gateway and a
connector on one machine with `tunnelward dev`. [`examples/`](examples/)
has the rest, each run by the gate as written: a stdio MCP server to try
Tunnelward with, and a gateway and a connector from their own files with
mutual TLS and a tested tool policy. For embedding, the gateway's tests
show each feature end to end (`crates/tw-gateway/tests/`).

---

## When not to use Tunnelward

- In production, yet: timestamp-anchored audit checkpoints are still to come (see the plan), and attestations are trusted by key only, not through keyless Sigstore (ADR 0009).
- For LLM routing, prompt guardrails or token accounting: use an MCP or LLM gateway such as agentgateway in front of it.
- As a general-purpose VPN or mesh.
- If you want a vendor edge to run the data plane for you: Tunnelward is self-hosted.

---

## Development

```bash
cargo xtask ci   # the single gate CI runs
make demo        # re-render .github/demo.gif
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for the toolchain and what the gate runs.

---

## Security

- TLS 1.3 only, with `X25519MLKEM768` offered first on every hop; a test asserts the negotiated group (`crates/tw-crypto/tests/handshake.rs`).
- No `unsafe` code in any published Tunnelward crate (`unsafe_code = "forbid"`). The one exception is the counting allocator in the unpublished benchmark crate, and CI fails if unsafe code appears anywhere else (`scripts/unsafe-boundary.sh`).
- No `unwrap`, `expect` or `panic!` outside tests (clippy, denied).
- Dependencies checked by `cargo deny` and `cargo vet` on every pull request; Actions pinned by commit SHA.
- The audit log shows tampering: each line names the hash of the one before, signed checkpoints vouch for every line before them, and `tunnelward audit verify` names the first line that fails (`crates/tw-audit/tests/log.rs`). It never holds a raw client address, argument or query string (`crates/tw-gateway/tests/audit.rs`).
- A connector registers as the SPIFFE ID in its X.509-SVID and no other, and a route belongs to one identity: another identity's claim is refused (`docs/errors.md`, TW-R003 and TW-R004).
- The register-frame decoder, the only parser that sees bytes before a connector's identity is known, is fuzzed (`fuzz/fuzz_targets/decode.rs`, 60 s per pull request, 30 min weekly), property-tested, and run under Miri. The SVID reader is fuzzed the same way (`fuzz/fuzz_targets/svid.rs`).

Report vulnerabilities according to [`SECURITY.md`](SECURITY.md).

---

## Documentation

- User manual: [docs/manual](docs/manual/README.md), by task; migration [from Cranker](docs/migration/from-cranker.md) and [from Cloudflare Tunnel](docs/migration/from-cloudflare-tunnel.md).
- Security: [threat model](docs/security/THREAT-MODEL.md), [external review scope](docs/security/REVIEW-SCOPE.md).
- API reference: `cargo doc --workspace --open`; docs.rs once published.
- Developer docs: [architecture](docs/ARCHITECTURE.md), [DEVELOPMENT.md](DEVELOPMENT.md), [docs/POLICIES.md](docs/POLICIES.md), [design decisions](docs/adr/README.md).
- Help: [SUPPORT.md](SUPPORT.md); cite it with [CITATION.cff](CITATION.cff).
- Ecosystem: [the table above](#the-tunnelward-ecosystem); passmcp is the sibling that writes the attestations Tunnelward checks.

---

## Stability guarantees

Pre-0.1.0, any release may change any API, wire format or CLI output; the CHANGELOG says what changed. Each release moves the patch number by one. The minimum Rust version may rise in any release, and the CHANGELOG names the reason ([policy](docs/POLICIES.md)).

---

## License

Two licences, split by what you embed (decision D8):

| Crates | Licence | Why |
| :--- | :--- | :--- |
| `tunnelward-proto`, `tunnelward-crypto`, `tunnelward-identity`, `tunnelward-mcp`, `tunnelward-connector`, `tunnelward-conformance`, `tunnelward-testpki`, and the Java Testcontainers module (`sdk/java/testcontainers`) | [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), at your option | They ship inside your services, as the connector library and the SDKs' base |
| `tunnelward-gateway`, `tunnelward-policy`, `tunnelward-audit`, `tunnelward-attest`, `tunnelward-risk`, `tunnelward-guard`, `tunnelward` (the `tunnelward` binary), `xtask` | [GPL-3.0-only](LICENSE-GPL) | The gateway and tools you run, not embed |

The gate fails if a permissive crate depends on a GPL one
(`scripts/licence-boundary.sh`). Every file names its licence in an SPDX
header; `REUSE.toml` covers the rest, including the logo, which is a Noun
Project icon used under the maintainer's licence and not under either of
the above.

Contributions are accepted under the [Contributor License Agreement](docs/cla/README.md).

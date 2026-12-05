<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Migrating from Cranker

Cranker and Tunnelward solve the same first problem the same way: a
service behind a firewall dials out to a router, and clients reach it
through the router with no inbound port. This guide maps a Cranker
deployment (HSBC's `cranker-connector` and `mu-cranker-router`) onto
Tunnelward, and says where the two differ.

Facts about Cranker are from its sources as of 2026-11-28:
<https://github.com/hsbc/cranker-connector> (1.6.0) and
<https://github.com/hsbc/mu-cranker-router> (2.1.0). Check them against
the version you run.

## What changes

| | Cranker | Tunnelward |
| :--- | :--- | :--- |
| Connector | A Java library in your service (`CrankerConnectorBuilder`), JDK 11+ | A separate process beside your service (`tunnelward connector`), or the `tunnelward-connector` Rust crate embedded |
| Router / gateway | A library you assemble into your own mu-server (`CrankerRouterBuilder`) | A ready binary (`tunnelward gateway --config`), a container image and a Helm chart; or the `tunnelward-gateway` crate embedded |
| Transport | WebSocket, subprotocol `cranker_1.0` or `cranker_3.0` (3.0 multiplexes with flow control) | HTTP/2 with reversed roles over one TLS 1.3 connection per socket (ADR 0001) |
| Connector authentication | None built in: an IP validator that allows all by default; the README suggests mTLS or a token in your own handler | Required: mutual TLS with an X.509-SVID; the gateway reads the SPIFFE ID from the verified certificate and checks it against what the connector claims |
| Route ownership | Any connector may register any route | A route belongs to the identity holding it, or to the identities `[[connectors.owners]]` names (FR-3) |
| Encryption | Whatever TLS your router and `HttpClient` set up (JDK defaults) | TLS 1.3 only, hybrid post-quantum key exchange (X25519MLKEM768) offered first on every hop |
| MCP | Not aware of it | Parses MCP calls: per-tool policy, audit log, attestation of the server, tool-list guard |

Cranker's protocol is not spoken: a Cranker connector cannot register
with a Tunnelward gateway, nor the reverse. Run both side by side and
move routes one at a time (below).

## Concepts, one to one

| Cranker | Tunnelward |
| :--- | :--- |
| `withRouterUris(...)` / `withRouterLookupByDNS(...)` | `[gateway] address` (`host:port`); a name is looked up again every minute |
| `withRoute("payments")` | `[register] routes = ["payments"]` |
| Route `*` (catch-all; the default when no route is set) | `routes = ["*"]`: the catch-all, chosen after every specific route |
| `withDomain("api.example.org")` (3.0 only; default `*`) | `[register] domains = ["api.example.org"]`; empty means any host; `*.example.org` matches subdomains |
| `withTarget(URI)` | `[target] url = "http://127.0.0.1:8080"` (or `unix:/path`, or a stdio MCP server) |
| `withComponentName(...)` | The connector's SPIFFE ID (`[identity] spiffe_id`), which is proven rather than declared |
| `withSlidingWindowSize(2)` (idle sockets per router) | Not needed: the connector keeps two HTTP/2 connections to each gateway, each carrying many requests; `[register] capacity` caps concurrent requests per connection |
| Several router URIs, one socket set per router | `[gateway] address` resolving to an address per gateway: the connector connects to each one |
| `stop(timeout, unit)` drains in-flight requests | SIGTERM or SIGINT: the connector lets its requests finish; the gateway drains for `[listen] drain_secs` (default 30) |
| `withRoutesKeepTime` (2 h: 503 within it, 404 after) | The same default: a route is kept 2 h after its last connector leaves, and requests wait then get 503 rather than 404. Settable through the `tunnelward-gateway` crate's `Config::routes_keep_time`; not yet a TOML key |
| `withConnectorMaxWaitInMillis(5000)` | 2 s by default (`Config::max_wait`, FR-8), arrival order kept; not yet a TOML key |
| `DarkModeManager.enableDarkMode(host)` | `POST /dark?peer=<ip>&on=true` on the admin API, or by `connector=` or `route=` (G14) |
| `RouterInfo` / `collectInfo()` | `GET /inventory` on the admin API (`?redaction=internal` to show addresses) |
| `ProxyListener` callbacks | Prometheus counters on `GET /metrics`, OTLP spans (`[telemetry]`), the audit log (`[audit]`); an embedder implements the gateway's observer hooks (G11) |
| `withRegistrationIpValidator(...)` | `[connectors] allow = ["10.1.0.0/16"]` (CIDR), in addition to mTLS |
| `withDiscardClientForwardedHeaders` / `withSendLegacyForwardedHeaders` | Always on: forwarding headers a client sent are removed, and `Forwarded`, `X-Forwarded-For` and PROXY headers are believed only from `[ingress] trusted_proxies` |

Route matching differs in one detail: Cranker's default resolver
matches the first path segment, and `LongestFirstRouteResolver` the
longest prefix. Tunnelward always matches the longest route on whole
path segments: `mcp/echo` serves `/mcp/echo` and `/mcp/echo/...`, never
`/mcp/echoes`. A domain match, when connectors claim domains, comes
first. Paths reach the service unchanged, as in Cranker.

## Steps

1. **Give each service an identity.** Either SPIRE issues X.509-SVIDs
   (point `[identity] workload_api` at the agent's socket), or the
   gateway's own enrolment CA does: `tunnelward enrol ca` once, then
   `tunnelward enrol token --spiffe-id spiffe://example.org/ns/prod/sa/payments`
   per service, and `[identity.enrol]` in the connector's file. For a
   first try, `tunnelward dev --to http://127.0.0.1:8080` runs a gateway
   and connector together with throwaway certificates.
2. **Write the gateway's file.** Start from the format at the top of
   [`config.rs`](../../crates/tw-cli/src/config.rs): `[listen]`
   (`connectors` is where connectors dial, `ingress` where clients
   come), `[tls]` with `client_ca` set to the roots your SVIDs chain to,
   and `[[connectors.owners]]` for each route you want pinned to one
   identity. Check it with `tunnelward config check tunnelward.toml`.
3. **Write one connector file per service** from
   [`connector.rs`](../../crates/tw-cli/src/connector.rs), using the
   table above for each builder call. Run it next to the service, as a
   sidecar or a second process.
4. **Run both routers side by side.** Put the gateway's ingress behind
   the same load balancer as the Cranker router, and move one route at a
   time: start the Tunnelward connector, check the route with `GET
   /inventory`, send that path to the gateway, then stop the Cranker
   connector for it. If the load balancer adds PROXY headers or
   `X-Forwarded-For`, list it in `[ingress] trusted_proxies`.
5. **Remove the Cranker connector** from the service's code once its
   routes are all served by Tunnelward.

## What you gain, and what you give up

Gained: connector identity and route ownership by default, post-quantum
key exchange on every hop, and, for MCP servers, per-tool policy, a
signed audit log, admission by passmcp attestation and the tool-list
guard (see the [README](../../README.md#capabilities-at-a-glance)).

Given up, today:

- No Java connector library: a Java service runs the connector beside
  it, not in its JVM.
- `routes_keep_time` and `max_wait` are set in code, not yet in the
  gateway's TOML file.
- Cranker's `ProxyListener` gives an embedder a callback per proxied
  request in Java; Tunnelward's equivalent hooks are in Rust only.

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Migrating from Cloudflare Tunnel

Cloudflare Tunnel and Tunnelward both let a service with no inbound
port be reached from outside: a small process next to the service dials
out, and requests come back over that connection. The difference is who
runs the other end. With Cloudflare Tunnel, `cloudflared` connects to
Cloudflare's network, and Cloudflare serves your public hostnames. With
Tunnelward, the connector connects to a gateway you run, and nothing
outside your infrastructure sits in the path.

Move to Tunnelward when the MCP servers are internal and the traffic
must stay on infrastructure you control, or when you need per-tool
policy, workload identity and an audit trail at the tunnel itself. Stay
on Cloudflare Tunnel if you want Cloudflare's edge (its CDN, WAF and
global anycast) in front of a public site.

Facts about Cloudflare Tunnel are from Cloudflare's documentation
(<https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/>)
and `cloudflared`'s source (<https://github.com/cloudflare/cloudflared>)
as of 2026-11-28. Check them against the version you run.

## What changes

| | Cloudflare Tunnel | Tunnelward |
| :--- | :--- | :--- |
| The far end | Cloudflare's data centres; each `cloudflared` keeps four connections to servers in at least two of them | Your gateway (`tunnelward gateway`), in your network or cloud account |
| Transport | QUIC or HTTP/2 (`--protocol auto`, the default, falls back to HTTP/2 when UDP fails) | HTTP/2 with reversed roles over TLS 1.3 (ADR 0001) |
| Connector identity | A tunnel UUID and its credentials file, or a tunnel token: whoever holds it can run the tunnel | An X.509-SVID with a SPIFFE ID, checked by mutual TLS at every connection; a route belongs to the identity holding it |
| Post-quantum key exchange | On `cloudflared`'s QUIC connections to Cloudflare by default since 2024.1.0, with a classical fallback unless `--post-quantum` is set | X25519MLKEM768 offered first on every hop (agents to gateway, connector to gateway); `HybridOnly` removes the fallback |
| Access control | Cloudflare Access applications and policies, service tokens (`CF-Access-Client-Id`, `CF-Access-Client-Secret`) | OAuth bearer tokens checked per call (`[agents]`), optionally bound to a client certificate (RFC 8705), and per-tool policy (`[policy]`) |
| MCP | MCP server portals in Cloudflare One put several MCP servers behind one endpoint with Access policies | The gateway parses MCP calls: per-tool policy, approval of high-impact calls, signed audit log, admission by passmcp attestation, tool-list guard |
| Logs | `cloudflared` logs to stderr or files; `cloudflared tail` streams them; Cloudflare keeps its own logs | A hash-chained, signed audit log you keep (`[audit]`), verifiable offline (`tunnelward audit verify`) and exportable to a SIEM as OCSF |

## Concepts, one to one

| Cloudflare Tunnel | Tunnelward |
| :--- | :--- |
| `cloudflared tunnel run` (one per host, or several replicas) | `tunnelward connector --config connector.toml`; run several with the same identity and routes for redundancy |
| `tunnel: <UUID>` and `credentials-file:` | `[identity]`: `spiffe_id` with `cert` and `key`, or `workload_api` (SPIRE), or `[identity.enrol]` (the gateway's enrolment CA and a one-time token) |
| `cert.pem` from `cloudflared tunnel login` (manages every tunnel in the account) | The enrolment CA (`tunnelward enrol ca`) and one-time tokens per identity (`tunnelward enrol token --spiffe-id ...`); revoking one stops its renewals |
| `ingress:` rules (`hostname`, `path`, `service`), tried in order | `[register] domains` and `routes` in each connector's file. Matching is by longest route on whole path segments, not by order or regular expression |
| `path:` (a Go regular expression) | A route prefix: `mcp/payments` serves `/mcp/payments` and `/mcp/payments/...` |
| `service: http://localhost:8080` | `[target] url = "http://127.0.0.1:8080"`, or `unix:/path`, or `stdio = [...]` to run a stdio MCP server per session |
| `service: http_status:404` (the required catch-all) | Not needed: a request no route claims gets 404 with error id `TW-S001` ([errors.md](../errors.md#tw-s001)). `routes = ["*"]` makes a connector the catch-all |
| `<UUID>.cfargotunnel.com` and `cloudflared tunnel route dns` | Your own DNS name for the gateway's ingress listener, pointing at it or at your load balancer |
| `originRequest` `noTLSVerify`, `caPool`, `originServerName` | `tunnelward connector` talks plain HTTP to a target on loopback or a Unix socket. TLS to the target, with a pinned CA, is available when embedding the `tunnelward-connector` crate, not yet in the connector's file |
| `access: {required: true, ...}` (validate the Access JWT) | `[agents]`: the OAuth issuers whose tokens the gateway accepts |
| `--grace-period` (30 s) on SIGTERM | SIGTERM or SIGINT: the connector lets its requests finish; the gateway drains for `[listen] drain_secs` (30 s) |
| `--metrics` and `/ready` | The gateway's admin API: `/readyz`, `/metrics` (Prometheus), `/inventory` |
| `--loglevel` | No levels: the binary writes a line per event on stderr; the audit log is separate and complete |

## Steps

1. **Stand up a gateway** where agents can reach it: a host, a container
   (`ghcr.io/sebastienrousseau/tunnelward`) or the Helm chart
   (`oci://ghcr.io/sebastienrousseau/charts/tunnelward`). Its file is
   documented at the top of
   [`config.rs`](../../crates/tw-cli/src/config.rs): `[listen]`
   (`ingress` for agents, `connectors` for connectors), `[tls]`,
   `[ingress]` with its certificate, and `[agents]` for the OAuth issuers
   that replace your Access policies. Check it with
   `tunnelward config check tunnelward.toml`.
2. **Give each connector an identity.** With SPIRE, point
   `[identity] workload_api` at the agent's socket. Without it, create
   the gateway's enrolment CA once (`tunnelward enrol ca`), add
   `[enrolment]` to the gateway's file, and issue one token per service
   (`tunnelward enrol token`).
3. **Turn each ingress rule into a connector file** from
   [`connector.rs`](../../crates/tw-cli/src/connector.rs), using the
   table above: the hostname goes to `domains`, the path to `routes`, the
   service to `[target]`.
4. **Move one hostname at a time.** Start the connector next to the
   existing `cloudflared`, check its route on the gateway's
   `/inventory`, then point the hostname's DNS at the gateway. Agents
   need their MCP server URL to name the new host, and a token from an
   issuer in `[agents]`.
5. **Stop `cloudflared`** for that service once no traffic reaches it,
   and delete the tunnel in Cloudflare.

## What you gain, and what you give up

Gained: no third party in the request path, workload identity and
route ownership instead of a shared tunnel token, post-quantum key
exchange on every hop, and, for MCP servers, per-tool policy, approval,
a signed audit log you hold, admission by passmcp attestation and the
tool-list guard.

Given up: Cloudflare's edge. Tunnelward does not cache, does not filter
web attacks in front of a public site, and has no global anycast
network; you run the gateway, its availability and its DDoS protection.
Cloudflare Tunnel also carries SSH, raw TCP and private-network traffic
(`ssh://`, `tcp://`, WARP routing); Tunnelward carries HTTP only.

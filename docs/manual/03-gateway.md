<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Running a Tunnelward gateway, alone or several -->
<!-- description: Configure and run a gateway: its listeners, TLS, the ingress and connector admission, checked before it starts; then several gateways and Kubernetes. -->

# 3. Running a gateway

```bash
tunnelward config check tunnelward.toml   # every problem, or "ok"
tunnelward gateway --config tunnelward.toml
```

The file's format, every key with its default, is at the top of
[`crates/tw-cli/src/config.rs`](../../crates/tw-cli/src/config.rs). The
sections a gateway needs:

- **`[listen]`**: `connectors` (where connectors dial in), `ingress`
  (where agents connect), optionally `admin`, and `drain_secs`, how long
  requests get to finish on SIGTERM.
- **`[tls]`**: the connector listener's certificate and key, and
  `client_ca`, the roots connector SVIDs must chain to. Renewed files
  are picked up every `reload_secs`, without a restart.
- **`[ingress]`**: the agents' TLS certificate (without one, the ingress
  is plain HTTP, for a load balancer that terminates TLS in front), the
  load balancers whose forwarding headers to believe
  (`trusted_proxies`, `proxy_protocol`), and CORS rules per path for
  browser clients (`[[ingress.cors]]`; a request from any other origin
  is refused).
- **`[connectors]`**: the source addresses connectors may dial from
  (`allow`, CIDR; empty means any), the lease length, route owners
  (`[[connectors.owners]]`), and `unique_tool_names` (on by default: a
  tool name is served on one route set only, ADR 0019).
- **`[admin]`**: `token_env`, the variable holding the admin token,
  required unless the admin listener is on loopback, and
  `console_searches`, how many console searches may run at once (2 by
  default, chapter 7).

**`[limits]`** ([`limits.rs`](../../crates/tw-cli/src/limits.rs))
sets the ingress limits: URL and body sizes, the request and idle
timeouts, registrations a minute, the token bucket per client address
(`[limits.per_address]`, 50 a second with bursts of 100 by default),
and, when set, one per OAuth client (`[limits.per_client]`: a token's
`client_id`, else its `sub`; 429 TW-I014 over it). `[limits.protocol]`
sets the tunnel's own: frame size before a connector is admitted,
routes and domains per connector identity, domains served, requests
waiting per route, the body read for a policy decision, and the HTTP/2
limits granted to each connector connection (windows at most
2^31 - 1). Without the section every limit keeps its default.

Optional sections, each documented in the file it names: `[agents]`
and `[policy]` (chapter 5), `[approval]` (chapter 5), `[audit]`
(chapter 6), `[enrolment]` (chapter 4), `[attestation]` (admission by
passmcp attestation, chapter 4), `[providers]` (tagging requests by AI
provider), `[risk]` and `[telemetry]` (`observe.rs`), `[state]` (a store
shared by several gateways), and `[control]` (pull policy from the
control plane instead of a file).

## Several gateways

Gateways share their replay and idempotency checks and their rate
counters through `[state]` (a Redis-protocol store such as Valkey,
documented in [`state.rs`](../../crates/tw-cli/src/state.rs)), so a
replay is caught whichever gateway it reaches; without it each keeps
its own. If the store fails, those checks refuse rather than risk a
replay.

A connector keeps two connections to each gateway its `[gateway]
address` resolves to, and looks the name up again every minute. Give
the gateways one DNS name with an address per gateway (not a load
balancer's single address on the connector side), and every gateway
can reach every connector.

## On Kubernetes

The chart writes `[listen]`, `[tls]`, `[ingress]` and `[admin]` from its
values and appends the rest of the file from `config`;
[`values.yaml`](../../deploy/helm/tunnelward/values.yaml) documents each
value.

```bash
helm install tunnelward oci://ghcr.io/sebastienrousseau/charts/tunnelward \
  --set tls.connectorsSecret=gateway-tls --set admin.tokenSecret.name=gateway-admin
```

Behind the Kubernetes Gateway API, `gatewayAPI` renders the routes to
the gateway's two listeners, attached to a Gateway you run:

```yaml
gatewayAPI:
  connectors:            # a TLSRoute, passthrough
    enabled: true
    parentRefs: [{name: edge, namespace: infra, sectionName: connectors}]
    hostnames: [gateway.example.org]   # connectors' [gateway] server_name
  agents:                # an HTTPRoute, or a passthrough TLSRoute when
    enabled: true        # tls.ingressSecret is set
    parentRefs: [{name: edge, namespace: infra, sectionName: agents}]
    hostnames: [mcp.example.org]
```

The connectors' listener must be `protocol: TLS` with `tls.mode:
Passthrough`: mutual TLS ends at the gateway, which reads each
connector's SVID. Through a Gateway, the gateway sees the Gateway's
address as each client's; set `[ingress] trusted_proxies` to it (or
`proxy_protocol`, if your Gateway sends it) to keep agents' addresses.
Tested in CI on k3s with Traefik 3.7 and Gateway API 1.7
(`scripts/k8s-e2e.sh`); Traefik needs its Gateway API provider on, and
in 3.7 not its experimental channel.

The pod gets 45 s between SIGTERM and SIGKILL, more than the default
30 s drain. `tunnelward operator` (alpha) renders the gateway file from
`TunnelwardGateway` resources instead
([`deploy/operator`](../../deploy/operator)).

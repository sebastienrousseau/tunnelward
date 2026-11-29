<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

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
  (`allow`, CIDR; empty means any), the lease length, and route owners
  (`[[connectors.owners]]`).
- **`[admin]`**: `token_env`, the variable holding the admin token,
  required unless the admin listener is on loopback.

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

The pod gets 45 s between SIGTERM and SIGKILL, more than the default
30 s drain. `tunnelward operator` (alpha) renders the gateway file from
`TunnelwardGateway` resources instead
([`deploy/operator`](../../deploy/operator)).

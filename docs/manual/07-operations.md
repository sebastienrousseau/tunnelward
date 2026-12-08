<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# 7. Operations

## The admin API

On `[listen] admin`, with `Authorization: Bearer <token>` unless it is
on loopback:

| Request | Answer |
| :--- | :--- |
| `GET /healthz` | 200 while the process runs |
| `GET /readyz` | 200 once connectors can register, else 503 |
| `GET /inventory` | connectors, routes and counters as JSON; `?redaction=internal` shows addresses |
| `GET /metrics` | the same counters for Prometheus |
| `POST /drain?connector=<hex>` (or `route=`, `peer=`) | drains the matching connections; `&deadline_ms=` cuts what is still running after it |
| `POST /dark?peer=<ip>&on=true` (or `connector=`, `route=`) | the matching connections stay connected but get no new requests |
| `GET /dark` | what is dark |
| `POST /policy/reload` | checks the file again and swaps in what reloads (below) at once, rather than at the next `reload_secs`; 200, or 409 with every problem and the running configuration kept |
| `POST /keys/rotate` | signs the audit log and receipts with the key `[audit] key` now names; 200 with its id, or 409 (no `[audit]`, a file that fails its checks, or the key already in use) |

[`deploy/grafana/tunnelward.json`](../../deploy/grafana/tunnelward.json)
is a dashboard for the metrics. `[telemetry]` exports OTLP spans
([`observe.rs`](../../crates/tw-cli/src/observe.rs)).

The Helm chart's `prometheusRule.enabled=true` adds alerts on the same
metrics. They defend two objectives per route, 99.5% of requests
without a 5xx and 99% within 1 s by default, and each links its
[runbook](../runbooks/README.md).

`tunnelward crypto report --admin <addr>` lists each connector
connection's TLS version, key exchange, cipher suite and key, for a
cryptographic inventory.

## Taking a host out of service

To patch the host of some connectors without failing requests: turn
them dark (`POST /dark?peer=<ip>&on=true`), wait for their requests to
finish, stop them, then turn the peer back (`on=false`) once they are
replaced. Or drain them directly (`POST /drain?peer=<ip>`).

## Stopping and upgrading

On SIGTERM or SIGINT, the gateway stops accepting, gives requests
`[listen] drain_secs` (30 s) to finish, and exits 0; a connector lets
its requests finish and exits 0. To upgrade connectors, replace them one
at a time: the others carry the traffic. To upgrade gateways behind one
DNS name, replace them one at a time; connectors reconnect to the new
one. The Helm chart gives each pod 45 s before SIGKILL.

During an upgrade each side runs the other's previous version for a
while. A connector of the previous release works with this release's
gateway, and this release's connector with the previous gateway:
`scripts/skew.sh` runs both pairs with the previous release's published
binary on every pull request. Upgrade gateways or connectors first,
whichever you prefer, but finish one release before starting the next;
a version two or more releases apart is not tested on every change.
(On 2026-12-08, 0.0.29 also carried traffic both ways with 0.0.10,
0.0.15, 0.0.20 and 0.0.24, run once by hand.) A configuration key
added in a release is unknown to the releases before it, which refuse
the file: change the files after the binaries.

## What reloads without a restart

- TLS certificates and keys (`[tls]`, `[ingress]`), every `reload_secs`.
- The policy file (`[policy] file`), when it changes.
- The attestation revocation list (`[attestation] revoked`), when it
  changes; it drains connections it revokes.
- A connector's SVID files (`[identity] cert`, `key`), and SPIRE's
  rotations; each new connection presents the current one.
- The audit signing key, on `POST /keys/rotate` only
  ([chapter 6](06-audit.md#rotating-the-signing-key)).

Both admin actions are recorded in the audit log, as `reload` and
`rotate-keys`, with what was done or why not.

Everything else is read at start.

## Leases

Each connector connection has a lease (`[connectors] lease_secs`, an
hour). Before it ends, the connector opens a successor, then the old
connection finishes its requests (ADR 0005). Short leases make
revocations and renewed certificates take effect sooner, at the cost of
more handshakes.

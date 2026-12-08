<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardNoConnectors

**What fired.** `tunnelward_connectors` has been 0 for 5 minutes: no
connector holds a registered connection.

**What it costs.** Every route is unreachable. Agents get 404
(`TW-S001`) or, while a kept route waits, 503 (`TW-S002`).

**How to look.**

1. Connector logs: each refused registration names a `TW-R`, `TW-A`
   or `TW-C` id; [chapter 8](../manual/08-troubleshooting.md#the-connector-does-not-register)
   lists the usual causes.
2. A refusal that started for every connector at once usually follows a
   change at the gateway: a new `[tls] client_ca`, a renewed gateway
   certificate the connectors' `[gateway] ca` does not hold, a new
   revocation list or `[attestation] keys`.
3. No refusal at all means the connectors cannot reach the connector
   listener: DNS, the load balancer, or a firewall on the outbound path.
4. `tunnelward doctor --config <file>` on the gateway checks its
   listeners and files.

**What to do.** Undo the change named in step 2, or fix the path in
step 3. Connectors retry with backoff, so they return on their own once
the cause is gone; `TW-R009` means a connector is backing off and will
try again.

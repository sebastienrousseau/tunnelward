<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Tunnelward manual: running it, task by task -->
<!-- description: The Tunnelward manual, by task: concepts, a first tunnel, gateways, connectors, agent policy, audit, operations, troubleshooting, identity and regions. -->

# Tunnelward manual

How to run Tunnelward, by task. Each configuration key is documented
once, at the top of the source file that reads it; the chapters link
there instead of copying it, so the two can never disagree.

1. [Concepts](01-concepts.md): gateway, connector, routes, identity.
2. [Install and a first tunnel](02-first-tunnel.md).
3. [Running a gateway](03-gateway.md).
4. [Connectors and their identity](04-connectors.md).
5. [Agents, tool policy and approval](05-agents-and-policy.md).
6. [The audit log and evidence](06-audit.md).
7. [Operations](07-operations.md): drain, dark mode, reloads, metrics,
   upgrades.
8. [Troubleshooting](08-troubleshooting.md).
9. [Agents' tokens from Keycloak, Entra ID and Okta](09-identity-providers.md).
10. [Several regions](10-several-regions.md): a reference architecture.

Elsewhere:

- Migration: [from Cranker](../migration/from-cranker.md),
  [from Cloudflare Tunnel](../migration/from-cloudflare-tunnel.md).
- Security: [threat model](../security/THREAT-MODEL.md),
  [SECURITY.md](../../SECURITY.md).
- Error ids (`TW-S001` and the rest): [errors.md](../errors.md).
- Design decisions: [ADRs](../adr/README.md).
- Every command: `tunnelward --help`.

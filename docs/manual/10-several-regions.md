<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Running Tunnelward gateways in several regions -->
<!-- description: A reference architecture for gateways in more than one region: regions kept apart by default, one connector fleet across regions, or both at once. -->

# 10. Several regions

A reference architecture for gateways in more than one region. It
follows from three things the gateway and connector do:

- **A gateway knows only the connectors dialled into it.** A request
  for a route none of them serves gets 404 ([`TW-S001`](../errors.md#tw-s001));
  gateways never forward to each other.
- **A connector reaches the gateways its `[gateway] address` resolves
  to**, with two connections to each address, and looks the name up
  again every minute (chapter 3, "Several gateways").
- **Replay, nonce and idempotency checks are shared only through
  `[state]`** ([ADR 0004](../adr/0004-state-shared-across-gateways.md)).
  Without a store, or with one store per region, each region checks
  alone.

So every gateway an agent can reach must have a connection from every
connector it should serve, and the store decides how far a replay check
reaches. Two layouts meet that.

## Regions apart (the default)

```text
            agents (geo-routed DNS: mcp.example.org)
              |                            |
   eu: gw.eu.example.org          us: gw.us.example.org
   gateways x N, [state] (eu)     gateways x N, [state] (us)
              ^                            ^
   connectors in eu dial          connectors in us dial
   gw.eu.example.org              gw.us.example.org
```

- Each region runs its gateways behind one regional name with an
  address per gateway, its own `[state]` store (`gateways` set to the
  region's count), and the Helm chart once.
- Connectors dial their own region's name. A route served in both
  regions has connectors in both.
- Agents reach the ingress through a name your DNS provider routes by
  geography and health. To take a region out, remove it from that name
  first and wait out the record's TTL, so new agents go to the other
  region, where that route's connectors already are; then stop its
  gateways, which finish their requests on SIGTERM (chapter 7). A region
  that fails is taken out by the health check, and the requests it was
  serving fail.
- **What it gives up:** a token, nonce or idempotency key used in one
  region is not known to the other. An agent that sends the same
  `high_impact` call to both regions within the key's lifetime can run
  it twice. Serve routes whose calls must never run twice from one
  region, or use the next layout for them.

## One fleet across regions

```text
       agents -> mcp.example.org (any gateway, any region)
   gw.example.org -> every gateway in every region
   one [state] store all gateways reach (gateways = the total)
   every connector dials gw.example.org
```

- One name resolves to every gateway in every region, so each
  connector holds two connections to every gateway: connectors x
  gateways x 2 connections in all.
- One store serves all gateways, so a replay or a repeated idempotency
  key is caught wherever it lands. A request that needs those checks
  waits for the store, across regions for gateways far from it; if the
  store cannot be reached, those checks refuse (ADR 0004).
- An agent's request may enter in one region and travel to a connector
  in another over that connector's tunnel.

## In both

- **Audit:** each gateway signs its own chain (ADR 0008); send every
  gateway's events to one SIEM (chapter 6) and verify each file on its
  own.
- **Policy:** give every gateway the same policy, from the control
  plane (`[control]`) or the same file in each region.
- **Upgrades:** one release at a time, region by region; a gateway and
  a connector one release apart work together (chapter 7).
- **Identity:** connectors in every region need SVIDs the gateways'
  `[tls] client_ca` trusts: one trust domain, or each region's roots in
  every gateway's bundle.

**Tested:** the parts. Two gateways serving the same connectors, one
killed under load while the other carries the traffic
(`crates/tw-gateway/tests/failover.rs`); an idempotency key in use at
one gateway refused at another sharing the store
(`crates/tw-gateway/tests/idempotency.rs`); the store's operations
against a real Valkey in CI (`crates/tw-gateway/tests/shared_store.rs`). **Not tested:** either layout across real regions, nor DNS
failover; the latency a cross-region store adds is not measured.

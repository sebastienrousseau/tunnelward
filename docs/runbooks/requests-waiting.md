<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardRequestsWaiting

**What fired.** `tunnelward_waiting` has been above 0 for 10 minutes:
requests keep waiting for a free slot on a connector.

**What it costs.** Each waiting request is slower, and one that waits
longer than the gateway's wait limit (2 s) or finds the queue full is
refused with 503 (`TW-S002`).

**How to look.**

1. `curl -H "Authorization: Bearer $TUNNELWARD_ADMIN_TOKEN" http://<admin>/inventory?redaction=internal`:
   how many requests wait, and for each connection its routes,
   `capacity`, `in_flight`, and whether it is `dark` or `draining`.
   The routes whose connections sit at capacity are the ones waiting.
2. Fewer connectors than usual: some left; their logs say why.
3. Connections that are dark or draining take no new requests
   (`GET /dark` lists what is dark).
4. In-flight at capacity with the usual number of connectors: demand
   grew, or the target got slower and holds each slot longer
   ([slow-requests.md](slow-requests.md)).

**What to do.** Start more connectors for the route, or raise their
`[register] capacity` if the target can take more concurrent calls.
Turn back peers left dark by mistake (`POST /dark?peer=<ip>&on=false`).

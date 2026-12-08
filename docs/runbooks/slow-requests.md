<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardSlowRequests

**What fired.** For 15 minutes, fewer than
`prometheusRule.latencyObjective` of a route's requests, over 30
minutes, sent their response headers within
`prometheusRule.latencyBucket` seconds.

**What it costs.** Agents wait, and some give up and retry, which adds
load.

**How to look.**

1. The dashboard's duration panel by route: one route or all? All
   routes at once points at the gateway or its host; one route at its
   connector or target.
2. `tunnelward_waiting` above 0 means requests queue for a slot before
   they start: see [requests-waiting.md](requests-waiting.md).
3. With `[telemetry]` set, the slow requests' traces (the panel's
   exemplars link to them) split the time between the gateway, the
   connector and the target.
4. Out-of-band approval holds a high-impact call until a person answers;
   a route of such tools is slow by design and wants its own objective.

**What to do.** Add capacity for queueing; otherwise hand the route's
traces to the target service's owner. Raise `latencyBucket` only if
the target's own promise is slower than the objective.

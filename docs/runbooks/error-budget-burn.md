<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardErrorBudgetBurn

**What fired.** A route's share of 5xx answers is high enough, over a
long and a short window both, to spend its availability budget early:
14.4 times the allowed rate over 1 hour and 5 minutes (critical), or 6
times over 6 hours and 30 minutes (warning). The `route` label names
the route.

**What it costs.** Agents calling that route fail. At the critical rate
a 30-day budget is gone in about two days.

**How to look.** The status says where the failure is.

| Status | Id | Where |
| :--- | :--- | :--- |
| 502 | `TW-S004` | the connector's connection reset the stream or ended |
| 503 | `TW-S002` | no connector had a free slot in time, or the wait queue was full |
| 5xx from the target | none | the target service answered it |

The audit log has one entry per request with its `status`, `error`
and `request_id`;
the dashboard's errors panel shows when it started. A
`TunnelwardRequestsWaiting` alert at the same time points to capacity.

**What to do.**

- 503: add connectors or raise their `[register] capacity`
  ([requests-waiting.md](requests-waiting.md)).
- 502: look at the connector's logs for its connection's end, and at the
  target service: a crashing target resets streams.
- From the target: the fault is behind the connector; hand it to the
  service's owner with the request ids from the audit log.

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Runbooks

One page per alert in the Helm chart's `PrometheusRule`
([`prometheusrule.yaml`](../../deploy/helm/tunnelward/templates/prometheusrule.yaml),
on with `prometheusRule.enabled=true`). Each alert's `runbook_url`
names its page; `scripts/docs-check.sh` fails when an alert has no page
or a page no alert.

## Objectives

The alerts defend two service level objectives per route, measured on
the gateway's `/metrics` over 30 days. Both are chart values.

| Objective | Default | Value |
| :--- | :--- | :--- |
| Availability: requests answered without a 5xx | 99.5% | `prometheusRule.availabilityObjective` |
| Latency: requests whose response headers leave within `latencyBucket` seconds | 99% within 1 s | `prometheusRule.latencyObjective`, `latencyBucket` |

Latency is measured to the response headers and includes the target
service's own time, so set it from what the service behind the route
promises. A 404 or 403 the gateway gives on purpose is not a failure.

## Alerts

| Alert | Severity | Page |
| :--- | :--- | :--- |
| `TunnelwardDown` | critical | [down.md](down.md) |
| `TunnelwardNoConnectors` | critical | [no-connectors.md](no-connectors.md) |
| `TunnelwardErrorBudgetBurn` | critical (1 h), warning (6 h) | [error-budget-burn.md](error-budget-burn.md) |
| `TunnelwardSlowRequests` | warning | [slow-requests.md](slow-requests.md) |
| `TunnelwardRequestsWaiting` | warning | [requests-waiting.md](requests-waiting.md) |
| `TunnelwardDrainStuck` | warning | [drain-stuck.md](drain-stuck.md) |
| `TunnelwardSpansDropped` | info | [spans-dropped.md](spans-dropped.md) |

Every page has the same parts: what fired, what it costs, how to look,
what to do. The admin API calls are in
[chapter 7](../manual/07-operations.md#the-admin-api); the error ids in
[errors.md](../errors.md).

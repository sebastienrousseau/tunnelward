<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardSpansDropped

**What fired.** For 15 minutes the OTLP exporter dropped spans because
its queue was full (`tunnelward_spans_dropped_total`), or the
collector refused batches (`tunnelward_span_batches_failed_total`).

**What it costs.** Missing traces only. Requests are not slowed: the
exporter drops rather than wait. The audit log is separate and is not
affected.

**How to look.**

1. Refused batches: the exporter counts them but does not log the
   collector's answer, so look at the collector's own log. Check
   `[telemetry] otlp_endpoint`, its `ca`, and that the collector is up
   and reachable from the gateway.
2. Dropped spans with no refusals: the gateway makes spans faster than
   it sends them.

**What to do.** Fix the collector or its address. For drops, raise
`[telemetry] queue` or `batch`, or lower `every_ms`, so batches leave
sooner; or sample at the collector.

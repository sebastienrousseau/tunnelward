<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardDrainStuck

**What fired.** `tunnelward_draining` has been above 0 for 30
minutes: a connector connection was asked to drain and still has
requests running.

**What it costs.** Usually nothing yet: a draining connection takes no
new requests and its successor carries the traffic. But a lease
cannot end and a revoked connector keeps its running requests until the
drain finishes.

**How to look.**

1. `curl -H "Authorization: Bearer $TUNNELWARD_ADMIN_TOKEN" http://<admin>/inventory?redaction=internal`:
   the connection with `draining: true`, its `connector`, routes and
   `in_flight`.
2. Long-lived requests (streams, long polls, a tool waiting for approval)
   hold a drain open by design.
3. A connector whose target hangs never finishes its requests.

**What to do.** Cut what is left with a deadline:
`POST /drain?connector=<hex>&deadline_ms=1000`. The cut requests fail
with 502 (`TW-S004`) and are audited. Fix a hanging target before the
next lease ends, or the next drain sticks too.

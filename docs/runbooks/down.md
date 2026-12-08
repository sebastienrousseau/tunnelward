<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# TunnelwardDown

**What fired.** Prometheus has failed to scrape `/metrics` on the
gateway's admin API for 5 minutes.

**What it costs.** Unknown until you look: the gateway may be down,
or only the scrape. Every other alert is blind meanwhile.

**How to look.**

1. `kubectl get pods -l app.kubernetes.io/instance=<release>`: is the
   pod running and ready? `kubectl describe pod` shows restarts and
   their reasons; `kubectl logs --previous` the last run's output.
2. If the pod runs, `curl -H "Authorization: Bearer $TUNNELWARD_ADMIN_TOKEN" http://<admin>/healthz` from inside the cluster. A 401
   means the token in `admin.tokenSecret` no longer matches
   `TUNNELWARD_ADMIN_TOKEN`; no answer means the admin listener is not
   up.
3. `tunnelward config check <file>` on the mounted file: a gateway that
   refuses its file does not start.

**What to do.** Fix what the logs or `config check` name and let the
deployment restart the pod. If the gateway runs and only the scrape
fails, fix the ServiceMonitor's token or the network policy between
Prometheus and the admin port.

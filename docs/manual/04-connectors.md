<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# 4. Connectors and their identity

```bash
tunnelward config check connector.toml
tunnelward connector --config connector.toml
```

The file's format is at the top of
[`crates/tw-cli/src/connector.rs`](../../crates/tw-cli/src/connector.rs),
and `[target]`'s in [`backend.rs`](../../crates/tw-cli/src/backend.rs):

- **`[gateway]`**: the gateway's `address` (`host:port`, looked up again
  every minute), the `server_name` in its certificate, and `ca`, the
  roots it chains to.
- **`[identity]`**: where the connector's SVID comes from (below).
- **`[register]`**: the `routes` and `domains` it claims, its `capacity`
  (concurrent requests per connection), and optionally a passmcp
  `attestation` file.
- **`[target]`**: `url = "http://127.0.0.1:8080"` or `unix:/path`, or
  `stdio = ["command", "arg"]` to run a stdio MCP server, one process
  per MCP session (`max_sessions`, `idle_secs`, `env`).

## Identity: three ways to get an SVID

1. **SPIRE.** `[identity] workload_api = "unix:///run/spire/sockets/agent.sock"`:
   the connector reads its SVIDs from the Workload API and rotates as
   SPIRE sends new ones. The gateway's `[tls] client_ca` must hold your
   trust domain's roots.
2. **Files.** `cert` and `key`, PEM, read again when they change. For
   certificates issued by cert-manager or your own CA; the certificate
   must have exactly one URI SAN, the SPIFFE ID.
3. **The gateway's enrolment CA**, for connectors with neither. Once, on
   the gateway:

   ```bash
   tunnelward enrol ca --cert enrol-ca.crt --key enrol-ca.key
   ```

   and add `[enrolment]` to the gateway's file
   ([`enrol.rs`](../../crates/tw-cli/src/enrol.rs)). Then for each
   connector:

   ```bash
   tunnelward enrol token --config tunnelward.toml \
     --spiffe-id spiffe://example.org/ns/prod/sa/payments
   ```

   The token is single-use and expires (an hour by default). Give it to
   the connector as `[identity.enrol] token_file`, or in
   `TUNNELWARD_ENROL_TOKEN`. The connector makes its own key, enrols, and
   renews its SVID before it expires (one hour by default, set by
   `svid_ttl_secs`) by proving it holds the current one.
   `tunnelward enrol revoke --spiffe-id ...` stops renewals; the SVID
   lapses within one lifetime.

## Route owners

Without owners, a route belongs to whichever identity claims it first,
until its connections and the kept route are gone. Pin a route to
identities in the gateway's file:

```toml
[[connectors.owners]]
route = "mcp/payments"
identities = ["spiffe://example.org/ns/prod/sa/payments"]
```

## Admitting only tested servers

A route can require a passmcp attestation: a signed statement that
passmcp tested the server this connector fronts, recent enough and with
the checks you require. On the gateway, `[attestation]`
([`attest.rs`](../../crates/tw-cli/src/attest.rs)) lists the signing
keys you trust and each route's rule; the connector sends the statement
named by `[register] attestation` at every registration. Check one
offline:

```bash
tunnelward attest verify --config tunnelward.toml --route mcp/payments passmcp.bundle.json
```

A digest added to the `revoked` file drains the connections admitted
with that statement.

## Pinning the server's tools

`[register.describe]` (ADR 0017) makes the connector ask its MCP server
for its name, version and tools at start, report them when it
registers, and check every later `initialize` and `tools/list` answer
against them. A new or changed tool, or another server, is replaced
with a JSON-RPC error before an agent sees it. `on_change = "block"`
(the default) keeps refusing until the connector restarts;
`"reregister"` registers again with the new tool set, so the gateway
decides afresh and the audit log records both.

## Gateway-blind routes

For the most sensitive tools, `[blind]` lets agents seal a call's
arguments to the connector's key so the gateway relays it without
reading it (ADR 0016, experimental; `tunnelward blind keygen`). Policy
on who may call which tool still applies; policy on the arguments
cannot.

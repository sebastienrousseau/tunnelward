<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Tunnelward connectors and their identity -->
<!-- description: Run a connector for an HTTP service or a stdio MCP server, give it an SVID four ways, own routes, admit tested servers and pin the tools they serve. -->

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
  `[target.credential]` holds the key an HTTP target wants (below).

## Identity: four ways to get an SVID

Every key below is documented at the top of
[`connector.rs`](../../crates/tw-cli/src/connector.rs). Whichever way,
the SVID must be for the configured `spiffe_id`, proven by its
certificate, and the gateway's `[tls] client_ca` must hold the roots
that issued it.

1. **SPIRE.** `[identity] workload_api = "unix:///run/spire/sockets/agent.sock"`:
   the connector reads its SVIDs from the Workload API and rotates as
   SPIRE sends new ones. At start it waits up to 10 s for its first
   SVID, since an agent refuses a workload until it has synced the
   workload's registration entry. The gateway's `[tls] client_ca` takes
   your trust domain's bundle (`spire-server bundle show`). Tested
   against SPIRE 1.16 in CI (`scripts/identity-e2e.sh spire`).
2. **Vault or OpenBao.** `[identity.vault]`: the connector makes its key
   and sends a signing request to the PKI engine's `sign/<role>`, so the
   key never leaves it, and renews two thirds into each certificate's
   life. The token comes from `token_file` (a Vault Agent sink, which
   keeps it renewed) or `VAULT_TOKEN`. The role must take the SPIFFE ID
   from the request, not from the signing request, and allow only your
   trust domain:

   ```bash
   vault write pki/roles/connector \
     allowed_uri_sans='spiffe://example.org/*' use_csr_sans=false \
     use_csr_common_name=false require_cn=false allow_any_name=false \
     key_type=ec key_bits=256 max_ttl=1h
   ```

   The gateway's `[tls] client_ca` takes the engine's CA
   (`vault read -field=certificate pki/cert/ca`). Tested against Vault
   2.2 and OpenBao 2.7 in CI (`scripts/identity-e2e.sh vault`,
   `openbao`).
3. **Files.** `cert` and `key`, PEM, read again when they change
   (`reload_secs`). For certificates from your own CA or from
   cert-manager; the certificate must have exactly one URI SAN, the
   SPIFFE ID. With cert-manager, a `Certificate` whose Secret the
   connector's pod mounts:

   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata:
     name: payments-connector
   spec:
     secretName: payments-connector-svid
     duration: 24h
     renewBefore: 8h
     uris:
       - spiffe://example.org/ns/prod/sa/payments
     privateKey:
       algorithm: ECDSA
       size: 256
       rotationPolicy: Always
     usages: [digital signature, client auth]
     issuerRef:
       name: spiffe-ca
       kind: ClusterIssuer
   ```

   with `cert = "/svid/tls.crt"` and `key = "/svid/tls.key"`. When
   cert-manager renews the Secret, the kubelet swaps the mounted files
   in one step, and the connector loads the new pair at its next look
   (a test reproduces that swap). The gateway's `[tls] client_ca` takes
   the issuer's CA (`ca.crt` in the Secret). Tested in CI against
   cert-manager 1.21 on k3s (`scripts/k8s-e2e.sh`): this Certificate,
   as written, issues the SVID of a connector pod that registers; when
   cert-manager issues a new one, the pod loads it without a restart.
4. **The gateway's enrolment CA**, for connectors with none of these. Once, on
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

## Checking what the server says about its tools

With `[register.describe]`, the connector also reads every tool its
server lists for text meant for the model rather than for a person
(ADR 0019): hidden Unicode, instructions such as "do not tell the user",
prompt markup, names of key files, encoded text, links and odd names. A
finding refuses the server (TW-C010) unless its kind is set otherwise:

```toml
[register.describe.checks]   # refuse, report or allow; these are the defaults
hidden_unicode = "refuse"
instructions = "refuse"
encoded = "refuse"
urls = "report"
names = "refuse"
unreadable = "refuse"
```

Check a server before serving it, from a saved `tools/list` answer:

```bash
tunnelward tools check tools.json
```

On protocol `tw/2` the connector also sends its tools' names, and the
gateway refuses a tool that another route serves with another definition
under a name that reads the same (`Send-Email` beside `send_email`),
unless its `[connectors] unique_tool_names` is `false`. What the checks
catch and miss: [tool-checks.md](../tool-checks.md).

## Checking what tools answer

A tool's answer reaches the model too, and it carries whatever the tool
read: a web page, an email, an issue. With `[register.describe]`, the
connector reads every `tools/call` result before it goes back
(ADR 0020). A result with hidden Unicode or text addressed to the model
is withheld: the agent gets error TW-C011, naming the kind and where,
never the text, and the connector prints the finding as a warning. The
gateway writes each finding, the tool, kind and where but not the text,
to the audit log (chapter 6); on a gateway-blind route it learns none.

```toml
[register.describe.results]  # these are the defaults; kinds left out are "allow"
enabled = true
max_bytes = 1048576          # a larger answer is "unreadable": passed on unread
hidden_unicode = "refuse"
instructions = "refuse"
encoded = "report"
unreadable = "report"
```

A tool that reads security advisories or other text quoting attacks will
have results withheld; set `instructions = "report"` for that connector.
See what a connector would withhold, from saved answers:

```bash
tunnelward tools check-results answers.json
```

## A key the agents never hold

A server that wants an API key should get it from the connector, not
from every agent's configuration (ADR 0022). `[target.credential]`
names the header and where its value comes from: a file, or a KV
version 2 secret in Vault or OpenBao, read again every `refresh_secs`
(60) so it rotates without a restart; the format is at the top of
[`credential.rs`](../../crates/tw-cli/src/credential.rs).

```toml
[target.credential]
prefix = "Bearer "                # header = "authorization" by default
[target.credential.vault]
addr = "https://vault.example:8200"
path = "payments/api"             # mount = "secret" by default
field = "token"
token_file = "vault.token"
```

The connector sets the header on every request to the target, its own
`initialize` and `tools/list` included, in place of any copy the agent
sent, and does not start without a value. The key never crosses the
tunnel, and is never logged or put in an answer. Pair it with
`filter_lists` in the policy (chapter 5), so agents see only the tools
they may call. HTTP targets only: give a stdio server its key in `env`.

## Gateway-blind routes

For the most sensitive tools, `[blind]` lets agents seal a call's
arguments to the connector's key so the gateway relays it without
reading it (ADR 0016, experimental; `tunnelward blind keygen`). Policy
on who may call which tool still applies; policy on the arguments
cannot.

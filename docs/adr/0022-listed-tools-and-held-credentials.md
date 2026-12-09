<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0022: Only the tools an agent may call, and a credential the agent never holds

- Status: Accepted; lists filtered in 0.0.37, the credential in progress
- Date: 2026-12-09

## Context

The result checks read wording, not intent: on text they were not
tuned on, plain-English injection in a tool result passes them (F39,
`docs/tool-checks.md`). The owner decided (D27) that the per-call
policy stays the control, and that this release narrows what an
injected instruction can reach. Two gaps let it reach further than the
policy says.

**An agent sees tools it may not call.** The gateway denies a
`tools/call` the policy forbids, but forwards the server's
`tools/list` answer whole. The model reads every tool's name and
description, plans with tools it will be refused, and an injected
instruction can name them; a denied tool's description is itself text
the model reads.

**The agent holds the downstream key.** A server that wants an API key
gets it from the agent's configuration, sent in a header the gateway
passes on. Every agent holds the key, so a prompt that leaks the
agent's configuration leaks it, and the key works without the gateway:
anyone holding it calls the server around the policy and the audit
log.

## Decision

**Lists filtered by the policy.** On paths the policy names in
`filter_lists`, the gateway reads the answer to a `tools/list` request
and drops each tool the policy would deny to this caller: each tool is
decided as a `tools/call` to it, with the request's agent, actor,
subject, provider, path, evidence and risk. A tool shadow mode would
let through stays listed. The answer may be JSON or an event stream;
the gateway rebuilds it in the same form, and the audit digest and the
receipt cover what the agent received.

- Opt-in per path: `filter_lists = ["/mcp"]` in the policy file, as
  `shadow` is. Off by default, since it changes what agents see.
- Fail closed: an answer the gateway cannot read on such a path (over
  `tunnelward_mcp::MAX_BODY`, not JSON-RPC, or sealed end to end on a
  gateway-blind route) is replaced by a JSON-RPC error for each
  `tools/list` request in it, `TW-P009`. Do not turn it on for
  gateway-blind paths: the gateway cannot read their lists by design.
- `tunnelward_policy::PolicyEngine` gains `filters_lists(&Call) -> bool`
  with a default of `false`, so other engines are unchanged;
  `tunnelward_policy::Policy` gains the `filter_lists` field.

**A credential the connector holds.** `[target.credential]` in the
connector's file names a header and where its value comes from:

```toml
[target.credential]
header = "authorization"      # default
prefix = "Bearer "            # optional, put before the value
file = "downstream.token"     # read again every refresh_secs (60)
# or
[target.credential.vault]     # a KV version 2 secret in Vault or OpenBao
addr = "https://vault.example:8200"
mount = "secret"              # default
path = "payments/api"
field = "token"
token_file = "vault.token"    # VAULT_TOKEN if no file; optional: namespace, ca
```

The connector reads the value at start (and refuses to start without
one), then again every `refresh_secs`, keeping the last good value if
a read fails and saying so. It sets the header on every request it
sends to the target, its own `initialize` and `tools/list` included,
replacing any copy the request carried: a header an agent sends under
that name never reaches the server.

- The entitlement check is the gateway's: the connector only sees what
  the policy let through, over the mutually authenticated tunnel.
- The value is never logged, never sent to the gateway, and never in an
  answer the connector writes. HTTP targets only: a stdio server takes
  its secrets from its own environment.
- `tunnelward_connector::Credential` is the in-memory value
  (`Forward::with_credential`); reading files and Vault stays in the
  binary.

## Consequences

- A downstream key lives in one place, the connector's host, and is
  rotated there: in Vault without a restart. Agents' configurations
  hold only their gateway token.
- An agent no longer learns of tools it may not call, so neither does
  an instruction injected into what it reads. This narrows what an
  injection can reach; it does not stop an injection that asks for a
  tool the agent may call. The policy remains the control (D27).
- Filtering costs a buffered answer and one policy decision per tool,
  only for `tools/list` on the paths that ask for it.
- A server that answers `tools/list` in pages is filtered page by
  page; the cursor passes through unchanged.
- A gateway-blind path cannot have its list filtered.
- Anyone who can read the connector's host can read the credential, as
  before for any secret on it; Vault narrows this to the token the
  connector holds.

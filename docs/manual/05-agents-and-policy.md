<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Agents, tool policy and approval in Tunnelward -->
<!-- description: Admit agents with OAuth bearer tokens, decide which tool calls each agent may make with a policy, and hold high-impact calls for a person to approve. -->

# 5. Agents, tool policy and approval

## Agents' tokens

`[agents]` ([`agents.rs`](../../crates/tw-cli/src/agents.rs)) makes the
gateway an MCP resource server: every request needs an OAuth bearer
token from one of the listed issuers, for this gateway's `resource`
(the token's audience), with the required `scopes`. Signing keys come
from each issuer's `jwks_uri`, fetched again every `refresh_secs`. The
token is for the gateway: it is removed before the request goes to the
connector.

Per path, `[[agents.paths]]` can demand more:

- `sender_constrained = true`: only tokens bound to a DPoP key or to the
  client's TLS certificate (RFC 8705; set `[ingress]
  client_certificates = true`), so a copied token is useless elsewhere.
- `single_use = true`: each token's `jti` is accepted once.

**Who the agent acts for.** An agent acting for a person gets a token
by token exchange (RFC 8693): `sub` names the person and `act` the
agent, with any agent before it nested inside. The gateway reads the
chain, current actor first, and refuses one longer than
`max_delegation` (4 by default; 0 refuses delegated tokens). It also
tells a user from a client acting for itself (a client-credentials
token): chapter 9 says how, per provider. Both reach the tool policy
and the audit log, where the subject and actors are pseudonyms (ADR
0021).

## Tool policy

`[policy] file = "policy.toml"` names the policy, read again when it
changes. Its format is at the top of
[`policy.rs`](../../crates/tw-cli/src/policy.rs). In short:

- Rules **permit** or **forbid** calls, matched on the agent's OAuth
  client id, the AI provider the request came from, the path, the MCP
  method and the tool name (a trailing `*` matches a prefix), the
  evidence behind the caller's identity (`declared`, `network`,
  `cryptographic`), the risk score, and whether the request's
  self-description disagrees with what the gateway saw.
- **Forbid wins.** When no rule matches, `default` applies; it is
  `deny` unless the file says otherwise.
- **`high_impact`** tools need cryptographic evidence and an
  `Idempotency-Key`, and go through approval when `[approval]` is set.
- **`user_tools`** act for a user: a call to one needs a token whose
  subject is a user, whatever the rules say, so a client-credentials
  token or a call with no token cannot send someone's email or move
  their money. A rule's **`actors`** names the agent acting for the
  subject, to forbid one agent or permit a tool only through another.
- **`shadow`** paths forward what the policy would deny and record
  `would_deny` in the audit log, to try a stricter policy on live
  traffic first.
- **`filter_lists`** paths answer `tools/list` with only the tools the
  caller may call: each listed tool is decided as a call to it, with
  the caller's token, provider, evidence and risk, and those denied are
  left out, so an agent never reads a tool it may not use (ADR 0022).
  Off unless set. A list the gateway cannot read there is withheld
  (`TW-P009`), so leave gateway-blind paths out.

Test a policy before deploying it, with a file of cases:

```toml
# cases.toml
[[case]]
name = "claude may read balances"
agent = "claude"
path = "/mcp/payments"
method = "tools/call"
tool = "read_balance"
evidence = "network"
expect = "allow"

[[case]]
name = "nobody transfers without cryptographic evidence"
path = "/mcp/payments"
method = "tools/call"
tool = "transfer"
evidence = "network"
expect = "deny"

[[case]]
name = "a client acting for itself sends no email"
agent = "mailer"
subject_kind = "client"           # or "user"; absent: no token
path = "/mcp/mail"
method = "tools/call"
tool = "send_email"
evidence = "declared"
expect = "deny"
```

```bash
tunnelward policy test --policy policy.toml cases.toml
```

It fails on any decision that is not the one expected, so it can run in
CI beside the policy.

A fleet of gateways can pull a signed policy from the control plane
instead (`[control]`, `tunnelward control`, ADR 0012).

## Approval of high-impact calls

With `[approval]` ([`approval.rs`](../../crates/tw-cli/src/approval.rs),
ADR 0014), a call to a `high_impact` tool runs only once a person
approves exactly that call. The agent's client is sent to an approval
page on the gateway; the approver signs in with your identity provider
(OIDC), sees the tool and its full arguments, and approves or refuses.
The approval is bound to the call's digest and the agent's token, and is
used once. `approver_groups` lists who may approve any call; anyone may
approve their own agent's.

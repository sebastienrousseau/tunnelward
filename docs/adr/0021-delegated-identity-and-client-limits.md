<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0021: Delegated identity and a rate per OAuth client

- Status: Accepted, implemented in 0.0.35; amended in 0.0.36 (an issuer's own client claim, the protocol limits)
- Date: 2026-12-09

## Context

The gateway checks an agent's OAuth token (MCP authorisation) and gives
the policy its client id. Two things a bank's review asks about were
missing.

**Whom the agent acts for.** An agent that acts for a person gets a
token by token exchange (RFC 8693): `sub` names the person and `act`
names the agent, with earlier agents nested inside when one agent hands
work to another. A client-credentials token names no person: `sub` is
the client itself. The policy saw neither, so a tool that sends a
person's email, or moves their money, took a client-credentials token
as readily as a person's, and no rule could name the agent acting.
This is the delegation confusion of the threat model.

**A budget per caller.** Requests were counted per client address only.
Agents behind one NAT share a budget, and one OAuth client spreading
calls across addresses multiplies its own: an agent stuck in a loop
spends the operator's money downstream ("denial of wallet").

## Decision

**Read the `act` chain.** The gateway reads `act`, current actor first,
each named by its `sub`, else its `client_id`. A chain longer than
`[agents] max_delegation` (4 by default; 0 refuses every delegated
token), or an actor that names no one, is refused with TW-I008. The
token's own `aud` is checked as before; the subject token's audience is
the authorisation server's to check at exchange, since the gateway
never sees it.

**Say whom `sub` names.** A token's subject is a client acting for
itself when the token has no `sub`, when `sub` is the client's own id
(RFC 9068 section 2.2 asks issuers for this), or when the issuer marks
it: Entra ID's `idtyp` `app`, Auth0's `gty` `client-credentials`,
Keycloak's `service-account-` users. Otherwise it is a user. These are
the conventions of the issuers the identity guides cover (chapter 9):
Keycloak's is checked live (`scripts/identity-e2e.sh keycloak`), Okta's
(`sub` is the client id) and Entra ID's by unit tests. Entra ID adds
`idtyp` only when the API's registration asks for it as an optional
claim, and its guide says so. An issuer that follows none of these
makes every subject a user, which fails open for `user_tools`.

**The policy decides with them.** A policy's `user_tools` lists tools
that act for a user: a call to one is denied unless the token's subject
is a user, whatever the rules and the D6 baseline say, so a
client-credentials token and a call with no token cannot reach them. A
rule's `actors` matches the current actor, so a rule can forbid one
agent from acting for anyone, or permit a tool only through a named
agent. `tunnelward policy test` cases take `actor` and `subject_kind`.

**Audit both identities.** The request entry records `subject` and
`actors` as pseudonyms under one field name, `sub`, so a person links
across entries whether they are the subject or an actor, and
`subject_kind` as written (D7: no raw identifiers by default).

**A rate per OAuth client.** `[limits.per_client]` counts requests by
the token's `client_id`, else its `sub`, in a token bucket like the
address one; over it, 429 TW-I014 with `Retry-After`. It is off until
set. With a shared store the counts are kept under `rate:client:`,
apart from the address counts, whose keys do not change. A per-session
limit was planned and is not built: a client opens as many MCP sessions
as it likes, so a per-session limit bounds nothing a per-client one
does not.

**Every ingress limit is settable.** `[limits]` also sets the address
bucket, URL and body sizes, the request and idle timeouts and
registrations a minute, each fixed at its default before (AGENTS.md
rule 2).

## Consequences

- A gateway with no `user_tools`, no `actors` rule and no
  `[limits.per_client]` behaves as 0.0.34 did, except that a delegated
  token with more than four actors, or an actor naming no one, is now
  refused.
- The audit request entry gains three optional fields; older readers
  ignore them, and the hash chain covers the lines as written.
- Gateways of 0.0.34 and 0.0.35 sharing a store still share one address
  limit; the per-client counts exist only on 0.0.35.
- Telling a user from a client rests on issuer conventions. An issuer
  outside them, or an Entra ID tenant without the `idtyp` optional
  claim, has its clients read as users, so `user_tools` does not stop
  them there. A setting naming the issuer's own claim would close this;
  it is not built, and the manual says which issuers are covered.
- The frame, stream and queue limits of `tw-proto` (`Limits`) are still
  not settable from the gateway file; they bound the protocol both
  sides speak, and changing one needs its own decision.

## Amendment (0.0.36)

Both gaps above are closed.

- **An issuer's own client claim.** `[[agents.issuers]] client_claim =
  { name, value }` names the claim that marks that issuer's
  client-credentials tokens (`tunnelward_gateway::ClientClaim` on
  `Issuer`). A token whose claim is that value, or an array holding it,
  reads as a client, beside the conventions above. An issuer that marks
  clients no way at all still has them read as users.
- **The protocol limits.** `[limits.protocol]` sets each of
  `tw-proto`'s `Limits` and the stream limits a gateway grants, with
  the defaults unchanged; a zero, or a window over HTTP/2's 2^31 - 1, is
  refused. The `Accept` frame now refuses such a window too: h2 panics
  on one.

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Error catalogue

Every error Tunnelward reports has a stable id. An id never changes
meaning; a new error takes a new id. The gateway's ingress puts the id in
a `tw-error` response header and in the body, with a link here. In code,
each error type has `id()` and `docs_url()`.

| Prefix | Raised by |
| :--- | :--- |
| `TW-R` | The gateway, refusing a registration. Sent to the connector in a `Reject` frame with the same number. |
| `TW-A` | The gateway, admitting a connector connection. |
| `TW-S` | The gateway, sending a request through a connector. |
| `TW-I` | The gateway's agent ingress, refusing a request. |
| `TW-C` | The connector. |

## Registration rejected (`TW-R`)

### TW-R001

**Malformed.** The register frame could not be parsed. The connector and
gateway disagree on the wire format: check that both run the same
protocol version.

### TW-R002

**Unsupported version.** The connector speaks a protocol version the
gateway does not. Upgrade the older side.

### TW-R003

**Identity mismatch.** The SPIFFE ID in the frame is not the one in the
connector's client certificate, or the certificate is not an X.509-SVID
(no URI, more than one URI, or a URI that is not a SPIFFE ID). The
reason names which. Fix the connector's `[identity] spiffe_id` or issue
it an SVID; `tunnelward config check` catches a mismatch before
connecting.

### TW-R004

**Route owned.** A claimed route belongs to another identity: one named
for it in `[[connectors.owners]]`, or, for a route not listed there, the
identity that holds it now or held it within `routes_keep_time`. Claim a
different route, or move ownership in the gateway's configuration.

### TW-R005

**Invalid.** A claimed route, domain or other field breaks the rules in
`tunnelward-proto` (`is_route`, `is_domain`), or the registration would
take its identity past `Limits::max_routes_per_identity` (64) distinct
routes across its connections. The reason names which.

### TW-R006

**Attestation required.** The route requires a passmcp attestation and
the connector sent none. Give the connector the signed statement
(`attestation` in its configuration file), or remove the route's
`[[attestation.routes]]` rule on the gateway. See ADR 0009.

### TW-R007

**Attestation invalid.** The attestation is expired, revoked, unsigned,
signed by a key the route does not name in `keys`, or for another
server; the reason says which. Re-run passmcp against the
server the connector fronts, sign the statement with a key the gateway
trusts, and check it the way the gateway will with `tunnelward attest
verify --config <gateway.toml> --route <route> <bundle>`.

### TW-R008

**Policy denied.** Policy does not allow this identity to register. A
`tw/2` connector also gets it when its server lists a tool that another
route serves with another definition, under a name that reads the same
(ADR 0019); the reason names both. Rename the tool, serve the same
definition, or set `[connectors] unique_tool_names = false`.

### TW-R009

**Rate limited.** Too many registration attempts from this source
address: more than `Limits::registrations_per_minute` (60 by default),
counting attempts that failed. The connector backs off and retries on
its own. Many connectors behind one NAT address share the limit; raise
it for that deployment.

### TW-R010

**Overloaded.** The gateway is at capacity: the registration's new
domains would take it past `Limits::max_domains` (1,024 by default),
counting routes kept after their connectors left. A domain the gateway
already serves never counts twice. The connector retries; add gateway
capacity if it persists.

### TW-R011

**Internal.** The gateway failed while registering. Retry, and check the
gateway's logs.

## Admission (`TW-A`)

A rejected registration reports its `TW-R` id instead.

### TW-A001

**TLS handshake failed.** Usually a client certificate the gateway's
roots do not trust, an expired certificate, or a client that is not a
connector at all.

### TW-A002

**No `tw/1`.** The client did not negotiate ALPN `tw/1`; the gateway
closed the connection. Point only connectors at the connector listener.

### TW-A003

**Registration timeout.** No register frame arrived in time. The client
is slow, stuck or not a connector.

### TW-A004

**Read failed.** The stream failed or ended before a whole frame
arrived, or the frame's length prefix was over the limit.

### TW-A005

**Write failed.** The gateway's answer could not be written; the
connector went away.

### TW-A006

**HTTP/2 failed.** The HTTP/2 handshake failed after the registration was
accepted.

## Sending a request (`TW-S`)

### TW-S001

**No route.** No connector serves the request's host and path, no route
is kept for it, and no connector for it is being admitted (a request for
a route whose connector is registering waits for it, up to `max_wait`).
The ingress answers 404. Check the connector's
claimed routes and domains (`/inventory?redaction=internal` on the admin
API).

### TW-S002

**Unavailable.** The route exists, but no connector had a free slot
within `max_wait`, or its wait queue was full. The ingress answers 503
with `Retry-After`.

### TW-S003

**Bad request.** The request's URI could not be made absolute. The
ingress answers 400.

### TW-S004

**Connector failed.** The request failed on the connector's connection:
it reset the stream, or the connection ended. The ingress answers 502.

## Ingress refusals (`TW-I`)

Routing failures at the ingress report their `TW-S` id.

### TW-I001

**URL too long.** The URL is over `max_url_len` (8 KiB by default). 414.

### TW-I002

**Declared body too large.** `Content-Length` is over `max_body` (16 MiB
by default). 413, before any of the body is read.

### TW-I003

**Body too large.** The body grew past `max_body` while it was read. 413.

### TW-I004

**Rate limited.** The client's address is over its token-bucket rate
(`[limits.per_address]`: 50 a second, bursts of 100, by default). 429
with `Retry-After`.

### TW-I005

**Body read failed.** The client's request body failed before it ended.
400.

### TW-I006

**Request timeout.** No response arrived within `request_timeout`. 504.

### TW-I007

**Origin not allowed.** A browser's CORS preflight came from an origin no
`cors` rule allows for that path. 403; the connector never sees it. Add
the origin to the path's rule if the page should reach the service.

### TW-I008

**Unauthorized.** Agent authorisation (`[agents]`) is on and the request
has no bearer token, or its token fails a check: an issuer not listed, a
signature no key of that issuer verifies, an `aud` that is not the
gateway's `resource`, or an `exp` or `nbf` outside the 60 s leeway. Also
for the replay defences (FR-13): a token bound to a DPoP key (`cnf.jkt`)
without a valid proof by that key (the challenge is then `DPoP
error="invalid_dpop_proof"`), a bound token sent as `Bearer`, a token
bound to a client certificate the connection did not present, a path in
`[[agents.paths]]` that needs a bound or single-use token, and a token or
proof used before. Also a delegated token (RFC 8693 `act`) whose chain
names more actors than `[agents] max_delegation`, or an actor that
names no one (ADR 0021). 401
with `WWW-Authenticate`, whose `error_description` names the check and
whose `resource_metadata` points at the gateway's protected-resource
metadata, where an MCP client finds the authorisation server. Get a token
for the resource from one of the listed issuers.

### TW-I009

**Insufficient scope.** The token is valid but does not grant every scope
in `[agents] scopes`. 403 with `WWW-Authenticate: Bearer
error="insufficient_scope"` naming the scopes. Ask the authorisation
server for a token with them.

### TW-I010

**Web Bot Auth signature fails.** The request carries a
`tag="web-bot-auth"` signature that does not pass: its `Signature-Agent`
is not in `[[providers.signers]]`, its `keyid` is not in that agent's key
directory, it does not verify, `created` is more than five minutes old
(or more than one minute ahead), it has expired, or its nonce was used
before. 401, only with `on_invalid = "reject"`: `[providers]`'s, or
that of the `[[providers.routes]]` entry for the route that would serve
the request; with `"downgrade"` the request is served without a
signature-level tag. The reason names the check.

### TW-I011

**Enrolment refused.** A POST to `/.well-known/tunnelward/enrol` or
`/renew` did not get an SVID. 403 when the token is unknown, already used
or expired (issue a new one with `tunnelward enrol token`), or, for a
renewal, when the SVID is not a current one from this gateway's CA, its
identity was revoked (`tunnelward enrol revoke`), or the proof does not
verify with the SVID's key (an expired SVID cannot renew: enrol again
with a new token). 400 for a body or signing request that does not parse,
405 for a method other than POST, 413 for a body over 64 KiB, 500 when the token store cannot be
read or written. The reason names which.

### TW-I012

**Shared state unavailable.** A check that must record a first use (a
DPoP proof's or a single-use token's `jti`) could not reach the shared
store (`[state]`), or the in-process store is full. 503: these checks
fail closed, so a store outage refuses the request rather than risk a
replay (ADR 0004). Check the store and its credentials.

### TW-I013

**Session ended by a canary.** The request called a canary tool or
carried a canary record (`[risk]`, FR-16, ADR 0011), or came from a
subject (OAuth client, else address) or MCP session a canary ended
within `block_secs`. 403; the connector never sees it, and observers
were alerted. A legitimate agent never touches a canary: treat it as an
incident.

### TW-I014

**Client rate limited.** `[limits.per_client]` is set and the OAuth
client the token names (`client_id`, else `azp`, `cid` or `appid`;
without one, the token's `sub`) is over its token-bucket rate, whatever
address it calls from. 429 with `Retry-After`. Other clients keep their
budgets; a request without a token is counted only by address
(TW-I004).

### TW-I015

**MCP headers do not match the body.** An MCP request's `Mcp-Method`
or `Mcp-Name` header names something its JSON-RPC body does not, or a
request of revision 2026-07-28 or later (its `MCP-Protocol-Version`)
lacks one its method needs. 400 with MCP's `HeaderMismatch` error
(-32020), before policy, risk or audit read the body, and the connector
never sees it. The policy decides on the body while a router or server
behind the gateway may act on the headers, so a request whose two
disagree could be judged as one call and run as another. A client of an
earlier revision may omit the headers, but one it sends must match. An
`=?base64?...?=` value is compared decoded. `Mcp-Name` is held to the
body on `tools/call`, `resources/read` and `prompts/get` only, the
methods it mirrors; on any other (an extension's `tasks/get`, say) it
is passed on. Fix the client: it is out of step with the specification.

## Policy (`TW-P`)

The tool policy (FR-4, `[policy]`), and the idempotency keys (FR-13)
and approvals (FR-17) of high-impact tools.

### TW-P001

**Denied by policy.** The policy denies a call in the request: a forbid
rule matches, no permit rule matches under a deny default, or the call
falls short of the D6 baseline (no valid token and no provider-range
match; a high-impact tool without cryptographic evidence). A JSON-RPC
request gets HTTP 200 with a JSON-RPC error for each request in it
(code -32001, `data.tw_error` this id); a batch is held back whole when
any call in it is denied. Anything else, and a JSON body the policy
cannot read as JSON-RPC, gets 403. The call never reaches the connector.

### TW-P002

**Idempotency key required.** The call is to a tool the policy marks
high impact, and it has no `Idempotency-Key` header of 1 to 255
characters. 400. Send one, and the same one on a retry.

### TW-P003

**Still running.** Another call with this `Idempotency-Key` is running,
at this gateway or another sharing the store. 409 with `Retry-After`.
Retry with the same key; once it finishes you get its answer.

### TW-P004

**Key reused.** This `Idempotency-Key` was used for a different request
(another method, path or body). 422. Use a new key for a new call.

### TW-P005

**Outcome unknown.** The first call with this key may have run, but its
answer is not known: the connection failed after the request left the
gateway, or the answer was over 1 MiB to keep. 502, now and on every
retry with the key, so the tool never runs twice to find out. Check the
service for what happened.

### TW-P006

**Approval required.** The call is to a high-impact tool, and with
`[approval]` on (FR-17, ADR 0014) it runs only with an unspent approval
of exactly that call: the same agent, path, tool and arguments. HTTP 200
with MCP's URL-elicitation error (code -32042): `data.elicitations[0].url`
is the page where a person signs in and approves it. Send the same call
again once approved; it runs once.

### TW-P007

**Approve one call at a time.** A high-impact call that needs approval
came in a batch, or is not a readable `tools/call`. 403. Send it alone.

### TW-P008

**Approvals unavailable.** The shared state, which holds approvals, did
not answer. 503. Retry once the store is back.

### TW-P009

**Tool list withheld.** The request asked for `tools/list` on a path
whose lists the policy filters (`filter_lists`, ADR 0022), and the
gateway could not read the answer to filter it: not JSON-RPC, over
1 MiB, not finished within the request timeout, or sealed end to end
on a gateway-blind route. HTTP 200 with a JSON-RPC error for each
`tools/list` request (code -32001). Do not filter lists on gateway-blind
paths; otherwise check what the server answers.

## Connector (`TW-C`)

A rejected registration reports its `TW-R` id instead.

### TW-C001

**Cannot reach the gateway.** The TCP connection or TLS handshake failed.
Check the address, the gateway's certificate and name, and the
connector's own certificate. The supervised connector retries with
backoff.

### TW-C002

**No common protocol.** The gateway agreed to neither ALPN `tw/2` nor
`tw/1`: the address is not a Tunnelward connector listener.

### TW-C003

**Registration timeout.** The registration took longer than the
configured handshake timeout.

### TW-C004

**Write failed.** The register frame could not be sent.

### TW-C005

**Read failed.** The gateway's answer could not be read.

### TW-C006

**Unexpected frame.** The gateway answered with something other than
Accept or Reject.

### TW-C007

**HTTP/2 failed.** The HTTP/2 connection failed after registration.

### TW-C008

**Attestation file unreadable.** The connector could not read its
`attestation` file, or the file is larger than a register frame. It is
read again at every registration, so a fixed file is picked up on the
next retry.

### TW-C009

**Tools changed.** With `[register.describe]` (ADR 0017), the
connector refused an `initialize` or `tools/list` answer because its
MCP server now names another server or version, or lists a tool that is
new or whose definition changed since registration. The agent gets a
JSON-RPC error, code -32001 (the code a policy denial, `TW-P001`, also
uses), with `data.tw_error` this id; the changed text never reaches it.
Review the change, then restart the connector to accept it, or set
`on_change = "reregister"`.

### TW-C010

**Tools refused by the tool checks.** With `[register.describe]`
(ADR 0019), the tool checks found something in a tool's definition
that `[register.describe.checks]` sets to `refuse`: hidden Unicode,
text addressed to the model, encoded content, a link (reported, not
refused, by default), a name outside ASCII letters, digits and
`_ - . /`, or a definition too large to read. At start the connector
stops before registering and prints every finding, each with its tool
and a JSON pointer to the text. With `on_change = "reregister"`, a
change carrying such a finding is not taken: the answer is replaced by
a JSON-RPC error, code -32001, with `data.tw_error` this id, and the
connector keeps the tools it registered. Fix the server's tool, or set
that kind to `report` once a reviewer has read it; see
[tool-checks.md](tool-checks.md).

### TW-C011

**Result withheld by the result checks.** With `[register.describe]`
(ADR 0020), the connector read a `tools/call` result and found
something `[register.describe.results]` sets to `refuse`: by default,
hidden Unicode or text addressed to the model, which an answer can carry
from whatever the tool read. The agent gets a JSON-RPC error, code
-32001, with `data.tw_error` this id; the message names the kind and a
JSON pointer, never the text. The connector prints the finding with its
detail. If the result is fine (a tool that reads security advisories,
say), set that kind to `report`; see [tool-checks.md](tool-checks.md).

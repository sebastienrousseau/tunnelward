<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Troubleshooting Tunnelward by its error ids -->
<!-- description: Every refusal carries a stable error id. What to check when a connector does not register, when requests fail and when a tool list is refused. -->

# 8. Troubleshooting

Every refusal carries a stable error id, explained in
[errors.md](../errors.md): `TW-R` for a refused registration, `TW-A`
for the gateway's side of admission, `TW-C` for the connector's side,
`TW-S` for sending a request, `TW-I` for the ingress, `TW-P` for policy.

Start with:

```bash
tunnelward config check <file>        # every problem in the file
tunnelward doctor --config <file>     # the machine, the file, its listeners
curl -H "Authorization: Bearer $TUNNELWARD_ADMIN_TOKEN" \
  http://127.0.0.1:9090/inventory?redaction=internal
```

## The connector does not register

| Id | Usual cause |
| :--- | :--- |
| `TW-C001` | Wrong `[gateway] address`, a firewall, or `[gateway] ca` not holding the gateway certificate's roots |
| `TW-A001` | The connector's certificate does not chain to the gateway's `[tls] client_ca` (or the enrolment CA) |
| `TW-C002`, `TW-A002` | The address is not a Tunnelward connector listener (perhaps the ingress) |
| `TW-R003` | The `[identity] spiffe_id` is not the SPIFFE ID in the certificate |
| `TW-R004` | Another identity owns the route, by `[[connectors.owners]]` or by holding it |
| `TW-R006`, `TW-R007` | The route needs a passmcp attestation, and none was sent, or it is expired, revoked or signed by a key not in `[attestation] keys` (`tunnelward attest verify` says which) |
| `TW-R009` | Too many attempts from this source; it backs off |

## Requests fail

| Id | Status | Usual cause |
| :--- | :--- | :--- |
| `TW-S001` | 404 | No connector claims the host and path: compare the URL with the routes and domains in `/inventory` |
| `TW-S002` | 503 | The route's connectors are all busy or gone; raise `capacity`, add connectors, or check why they left |
| `TW-I008` | 401 | `[agents]` is on and the token is missing, expired, from an unlisted issuer, or for another `resource` |
| `TW-I009` | 403 | The token lacks a required scope |
| `TW-I007` | 403 | A browser request from an origin no `[[ingress.cors]]` rule allows |
| `TW-P001` | 200, JSON-RPC error -32001 (403 for a body that is not JSON-RPC) | The policy denies the call: `tunnelward policy test` with that call as a case shows which rule |
| `TW-P002` | 400 | A high-impact tool needs an `Idempotency-Key` |
| `TW-P006` | 200, MCP error -32042 | The call needs a person's approval; the agent's client shows the approval link |

## The tool list is refused

A JSON-RPC error -32001 with `data.tw_error` `TW-C009` ("the server's
tools changed since registration") is the tool-list guard (chapter 4),
not policy (`TW-P001` shares the code): the server's
tools differ from those it had when the connector started. Review the
change; restart the connector to accept it, or use
`on_change = "reregister"`.

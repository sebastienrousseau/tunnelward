<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# A gateway and a connector

The shape of a real deployment, on one machine: a gateway, and a
connector beside the [hello-mcp](../hello-mcp/) server that dials out to
it over mutual TLS. Agents reach the server at
`http://127.0.0.1:28000/mcp/hello`, and the gateway's tool policy lets
through only the `hello` tool.

| File | What it is |
| :--- | :--- |
| `make-pki.sh` | A throwaway CA, the gateway's certificate and the connector's SVID, in `./pki` |
| `gateway.toml` | Listens for connectors on 27443 and agents on 28000; loads the policy |
| `connector.toml` | Proves it is `spiffe://example.org/hello`, claims `mcp/hello`, starts the server per session |
| `policy.toml` | Permits the MCP housekeeping and `hello`; denies anything else |
| `cases.toml` | What the policy must decide |

```bash
./make-pki.sh
tunnelward policy test --policy policy.toml cases.toml
tunnelward config check gateway.toml && tunnelward config check connector.toml
tunnelward gateway --config gateway.toml &
tunnelward connector --config connector.toml &
```

A `tools/call` of `hello` (the quickstart's step 3, at
`http://127.0.0.1:28000/mcp/hello`) answers `Hello, Ada!`; a call of any
other tool is refused with `TW-P001`, denied by the gateway's policy.

For production, the SVID comes from SPIRE, Vault, cert-manager or
`tunnelward enrol` (manual chapter 4), the gateway runs on a host
agents can reach (chapter 3), and the policy's baseline stays on, with
agents' tokens checked (chapters 5 and 9).

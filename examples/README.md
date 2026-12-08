<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Examples

Each example runs as written: `scripts/examples.sh` runs them all in the
gate, on every change, against that change's build. They use only
`tunnelward`, `openssl`, `curl` and Python's standard library.

| Example | What it shows |
| :--- | :--- |
| [`hello-mcp/`](hello-mcp/) | A stdio MCP server with one tool, for trying Tunnelward ([the quickstart](../docs/QUICKSTART.md) uses it) |
| [`gateway-and-connector/`](gateway-and-connector/) | A gateway and a connector from their own files, mutual TLS from a throwaway PKI, and a tool policy with its tests |

For Kubernetes, the Helm chart's values in [manual chapter 3](../docs/manual/03-gateway.md)
are the example; `scripts/k8s-e2e.sh` runs them on a real cluster. The
Java and .NET SDKs carry their own examples in their READMEs.

The examples are MIT OR Apache-2.0: copy them into your own projects.

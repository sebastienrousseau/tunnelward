<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# hello-mcp

A stdio MCP server with one tool, `hello`, in one file of Python with
no packages to install. It answers `initialize`, `ping`, `tools/list`
and `tools/call`, one JSON-RPC message per line, as MCP's stdio
transport says.

```bash
tunnelward dev -- python3 server.py
```

Agents then reach it at `http://127.0.0.1:8000/mcp`. The
[quickstart](../../docs/QUICKSTART.md) goes from here.

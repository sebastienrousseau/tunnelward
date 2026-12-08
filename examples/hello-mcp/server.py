#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: MIT OR Apache-2.0
"""A stdio MCP server with one tool, `hello`, for trying Tunnelward.

Standard library only. It reads one JSON-RPC message per line on stdin
and writes one per line on stdout, as MCP's stdio transport says:

    tunnelward dev -- python3 server.py
"""

import json
import sys

PROTOCOL = "2025-06-18"
TOOL = {
    "name": "hello",
    "description": "Greets someone by name.",
    "inputSchema": {
        "type": "object",
        "properties": {"name": {"type": "string"}},
        "required": ["name"],
    },
}


def result(method, params):
    """The result for a request, or None for a method it does not know."""
    if method == "initialize":
        return {
            "protocolVersion": params.get("protocolVersion", PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hello-mcp", "version": "1.0.0"},
        }
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [TOOL]}
    if method == "tools/call" and params.get("name") == "hello":
        name = params.get("arguments", {}).get("name", "world")
        return {"content": [{"type": "text", "text": f"Hello, {name}!"}]}
    return None


def answer(message):
    """The reply to one message; None for a notification."""
    if "id" not in message:
        return None
    found = result(message.get("method"), message.get("params") or {})
    if found is None:
        error = {"code": -32601, "message": "unknown method or tool"}
        return {"jsonrpc": "2.0", "id": message["id"], "error": error}
    return {"jsonrpc": "2.0", "id": message["id"], "result": found}


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            reply = answer(json.loads(line))
        except (ValueError, AttributeError):
            reply = {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32700, "message": "parse error"}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

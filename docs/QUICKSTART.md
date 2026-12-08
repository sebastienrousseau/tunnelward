<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Quickstart: an MCP server behind Tunnelward in five minutes

You will put a stdio MCP server behind a Tunnelward gateway on your own
machine, call its tool through the tunnel, connect an agent to it, and
check the signed audit log the gateway kept. Everything runs on
loopback: no account, no cloud, no inbound port.

You need `curl`, Python 3 (for the example server), and a terminal.
`scripts/quickstart.sh` runs every command on this page, as written, on
each change to Tunnelward.

## 1. Install (one minute)

Pick one:

<!-- quickstart: skip (the test uses the build it checks) -->
```bash
cargo install --locked tunnelward
```

or download the archive for your machine from the
[latest release](https://github.com/sebastienrousseau/tunnelward/releases/latest),
check it (manual chapter 2), and put `tunnelward` on your `PATH`. Then:

<!-- quickstart: run -->
```bash
tunnelward --version
```

## 2. Start a server behind the tunnel (one minute)

The example server has one tool, `hello`, and needs only Python's
standard library. Use your own server's command instead if you have one.

<!-- quickstart: skip (the test copies the checked-out file) -->
```bash
curl -fsSLO https://raw.githubusercontent.com/sebastienrousseau/tunnelward/main/examples/hello-mcp/server.py
```

<!-- quickstart: start -->
```bash
tunnelward dev -- python3 server.py
```

It prints `tunnelward dev: ready. http://127.0.0.1:8000 -> the stdio
server python3`. One process runs a gateway and a connector; the
connector dials the gateway over mutual TLS with post-quantum key
exchange, as in production, and starts the server once per MCP session.
Leave it running and open a second terminal.

## 3. Call the tool through the tunnel (one minute)

Start an MCP session, then call `hello` in it:

<!-- quickstart: run -->
```bash
sid=$(curl -sS -D - -o /dev/null http://127.0.0.1:8000/mcp \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' |
  awk 'tolower($1) == "mcp-session-id:" { print $2 }' | tr -d '\r')
curl -sS http://127.0.0.1:8000/mcp -H "mcp-session-id: $sid" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hello","arguments":{"name":"Ada"}}}'
```

The answer is `{"id":2,"jsonrpc":"2.0","result":{"content":[{"text":"Hello, Ada!","type":"text"}]}}`.

## 4. Connect an agent (one minute)

Any MCP client that speaks Streamable HTTP takes the URL
`http://127.0.0.1:8000/mcp`. With Claude Code:

<!-- quickstart: skip (needs an agent; not run by the test) -->
```bash
claude mcp add --transport http hello http://127.0.0.1:8000/mcp
```

Then ask it to say hello to someone.

## 5. Check the audit log (one minute)

Stop `tunnelward dev` with Ctrl-C. Make an audit key, start it again
with the log on, and call the tool once more (step 3):

<!-- quickstart: stop -->
<!-- quickstart: run -->
```bash
tunnelward audit keygen --out audit.key
```

<!-- quickstart: start -->
```bash
tunnelward dev --audit audit.key -- python3 server.py
```

Each request now gets a line in `audit.jsonl`, chained to the one
before and signed, and each answer carries a signed receipt in its
`tw-receipt` header. Anyone with `audit.key.pub` can check the log
offline:

<!-- quickstart: repeat 3 -->
<!-- quickstart: run -->
```bash
tunnelward audit verify --key audit.key.pub audit.jsonl
```

## Next

- [`examples/`](../examples/): a gateway and connectors from their own
  files, Docker Compose, Kubernetes with the Gateway API, a tool policy.
- [The manual](manual/README.md): chapter 3 runs a real gateway,
  chapter 4 a connector beside your server, chapter 5 who may call
  what.

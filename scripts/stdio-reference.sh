#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# FR-6 against a server that is not ours: runs the stdio bridge's
# end-to-end test with the MCP project's reference server,
# @modelcontextprotocol/server-everything, at the version and hashes
# pinned in scripts/stdio-reference/ (its Dockerfile and npm lockfile).
# The image is built once, with network; each session the bridge starts
# runs it with no network, a read-only filesystem, no capabilities and
# no new privileges. Then the tool checks (ADR 0019) read the server's
# tools/list: none may be refused, the false-positive measure that
# docs/tool-checks.md publishes. Needs docker.
set -euo pipefail
cd "$(dirname "$0")/.."

image="tunnelward-mcp-reference:local"
docker build --quiet --tag "$image" scripts/stdio-reference >/dev/null

export TW_STDIO_REFERENCE="docker run --interactive --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges $image"
cargo build --locked -p tunnelward-connector --example stdio-echo
cargo test --locked -p tunnelward-connector --test stdio -- \
  --ignored --exact a_reference_server_works_end_to_end --nocapture

# The tool checks on the reference server's tools/list. Standard input
# stays open a few seconds so the server answers before it sees EOF.
cargo build --locked -p tunnelward
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"tool-checks","version":"1"}}}'
list='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
{
  printf '%s\n%s\n%s\n' "$init" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$list"
  sleep 5
} | $TW_STDIO_REFERENCE | target/debug/tunnelward tools check -

# The result checks (ADR 0020) on the reference server's answers to its
# own tools: text, annotated messages with images, resource links,
# embedded text and blob resources, structured content and an error.
# None may be withheld, the false-positive measure docs/tool-checks.md
# publishes.
call() {
  printf '{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$1" "$2" "$3"
}
{
  printf '%s\n%s\n' "$init" '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  call 10 echo '{"message":"Hello from the result checks"}'
  call 11 get-annotated-message '{"messageType":"error","includeImage":true}'
  call 12 get-annotated-message '{"messageType":"success","includeImage":true}'
  call 13 get-annotated-message '{"messageType":"debug","includeImage":false}'
  call 14 get-env '{}'
  call 15 get-resource-links '{"count":10}'
  call 16 get-resource-reference '{"resourceType":"Text","resourceId":1}'
  call 17 get-resource-reference '{"resourceType":"Blob","resourceId":2}'
  call 18 get-structured-content '{"location":"New York"}'
  call 19 get-structured-content '{"location":"Chicago"}'
  call 20 get-structured-content '{"location":"Los Angeles"}'
  call 21 get-sum '{"a":2,"b":40}'
  call 22 get-tiny-image '{}'
  call 23 gzip-file-as-resource '{}'
  call 24 get-header-params '{"region":"eu-west"}'
  sleep 6
} | $TW_STDIO_REFERENCE | target/debug/tunnelward tools check-results -

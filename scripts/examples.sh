#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Runs examples/ as their READMEs say, against this checkout's build, in
# a copy so nothing is left in the tree: the gateway-and-connector
# example's PKI, its files checked, its policy's cases, then the two
# processes, a tool the policy permits and one it denies. Needs openssl,
# curl and python3.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "examples: $*" >&2
  exit 1
}

cargo build -q --locked -p tunnelward
export PATH="$PWD/target/debug:$PATH"
work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
cp -R examples "$work/"
cd "$work/examples/gateway-and-connector"

./make-pki.sh >/dev/null
tunnelward policy test --policy policy.toml cases.toml >/dev/null || fail "the policy's cases fail"
tunnelward config check gateway.toml >/dev/null || fail "gateway.toml does not check"
tunnelward config check connector.toml >/dev/null || fail "connector.toml does not check"

tunnelward gateway --config gateway.toml >gateway.out 2>&1 &
pids+=($!)
tunnelward connector --config connector.toml >connector.out 2>&1 &
pids+=($!)
for _ in $(seq 100); do
  grep -q Registered connector.out && break
  sleep 0.1
done
grep -q Registered connector.out || { cat gateway.out connector.out >&2; fail "the connector did not register"; }

url=http://127.0.0.1:28000/mcp/hello
post() { # body [session]
  curl -sS "$url" -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' ${2:+-H "mcp-session-id: $2"} -d "$1" "${@:3}"
}
sid="$(post '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"examples","version":"1"}}}' "" -D - -o /dev/null |
  awk 'tolower($1) == "mcp-session-id:" { print $2 }' | tr -d '\r')"
[[ -n "$sid" ]] || fail "no MCP session through the gateway"
hello="$(post '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hello","arguments":{"name":"Ada"}}}' "$sid")"
[[ "$hello" == *'"text":"Hello, Ada!"'* ]] || fail "hello did not answer: $hello"
denied="$(post '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}' "$sid")"
[[ "$denied" == *'"tw_error":"TW-P001"'* ]] || fail "the policy let another tool through: $denied"
echo "examples: gateway-and-connector serves hello and denies other tools"

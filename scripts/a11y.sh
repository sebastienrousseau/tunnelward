#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The console's accessibility check: a real gateway (tunnelward dev,
# with an audit log) serves every console page, and axe-core checks
# each in headless Chrome, light and dark, against WCAG 2.2 A and AA.
#
#   scripts/a11y.sh             # CHROME=<path> to name the browser
#
# axe-core is the one npm package it uses, approved by name for CI
# (docs/POLICIES.md); it is downloaded at the version below and checked
# against the registry's integrity hash before it runs. Needs cargo,
# curl, openssl, python3, Node 22 or later and Chrome or Chromium.
set -euo pipefail

AXE_VERSION=4.14.1
AXE_SHA512='FHfa+lmNjQZfJz1q8wKqIDwC6DExcHt/pkjNQb09a3NPjCKg2rhu5qb2S4r76ASyFNNtuFooJpZe37OgudVGtQ=='

fail() {
  echo "a11y: $*" >&2
  exit 1
}

chrome="${CHROME:-}"
if [[ -z "$chrome" ]]; then
  for candidate in google-chrome google-chrome-stable chromium chromium-browser \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
    if command -v "$candidate" >/dev/null 2>&1 || [[ -x "$candidate" ]]; then
      chrome="$candidate"
      break
    fi
  done
fi
[[ -n "$chrome" ]] || fail "no Chrome or Chromium found (set CHROME)"
node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
((node_major >= 22)) || fail "needs Node 22 or later, for its WebSocket client"

work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT

# --- axe-core, pinned and checked -----------------------------------------
curl -fsSL "https://registry.npmjs.org/axe-core/-/axe-core-$AXE_VERSION.tgz" -o "$work/axe.tgz"
got="$(openssl dgst -sha512 -binary "$work/axe.tgz" | openssl base64 -A)"
[[ "$got" == "$AXE_SHA512" ]] || fail "axe-core $AXE_VERSION does not match its integrity hash"
mkdir "$work/axe"
tar -xzf "$work/axe.tgz" -C "$work/axe" package/axe.min.js

# --- a gateway with an audit log, in front of a static server -------------
cargo build -q -p tunnelward
port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
backend="$(port)" listen="$(port)" admin="$(port)"
mkdir "$work/site"
python3 -I -m http.server "$backend" --bind 127.0.0.1 --directory "$work/site" >/dev/null 2>&1 &
pids+=($!)
./target/debug/tunnelward audit keygen --out "$work/audit.key" >/dev/null
./target/debug/tunnelward dev --to "http://127.0.0.1:$backend" --listen "127.0.0.1:$listen" \
  --admin "127.0.0.1:$admin" --audit "$work/audit.key" >"$work/dev.log" 2>&1 &
pids+=($!)
for _ in $(seq 100); do
  grep -q "tunnelward dev: ready" "$work/dev.log" && break
  sleep 0.2
done
grep -q "tunnelward dev: ready" "$work/dev.log" || { cat "$work/dev.log" >&2; fail "tunnelward dev did not start"; }

# A few requests, so the audit pages have rows.
id=""
for path in / /missing /mcp; do
  got="$(curl -s -D - -o /dev/null "http://127.0.0.1:$listen$path" | tr -d '\r' |
    awk -F': ' 'tolower($1) == "tw-request-id" { print $2 }')"
  id="${id:-$got}"
done
[[ -n "$id" ]] || fail "the gateway answered without a tw-request-id"
base="http://127.0.0.1:$admin"
for _ in $(seq 50); do
  curl -fs "$base/console/audit" | grep -q "$id" && break
  sleep 0.2
done

node scripts/a11y.mjs "$chrome" "$work/axe/package/axe.min.js" \
  "$base/console" \
  "$base/console/audit" \
  "$base/console/audit?decision=forwarded&path=%2F&limit=10" \
  "$base/console/request?id=$id" \
  "$base/console/request?id=no-such-request" \
  "$base/console/audit?since=not-a-time"

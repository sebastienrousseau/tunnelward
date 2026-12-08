#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Version skew: the previous release and this build, mixed, still serve
# traffic. Gateways and connectors are upgraded one at a time, so for a
# while each side runs the other's previous version:
#
#   scripts/skew.sh            # against the release before this version
#   scripts/skew.sh 0.0.28     # against a named release
#
# It downloads the release's binary for this machine from GitHub, checks
# it against the release's SHA256SUMS, makes a throwaway PKI, and runs
# both pairs on loopback: the old connector registering with this
# gateway, then this connector with the old gateway. Each must carry a
# request to a local web server and back. Needs curl, openssl, python3
# and jq.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "skew: $*" >&2
  exit 1
}

current="$(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '[.packages[] | select(.name == "tunnelward")][0].version')"
# The release before this one: versions move by 0.0.1 (AGENTS.md).
previous="${1:-0.0.$((${current##*.} - 1))}"
[[ "$previous" != "$current" ]] || fail "the previous version is this one"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-musl ;;
  Linux-x86_64) target=x86_64-unknown-linux-musl ;;
  *) fail "no release binary for $(uname -s) $(uname -m)" ;;
esac

work="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# --- The previous release, checked --------------------------------------
release="https://github.com/sebastienrousseau/tunnelward/releases/download/v$previous"
archive="tunnelward-$previous-$target.tar.gz"
curl -fsSL -o "$work/$archive" "$release/$archive" || fail "no $archive in v$previous"
curl -fsSL -o "$work/SHA256SUMS" "$release/SHA256SUMS" || fail "no SHA256SUMS in v$previous"
want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")"
[[ -n "$want" ]] || fail "SHA256SUMS does not list $archive"
got="$(openssl dgst -sha256 -r "$work/$archive" | cut -d' ' -f1)"
[[ "$got" == "$want" ]] || fail "$archive does not match SHA256SUMS"
mkdir -p "$work/old"
tar -xzf "$work/$archive" -C "$work/old"
old="$(find "$work/old" -type f -name tunnelward -perm -u+x | head -1)"
[[ -n "$old" ]] || fail "no tunnelward binary in $archive"
[[ "$("$old" --version)" == "tunnelward $previous" ]] || fail "the archive's binary is not $previous"

cargo build -q --locked -p tunnelward
new="$PWD/target/debug/tunnelward"
[[ "$("$new" --version)" == "tunnelward $current" ]] || fail "this build is not $current"

# --- A throwaway PKI -----------------------------------------------------
pki="$work/pki"
mkdir -p "$pki"
openssl ecparam -name prime256v1 -genkey -noout -out "$pki/ca.key" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' >"$pki/ca.ext"
openssl req -new -key "$pki/ca.key" -subj /CN=skew-ca -out "$pki/ca.csr" 2>/dev/null
openssl x509 -req -in "$pki/ca.csr" -signkey "$pki/ca.key" -days 1 \
  -extfile "$pki/ca.ext" -out "$pki/ca.crt" 2>/dev/null

# leaf <name> <subjectAltName> <extendedKeyUsage>
leaf() {
  openssl ecparam -name prime256v1 -genkey -noout -out "$pki/$1.ec" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$pki/$1.ec" -out "$pki/$1.key"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$3" "$2" >"$pki/$1.ext"
  openssl req -new -key "$pki/$1.key" -subj "/CN=$1" -out "$pki/$1.csr" 2>/dev/null
  openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" \
    -CAcreateserial -days 1 -extfile "$pki/$1.ext" -out "$pki/$1.crt" 2>/dev/null
}
leaf gateway DNS:gateway.test serverAuth
leaf connector URI:spiffe://example.org/connector clientAuth

# --- The service behind the connector ------------------------------------
mkdir -p "$work/site"
echo "skew $previous $current" >"$work/site/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$work/site" >/dev/null 2>&1 &
pids+=($!)

cat >"$work/gateway.toml" <<EOF
[listen]
connectors = "127.0.0.1:17443"
ingress = "127.0.0.1:18000"

[tls]
cert = "$pki/gateway.crt"
key = "$pki/gateway.key"
client_ca = "$pki/ca.crt"
EOF
cat >"$work/connector.toml" <<EOF
[gateway]
address = "127.0.0.1:17443"
server_name = "gateway.test"
ca = "$pki/ca.crt"

[identity]
spiffe_id = "spiffe://example.org/connector"
cert = "$pki/connector.crt"
key = "$pki/connector.key"

[register]
routes = ["*"]

[target]
url = "http://127.0.0.1:18080"
EOF

# pair <gateway binary> <connector binary> <label>: both start, and a
# request through the gateway reaches the service.
pair() {
  local gateway connector body
  "$1" gateway --config "$work/gateway.toml" >"$work/gateway.out" 2>&1 &
  gateway=$!
  pids+=("$gateway")
  "$2" connector --config "$work/connector.toml" >"$work/connector.out" 2>&1 &
  connector=$!
  pids+=("$connector")
  body=""
  for _ in $(seq 100); do
    body="$(curl -fsS http://127.0.0.1:18000/ 2>/dev/null || true)"
    [[ "$body" == "skew $previous $current" ]] && break
    sleep 0.1
  done
  if [[ "$body" != "skew $previous $current" ]]; then
    echo "--- gateway:" >&2; cat "$work/gateway.out" >&2
    echo "--- connector:" >&2; cat "$work/connector.out" >&2
    fail "$3: no request got through"
  fi
  kill "$connector" "$gateway"
  wait "$connector" "$gateway" 2>/dev/null || true
  echo "skew: $3: a request got through"
}

pair "$new" "$old" "gateway $current, connector $previous"
pair "$old" "$new" "gateway $previous, connector $current"

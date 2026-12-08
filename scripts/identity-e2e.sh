#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The connector's identity sources against the real servers, in Docker:
#
#   scripts/identity-e2e.sh vault     # HashiCorp Vault's PKI engine
#   scripts/identity-e2e.sh openbao   # OpenBao's, the same API
#   scripts/identity-e2e.sh spire     # a SPIRE server and agent
#
# vault, openbao: starts the dev server with TLS, mounts a PKI engine with
# an ECDSA P-256 root and a role that signs only spiffe://example.org/*
# URI SANs, then runs the ignored test that takes an SVID from it,
# completes an mTLS handshake with a gateway configuration trusting only
# that root, renews, and is refused an ID in another trust domain.
#
# spire: starts a server and an agent (join-token node attestation, unix
# workload attestation), registers spiffe://example.org/connector for
# uid 0 with 30 s SVIDs, and runs the ignored test, built as a static
# Linux binary, in the agent's PID namespace so the agent can attest it:
# the SVID from the Workload API is accepted by a gateway trusting
# SPIRE's bundle, and is replaced as the agent rotates it. It needs the
# <arch>-unknown-linux-musl target and a C compiler for it (musl-tools on
# Linux); or set TW_E2E_TEST_BIN to that test binary, built elsewhere.
#
# Images are pinned by digest; all were approved for tests only and never
# ship.
set -euo pipefail

server="${1:?usage: identity-e2e.sh vault|openbao|spire}"
spire_server='ghcr.io/spiffe/spire-server:1.16.0@sha256:ff546f4c62dafc479a0cd79eae9a7b6df2975754d75efd31706098e0d7548837'
spire_agent='ghcr.io/spiffe/spire-agent:1.16.0@sha256:ab3a8ce70435374cc5d84c81eabf0278dc046ddbc0a736d59694ba9e5975b1b6'
case "$server" in
  vault)
    image='hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6'
    cli=vault ;;
  openbao)
    image='openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9'
    cli=bao ;;
  spire) ;;
  *) echo "identity-e2e: unknown server $server" >&2; exit 2 ;;
esac

port="${TW_E2E_PORT:-8200}"
name="tw-identity-e2e-$server-$$"
work="$(mktemp -d)"
cleanup() {
  docker rm -f "$name" "$name-server" "$name-agent" >/dev/null 2>&1 || true
  docker volume rm "$name-sockets" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# Runs "$@" until it succeeds, for up to a minute, then once more so a
# failure shows.
wait_for() {
  for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return; sleep 1; done
  "$@" >/dev/null
}

# --- Vault and OpenBao -------------------------------------------------------

in_vault() {
  docker exec -e VAULT_ADDR=https://127.0.0.1:8200 -e BAO_ADDR=https://127.0.0.1:8200 \
    -e VAULT_CACERT=/tmp/tls/vault-ca.pem -e BAO_CACERT=/tmp/tls/vault-ca.pem \
    -e VAULT_TOKEN=root -e BAO_TOKEN=root "$name" "$cli" "$@"
}

vault() {
  # The dev server writes its TLS CA into -dev-tls-cert-dir, which must exist.
  docker run -d --name "$name" --cap-add IPC_LOCK -p "127.0.0.1:$port:8200" \
    --entrypoint sh "$image" -c "mkdir -p /tmp/tls && exec $cli server -dev -dev-tls \
    -dev-tls-cert-dir=/tmp/tls -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200" >/dev/null
  wait_for in_vault status
  in_vault secrets enable pki >/dev/null
  in_vault secrets tune -max-lease-ttl=24h pki >/dev/null
  in_vault write -field=certificate pki/root/generate/internal \
    common_name='Tunnelward test PKI' key_type=ec key_bits=256 ttl=24h >"$work/pki-root.pem"
  in_vault write pki/roles/connector \
    allowed_uri_sans='spiffe://example.org/*' require_cn=false allow_any_name=false \
    allowed_domains='' use_csr_sans=false use_csr_common_name=false \
    key_type=ec key_bits=256 max_ttl=1h >/dev/null
  docker cp "$name:/tmp/tls/vault-ca.pem" "$work/tls-ca.pem" >/dev/null
  echo "identity-e2e: $(in_vault version | head -1) is up"
  TW_VAULT_ADDR="https://127.0.0.1:$port" TW_VAULT_CA="$work/tls-ca.pem" \
    TW_VAULT_PKI_ROOT="$work/pki-root.pem" VAULT_TOKEN=root \
    cargo test --locked -q -p tunnelward --bin tunnelward -- --ignored --exact \
    enrolled::tests::a_vault_signed_svid_is_accepted_and_renewed
}

# --- SPIRE -------------------------------------------------------------------

# The CLI's test binary for Linux, static, to run inside the agent's image.
test_binary() {
  if [[ -n "${TW_E2E_TEST_BIN:-}" ]]; then echo "$TW_E2E_TEST_BIN"; return; fi
  local arch; arch="$(uname -m)"; [[ "$arch" == arm64 ]] && arch=aarch64
  cargo test --locked -q --no-run -p tunnelward --bin tunnelward \
    --target "$arch-unknown-linux-musl" --message-format=json |
    jq -r 'select(.executable != null and .target.kind[0] == "bin") | .executable' | tail -1
}

spire_configs() {
  mkdir -p "$work/conf"
  cat >"$work/conf/server.conf" <<'CONF'
server {
  bind_address = "0.0.0.0"
  bind_port = "8081"
  trust_domain = "example.org"
  data_dir = "/data"
  log_level = "WARN"
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "/data/datastore.sqlite3"
    }
  }
  KeyManager "memory" { plugin_data {} }
  NodeAttestor "join_token" { plugin_data {} }
}
CONF
  cat >"$work/conf/agent.conf" <<CONF
agent {
  data_dir = "/data"
  log_level = "WARN"
  server_address = "$name-server"
  server_port = "8081"
  socket_path = "/run/spire/sockets/agent.sock"
  trust_domain = "example.org"
  insecure_bootstrap = true
}
plugins {
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "memory" { plugin_data {} }
  WorkloadAttestor "unix" { plugin_data {} }
}
CONF
}

# Creates container $1 from the rest of the arguments, copies $work/conf
# into it (bind mounts are not shared by every Docker setup), starts it.
start_with_conf() {
  local container="$1"; shift
  docker create --name "$container" "$@" >/dev/null
  docker cp "$work/conf" "$container:/conf" >/dev/null
  docker start "$container" >/dev/null
}

in_spire() { docker exec "$name-server" /opt/spire/bin/spire-server "$@"; }
in_agent() { docker exec "$name-agent" /opt/spire/bin/spire-agent "$@"; }

spire() {
  local bin token
  bin="$(test_binary)"
  [[ -x "$bin" ]] || { echo "identity-e2e: no Linux test binary" >&2; exit 1; }
  spire_configs
  docker network create "$name" >/dev/null
  docker volume create "$name-sockets" >/dev/null
  # Root, for the tmpfs and the socket volume; the test runs as uid 0 too.
  start_with_conf "$name-server" --user 0 --network "$name" --tmpfs /data \
    "$spire_server" -config /conf/server.conf
  wait_for in_spire healthcheck
  token="$(in_spire token generate -spiffeID spiffe://example.org/agent | awk '{print $2}')"
  in_spire entry create -parentID spiffe://example.org/agent \
    -spiffeID spiffe://example.org/connector -selector unix:uid:0 -x509SVIDTTL 30 >/dev/null
  in_spire bundle show >"$work/bundle.pem"
  start_with_conf "$name-agent" --user 0 --network "$name" --tmpfs /data \
    -v "$name-sockets:/run/spire/sockets" \
    "$spire_agent" -config /conf/agent.conf -joinToken "$token"
  wait_for in_agent healthcheck -socketPath /run/spire/sockets/agent.sock
  echo "identity-e2e: SPIRE $(in_agent --version 2>&1) is up"
  cp "$bin" "$work/conf/test"
  docker create --name "$name" --user 0 --pid "container:$name-agent" \
    -v "$name-sockets:/run/spire/sockets" \
    -e TW_SPIRE_SOCKET=/run/spire/sockets/agent.sock -e TW_SPIRE_BUNDLE=/conf/bundle.pem \
    -e TW_SPIRE_ID=spiffe://example.org/connector --entrypoint /conf/test "$spire_agent" \
    --ignored --exact svid::tests::a_spire_svid_is_accepted_and_rotates >/dev/null
  cp "$work/bundle.pem" "$work/conf/bundle.pem"
  docker cp "$work/conf" "$name:/conf" >/dev/null
  docker start -a "$name"
}

if [[ "$server" == spire ]]; then spire; else vault; fi

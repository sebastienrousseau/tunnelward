#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: GPL-3.0-only
#
# The SDKs against the Rust side, on Node, the JDK and .NET:
# - the gateway-blind helpers (ADR 0016) each seal a call the Rust
#   connector side opens and open the answer it seals
#   (crates/tw-mcp/tests/sdk_interop.rs);
# - the receipt verifiers (ADR 0008) each reach the Rust verifier's
#   verdict on receipts the Rust gateway side issues
#   (crates/tw-audit/tests/sdk_receipts.rs);
# - the answer verifiers (ADR 0023) each reach the verdict of every
#   answer token vector (crates/tw-mcp/tests/answer_vectors.rs);
# - the .NET SDK's own Ed25519 and X25519, which .NET lacks, agree with
#   aws-lc (crates/tw-audit/tests/sdk_ed25519.rs,
#   crates/tw-crypto/tests/sdk_x25519.rs);
# - each SDK's line coverage over those runs (and the TypeScript unit
#   tests), held to its floors (scripts/sdk-coverage.sh, which measures
#   .NET in docker on every platform).
# Needs Node 24.7 or later (node:crypto's ML-KEM and ML-DSA), JDK 25 or
# later and .NET 10; NODE, JAVA and DOTNET name other binaries. .NET's
# ML-DSA and ML-KEM need Windows or Linux with OpenSSL 3.5: on macOS the
# .NET receipt and blind checks run in a container
# (scripts/dotnet-linux.sh, docker).
# Fails, rather than skips, when one is missing.
set -euo pipefail
cd "$(dirname "$0")/.."

node="${NODE:-node}"
java="${JAVA:-java}"
fail() {
  echo "sdk interop: $*" >&2
  exit 1
}

version="$("$node" --version 2>/dev/null)" || fail "no Node ($node): install 24.7 or later, or set NODE"
IFS=. read -r major minor _ <<<"${version#v}"
((major > 24 || (major == 24 && minor >= 7))) || fail "Node $version has no ML-KEM; need 24.7 or later"

jversion="$("$java" -version 2>&1 | head -1)" || fail "no Java ($java): install JDK 25 or later, or set JAVA"
jmajor="$(sed -E 's/.*version "([0-9]+).*/\1/' <<<"$jversion")"
((jmajor >= 25)) || fail "$jversion: need JDK 25 or later"

dotnet="${DOTNET:-dotnet}"
dversion="$("$dotnet" --version 2>/dev/null)" || fail "no .NET ($dotnet): install .NET 10, or set DOTNET"
((${dversion%%.*} >= 10)) || fail ".NET $dversion: need 10 or later"
dotnet_pq="$dotnet"
if [[ "$(uname -s)" == Darwin ]]; then
  docker info >/dev/null 2>&1 || fail "macOS .NET has no ML-DSA, and docker is not running for scripts/dotnet-linux.sh"
  dotnet_pq="$PWD/scripts/dotnet-linux.sh"
fi

echo "sdk interop: Node $version, Java $jmajor, .NET $dversion"
NODE="$node" JAVA="$java" DOTNET="$dotnet_pq" cargo test -q --locked -p tunnelward-mcp --test sdk_interop -- --ignored
NODE="$node" JAVA="$java" DOTNET="$dotnet_pq" cargo test -q --locked -p tunnelward-audit --test sdk_receipts -- --ignored
NODE="$node" JAVA="$java" DOTNET="$dotnet_pq" cargo test -q --locked -p tunnelward-mcp --test answer_vectors -- --ignored
DOTNET="$dotnet" cargo test -q --locked -p tunnelward-audit --test sdk_ed25519 -- --ignored
DOTNET="$dotnet" cargo test -q --locked -p tunnelward-crypto --test sdk_x25519 -- --ignored
docker info >/dev/null 2>&1 || fail "docker is not running: scripts/sdk-coverage.sh measures .NET in it"
NODE="$node" JAVA="$java" bash scripts/sdk-coverage.sh

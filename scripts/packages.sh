#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds the Linux packages and installs each in its distribution:
#
#   scripts/packages.sh            # deb and rpm
#
# The binary is this checkout's build on Linux; elsewhere (macOS, where
# Docker runs Linux in a VM) the previous release's static binary for
# the VM's architecture, checked against its SHA256SUMS. Each package is
# built twice and must be the same bytes, installed with the
# distribution's own tool, run, verified against its digests and
# removed, leaving nothing behind. Needs Docker, curl, openssl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."

DEBIAN='debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab'
FEDORA='fedora:latest@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c'

fail() {
  echo "packages: $*" >&2
  exit 1
}

# Under target/, which Docker can mount on macOS (Colima shares $HOME).
work="$PWD/target/pkg-test"
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT

case "$(docker info --format '{{.Architecture}}')" in
  x86_64 | amd64) arch=x86_64 deb_arch=amd64 ;;
  aarch64 | arm64) arch=aarch64 deb_arch=arm64 ;;
  *) fail "no package for Docker's architecture" ;;
esac

cargo build -q --locked -p tunnelward
gen="$PWD/target/debug/tunnelward"
if [[ "$(uname -s)" == Linux && "$(uname -m)" == "$arch" ]]; then
  bin="$gen"
else
  current="$("$gen" --version | cut -d' ' -f2)"
  previous="0.0.$((${current##*.} - 1))"
  release="https://github.com/sebastienrousseau/tunnelward/releases/download/v$previous"
  archive="tunnelward-$previous-$arch-unknown-linux-musl.tar.gz"
  curl -fsSL -o "$work/$archive" "$release/$archive"
  curl -fsSL -o "$work/SHA256SUMS" "$release/SHA256SUMS"
  want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS")"
  [[ "$(openssl dgst -sha256 -r "$work/$archive" | cut -d' ' -f1)" == "$want" ]] ||
    fail "$archive does not match SHA256SUMS"
  tar -xzf "$work/$archive" -C "$work"
  bin="$work/tunnelward-$previous-$arch-unknown-linux-musl/tunnelward"
fi
version="$(docker run --rm -v "$bin:/tunnelward:ro" "$DEBIAN" /tunnelward --version | cut -d' ' -f2)"
make -s install DESTDIR="$work/stage" PREFIX=/usr BIN="$bin" GEN="$gen" >/dev/null

# build <writer> <arch> <file>: twice, the same bytes.
build() {
  SOURCE_DATE_EPOCH=1700000000 python3 -I "scripts/pkg/$1.py" "$work/stage" "$version" "$2" "$work/$3"
  SOURCE_DATE_EPOCH=1700000000 python3 -I "scripts/pkg/$1.py" "$work/stage" "$version" "$2" "$work/again"
  cmp -s "$work/$3" "$work/again" || fail "$3 is not reproducible"
  rm "$work/again"
}
build deb "$deb_arch" tunnelward.deb
build rpm "$arch" tunnelward.rpm

docker run --rm -v "$work:/pkg:ro" "$DEBIAN" sh -euc "
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -qq -y /pkg/tunnelward.deb >/dev/null
  test \"\$(tunnelward --version)\" = 'tunnelward $version'
  dpkg -V tunnelward | grep -v '^missing .*/usr/share/\\(doc\\|man\\)/' | grep . && exit 1
  apt-get remove -qq -y tunnelward >/dev/null
  test ! -e /usr/bin/tunnelward
" || fail "the deb did not install, run and remove cleanly in Debian"
echo "packages: deb installs, runs, verifies and removes in Debian"

docker run --rm -v "$work:/pkg:ro" "$FEDORA" sh -euc "
  rpm -Kv /pkg/tunnelward.rpm | grep -q 'Header SHA256 digest: OK'
  rpm -Kv /pkg/tunnelward.rpm | grep -q 'Payload SHA256 digest: OK'
  dnf install -y -q /pkg/tunnelward.rpm >/dev/null 2>&1
  test \"\$(tunnelward --version)\" = 'tunnelward $version'
  rpm -V tunnelward
  dnf remove -y -q tunnelward >/dev/null 2>&1
  test ! -e /usr/bin/tunnelward && test ! -e /usr/share/doc/tunnelward
" || fail "the rpm did not install, run and remove cleanly in Fedora"
echo "packages: rpm installs, runs, verifies and removes in Fedora"

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds the release binary twice, as two builders would, and compares
# the digests: the same commit, toolchain and target, but a different
# checkout path and a different, empty CARGO_HOME each time, which is
# what differs between two machines. Neither build sees the caller's
# cargo configuration, compiler wrapper or incremental setting, which a
# release builder does not have either. Exits 1 on a mismatch.
#
#   scripts/reproduce.sh [--remap] [<commit>]       (default HEAD)
#
# Each build uses the release recipe (`cargo build --release --locked
# -p tunnelward`) and nothing else, so a match says the release itself
# reproduces. With --remap, each build also maps its checkout and its
# CARGO_HOME and the toolchain's sysroot to fixed names
# (`--remap-path-prefix`), the recipe a release needs: without it the
# binary carries the builder's paths, home directory included. It also
# builds in one fixed target directory: Apple's linker derives the
# binary's LC_UUID from its object files' paths.
# Needs the network, to fetch crates into each CARGO_HOME.
# Takes two release builds' time; not part of the gate. KEEP=<dir>
# keeps both binaries there, to compare.
set -euo pipefail
cd "$(dirname "$0")/.."

remap=""
if [[ ${1:-} == --remap ]]; then
  remap=1
  shift
fi
commit="$(git rev-parse --verify "${1:-HEAD}^{commit}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# build <checkout dir> <CARGO_HOME>: prints the binary's SHA-256 and
# leaves the binary at <checkout dir>/tunnelward.
build() {
  mkdir -p "$1" "$2"
  git archive "$commit" | tar -x -C "$1"
  local flags="" target="$1/target"
  if [[ -n $remap ]]; then
    flags="--remap-path-prefix=$1=/build --remap-path-prefix=$2=/cargo --remap-path-prefix=$sysroot=/rustc"
    target="$work/target"
  fi
  (
    cd "$1"
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER CARGO_INCREMENTAL=0 \
      CARGO_HOME="$2" CARGO_TARGET_DIR="$target" RUSTFLAGS="$flags" \
      cargo build -q --release --locked -p tunnelward
  ) >&2
  mv "$target/release/tunnelward" "$1/tunnelward"
  rm -rf "$target"
  shasum -a 256 "$1/tunnelward" | cut -d' ' -f1
}

sysroot="$(rustc --print sysroot)"
echo "reproduce: ${commit:0:12} on $(rustc -V)${remap:+, paths remapped}" >&2
a="$(build "$work/a" "$work/a-cargo")"
b="$(build "$work/second-builder/checkout" "$work/second-builder/cargo")"
echo "builder 1: $a"
echo "builder 2: $b"
if [[ $a != "$b" ]]; then
  echo "reproduce: the two builds differ" >&2
  if [[ -n ${KEEP:-} ]]; then
    mkdir -p "$KEEP"
    cp "$work/a/tunnelward" "$KEEP/builder-1"
    cp "$work/second-builder/checkout/tunnelward" "$KEEP/builder-2"
  fi
  exit 1
fi
echo "reproduce: identical"

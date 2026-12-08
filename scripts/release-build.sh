#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The release build: `cargo build --release --locked -p tunnelward`, made
# reproducible. The checkout, CARGO_HOME and the toolchain's sysroot are
# mapped to fixed names (--remap-path-prefix), so the binary carries no
# builder path; the caller's compiler wrapper and incremental setting are
# ignored, as a release builder has neither. release.yml builds with
# this, and scripts/reproduce.sh --remap checks that two builders agree.
#
#   scripts/release-build.sh [<target>]     prints the binary's path
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:-}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc --print sysroot)"
flags="--remap-path-prefix=$PWD=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc"
env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER CARGO_INCREMENTAL=0 RUSTFLAGS="$flags" \
  cargo build -q --release --locked -p tunnelward ${target:+--target "$target"} >&2
out="${CARGO_TARGET_DIR:-target}${target:+/$target}/release/tunnelward"
[[ -f $out ]] || out="$out.exe"
echo "$out"

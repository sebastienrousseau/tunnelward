#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds every cargo-fuzz target in fuzz/ for ClusterFuzzLite, each with
# its committed seed corpus (fuzz/seeds/<target>) as <target>_seed_corpus.zip,
# so a pull request's fuzzing starts from every input that once found a bug.
# The targets come from `cargo fuzz list`, which reads fuzz/Cargo.toml, the
# list `cargo xtask fuzz-targets` also serves.

cd "$SRC/tunnelward/fuzz"
cargo fuzz build -O --debug-assertions

release="target/x86_64-unknown-linux-gnu/release"
for target in $(cargo fuzz list); do
  cp "$release/$target" "$OUT/"
  if [ -d "seeds/$target" ]; then
    (cd "seeds/$target" && zip -q -r "$OUT/${target}_seed_corpus.zip" .)
  fi
done

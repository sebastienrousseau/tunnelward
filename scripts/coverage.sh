#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Line coverage of each workspace crate, held to .coverage-floor: a crate
# below its floor fails, and a crate with no floor fails too. Floors may
# only rise (~/Code/AGENTS.md section 1.6).
#
# Measured with the compiler's own instrumentation (-C instrument-coverage)
# and llvm-profdata and llvm-cov from the llvm-tools rustup component, so
# no third-party tool is involved. The workspace tests run as `cargo
# test` runs them, examples included, in target/coverage. Test code
# (tests/, and unit tests in src/ named tests.rs or *_tests.rs),
# examples, benches, xtask and the unpublished benchmark crate are not
# measured.
set -euo pipefail
cd "$(dirname "$0")/.."

host="$(rustc -vV | sed -n 's/^host: //p')"
tools="$(rustc --print sysroot)/lib/rustlib/$host/bin"
if [[ ! -x $tools/llvm-profdata ]]; then
  rustup component add llvm-tools >/dev/null 2>&1 || {
    echo "coverage: needs the llvm-tools component: rustup component add llvm-tools" >&2
    exit 1
  }
fi

out="$PWD/target/coverage"
rm -rf "$out/prof"
mkdir -p "$out/prof"
export CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C instrument-coverage"
export LLVM_PROFILE_FILE="$out/prof/%p-%m.profraw"

if ! cargo test --workspace --locked >"$out/test.log" 2>&1; then
  grep -E '^(---- |test .* FAILED|error)' "$out/test.log" >&2 || tail -20 "$out/test.log" >&2
  echo "coverage: the tests fail under instrumentation; the log is $out/test.log" >&2
  exit 1
fi

objects=()
while IFS= read -r exe; do
  objects+=(-object "$exe")
done < <(cargo test --workspace --locked --no-run --message-format=json 2>/dev/null |
  jq -r 'select(.reason == "compiler-artifact" and .executable != null) | .executable')

"$tools/llvm-profdata" merge -sparse "$out"/prof/*.profraw -o "$out/merged.profdata"
"$tools/llvm-cov" export -summary-only -instr-profile="$out/merged.profdata" \
  -ignore-filename-regex='(/\.cargo/|/rustc/|/rustlib/|/tests/|/src/(.+/)?([a-z_]+_)?tests\.rs$|/examples/|/benches/|crates/xtask/|crates/tw-bench/)' \
  "${objects[@]:1}" |
  jq -r '.data[0].files[] | "\(.filename) \(.summary.lines.count) \(.summary.lines.covered)"' |
  sed -E 's#^.*/crates/([^/]+)/[^ ]* #\1 #' |
  awk '{ n[$1] += $2; c[$1] += $3 } END { for (k in n) printf "%s %d %d %.1f\n", k, n[k], c[k], 100 * c[k] / n[k] }' |
  sort >"$out/crates.txt"

failed=0
# A floor below the one on the default branch is a lowered floor.
if main="$(git show origin/main:.coverage-floor 2>/dev/null)"; then
  while read -r crate floor; do
    now="$(awk -v c="$crate" '$1 == c { print $2 }' .coverage-floor)"
    if [[ -z $now ]] || awk -v n="$now" -v f="$floor" 'BEGIN { exit !(n < f) }'; then
      echo "coverage: the floor of $crate fell from $floor% to ${now:-none}; floors only rise" >&2
      failed=1
    fi
  done < <(grep -v '^#' <<<"$main")
fi
while read -r crate lines covered percent; do
  floor="$(awk -v c="$crate" '$1 == c { print $2 }' .coverage-floor)"
  if [[ -z $floor ]]; then
    echo "coverage: $crate ($percent%) has no floor in .coverage-floor" >&2
    failed=1
  elif awk -v p="$percent" -v f="$floor" 'BEGIN { exit !(p < f) }'; then
    echo "coverage: $crate $percent% of $lines lines, below its floor of $floor%" >&2
    failed=1
  fi
  echo "coverage: $crate $percent% ($covered of $lines lines, floor ${floor:-none})"
done <"$out/crates.txt"
total="$(awk '{ n += $2; c += $3 } END { printf "%.1f", 100 * c / n }' "$out/crates.txt")"
echo "coverage: $total% of the workspace's lines"
exit "$failed"

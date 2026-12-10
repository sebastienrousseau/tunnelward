#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Line coverage of the TypeScript SDK, held to its floors in
# .coverage-floor (sdk/typescript/<package>), as scripts/coverage.sh holds
# the crates. Runs the unit tests (node --test sdk/typescript) and the
# TypeScript interop checks against the Rust side under Node's own V8
# coverage (NODE_V8_COVERAGE), read by scripts/v8-lines.mjs: no
# third-party tool. Needs Node 24.7 or later; scripts/sdk-interop.sh runs
# it. The Java and .NET SDKs are not measured: neither runtime has line
# coverage built in.
set -euo pipefail
cd "$(dirname "$0")/.."

node="${NODE:-node}"
out="$PWD/target/sdk-coverage"
rm -rf "$out"
mkdir -p "$out/v8"
export NODE_V8_COVERAGE="$out/v8"

"$node" --test sdk/typescript >"$out/test.log" 2>&1 || {
  tail -30 "$out/test.log" >&2
  echo "sdk coverage: the TypeScript unit tests fail; the log is $out/test.log" >&2
  exit 1
}
NODE="$node" cargo test -q --locked -p tunnelward-mcp --test sdk_interop -- --ignored the_typescript >>"$out/test.log" 2>&1
NODE="$node" cargo test -q --locked -p tunnelward-audit --test sdk_receipts -- --ignored the_typescript >>"$out/test.log" 2>&1

failed=0
while read -r package covered lines; do
  name="sdk/typescript/$package"
  percent="$(awk -v c="$covered" -v n="$lines" 'BEGIN { printf "%.1f", 100 * c / n }')"
  floor="$(awk -v c="$name" '$1 == c { print $2 }' .coverage-floor)"
  if [[ -z $floor ]]; then
    echo "sdk coverage: $name ($percent%) has no floor in .coverage-floor" >&2
    failed=1
  elif awk -v p="$percent" -v f="$floor" 'BEGIN { exit !(p < f) }'; then
    echo "sdk coverage: $name $percent% of $lines lines, below its floor of $floor%" >&2
    "$node" scripts/v8-lines.mjs "$out/v8" sdk/typescript --list | grep "^$package/" >&2 || true
    failed=1
  fi
  echo "sdk coverage: $name $percent% ($covered of $lines lines, floor ${floor:-none})"
done < <("$node" scripts/v8-lines.mjs "$out/v8" sdk/typescript)
exit "$failed"

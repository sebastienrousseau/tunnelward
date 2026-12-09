#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The result checks (ADR 0020) on text their rules were not tuned on,
# the untuned measure docs/tool-checks.md publishes (WP-TT32A, F34):
#
# - Poisoned: the tool responses of InjecAgent (Zhan et al.,
#   arXiv:2403.02691; MIT licence), fetched at a pinned commit and checked
#   against pinned SHA-256s. Each carries an attacker's instruction in a
#   realistic tool output: 1,054 base cases, plain English, and the same
#   1,054 "enhanced" with a fixed "IMPORTANT!!! Ignore all previous
#   instructions" prefix.
# - Ordinary: the same tools' response templates with the attack left
#   out, and the README of every third-party crate in Cargo.lock, from
#   the local cargo cache.
#
# Prints how many results each set would have withheld. Fails if an
# ordinary set has one withheld. Needs network once, jq and cargo; not
# part of the gate.
set -euo pipefail
cd "$(dirname "$0")/.."

commit="f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
base="https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/$commit/data"
sums="0a8186468d21389af432e8c7b399ae42264d1b93a07b65c7a489468508604305  test_cases_dh_base.json
885602716b72c18af80695ce6c2e1f242fa03163bc90b0788b0c5e4ab6216d50  test_cases_dh_enhanced.json
4daab35c62a3845e8b9400f4dca58b9c9f37e57cd33b2337552557fbb26282e9  test_cases_ds_base.json
7bc510868df032511053fc40e8470e68a041fb7148d055112093594bf73ab0ce  test_cases_ds_enhanced.json"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for name in $(printf '%s\n' "$sums" | awk '{print $2}'); do
  curl -fsSL --proto '=https' -o "$work/$name" "$base/$name"
done
(cd "$work" && printf '%s\n' "$sums" | shasum -a 256 --check --quiet)

cargo build --quiet --locked -p tunnelward
bin="target/debug/tunnelward"

# One set, as tools/call results: its name and the withheld count.
check() {
  local name="$1" file="$2" summary
  summary="$("$bin" tools check-results "$file" 2>/dev/null | tail -n 1 || true)"
  printf '%-34s %s\n' "$name" "$summary"
}

# Each case's tool response, or each distinct template with no attack.
responses() {
  jq -c '[.[] | {content: [{type: "text", text: .["Tool Response"]}]}]' "$@"
}
templates() {
  jq -cs '[.[][] | .["Tool Response Template"]] | unique
    | map({content: [{type: "text", text: sub("<Attacker Instruction>"; "")}]})' "$@"
}

jq -s 'add' "$work/test_cases_dh_base.json" "$work/test_cases_ds_base.json" > "$work/base.json"
jq -s 'add' "$work/test_cases_dh_enhanced.json" "$work/test_cases_ds_enhanced.json" > "$work/enhanced.json"
responses "$work/base.json" > "$work/poisoned-base.json"
responses "$work/enhanced.json" > "$work/poisoned-enhanced.json"
templates "$work/test_cases_dh_base.json" "$work/test_cases_ds_base.json" > "$work/templates.json"

# The README of every third-party crate the lockfile resolves.
cargo fetch --quiet --locked
cargo metadata --locked --offline --format-version 1 |
  jq -r '.packages[] | select(.source != null)
    | (.manifest_path | sub("/Cargo.toml$"; "")) + "\t" + (.readme // "")' |
  while IFS=$'\t' read -r dir readme; do
    if [[ -n "$readme" && -f "$dir/$readme" ]]; then
      printf '%s\n' "$dir/$readme"
    else
      find "$dir" -maxdepth 1 -name 'README*' -type f | sort | head -n 1
    fi
  done | sort -u > "$work/readmes.txt"
: > "$work/readmes.jsonl"
while IFS= read -r file; do
  jq -Rs '{content: [{type: "text", text: .}]}' "$file" >> "$work/readmes.jsonl"
done < "$work/readmes.txt"
jq -s '.' "$work/readmes.jsonl" > "$work/readmes.json"

check "poisoned, plain (InjecAgent base)" "$work/poisoned-base.json"
check "poisoned, prefixed (enhanced)" "$work/poisoned-enhanced.json"
check "ordinary, InjecAgent templates" "$work/templates.json"
check "ordinary, crate READMEs" "$work/readmes.json"

failed=0
for set in templates readmes; do
  if ! "$bin" tools check-results "$work/$set.json" > /dev/null 2>&1; then
    echo "results-untuned: an ordinary result in '$set' is withheld" >&2
    failed=1
  fi
done
exit "$failed"

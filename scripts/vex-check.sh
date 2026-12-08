#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The OpenVEX statements (docs/security/vex/statements.json) are complete
# and valid:
# - each has a known status, and what OpenVEX 0.2.0 requires with it: a
#   justification or impact statement for not_affected, an action
#   statement for affected;
# - every advisory the CHANGELOG names (RUSTSEC, GHSA, CVE) has one;
# - every advisory deny.toml ignores has a not_affected statement, so no
#   ignore goes without a written reason;
# - the release document scripts/openvex.sh builds from them is valid.
set -euo pipefail
cd "$(dirname "$0")/.."
statements=docs/security/vex/statements.json
failed=0
fail() { echo "vex: $*" >&2; failed=1; }

while IFS= read -r problem; do
  [[ -n $problem ]] && fail "$problem"
done < <(jq -r '
  def justifications: ["component_not_present", "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist"];
  (group_by(.vulnerability)[] | select(length > 1) | "\(.[0].vulnerability) has \(length) statements"),
  (.[] | .vulnerability as $v |
    if (.vulnerability // "") == "" then "a statement names no vulnerability"
    elif ([.status] | inside(["not_affected", "affected", "fixed", "under_investigation"]) | not) then "\($v): unknown status \(.status)"
    elif .status == "not_affected" and (.justification == null and .impact_statement == null) then "\($v): not_affected needs a justification or an impact statement"
    elif .justification != null and ([.justification] | inside(justifications) | not) then "\($v): unknown justification \(.justification)"
    elif .status == "affected" and .action_statement == null then "\($v): affected needs an action statement"
    else empty end)' "$statements")

known="$(jq -r '.[].vulnerability' "$statements")"
named="$({ grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}|GHSA(-[0-9a-z]{4}){3}|CVE-[0-9]{4}-[0-9]{4,}' CHANGELOG.md || true; } | sort -u)"
for id in $named; do
  grep -qx "$id" <<< "$known" || fail "the CHANGELOG names $id, which has no statement in $statements"
done
ignored="$(sed -n '/^\[advisories\]/,/^\[/p' deny.toml | { grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}|GHSA(-[0-9a-z]{4}){3}' || true; } | sort -u)"
for id in $ignored; do
  [[ "$(jq -r --arg id "$id" '.[] | select(.vulnerability == $id) | .status' "$statements")" == not_affected ]] ||
    fail "deny.toml ignores $id with no not_affected statement in $statements"
done

version="$(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '[.packages[] | select(.name == "tunnelward")][0].version')"
bash scripts/openvex.sh "$version" | jq -e '
  ."@context" == "https://openvex.dev/ns/v0.2.0" and (.timestamp | test("Z$"))
  and all(.statements[]; (.products | length) == 2 and .vulnerability.name != null)' >/dev/null ||
  fail "scripts/openvex.sh $version does not give a valid OpenVEX 0.2.0 document"

count="$(jq length "$statements")"
[[ $failed == 0 ]] && echo "vex: $count statements, every advisory the CHANGELOG names covered, no unexplained deny.toml ignore"
exit "$failed"

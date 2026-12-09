#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# The repository's documents, offline:
#   1. the community and architecture files exist (SUPPORT.md,
#      CITATION.cff, the issue and pull request templates,
#      docs/ARCHITECTURE.md), and CITATION.cff names the workspace
#      version;
#   2. every relative link in a tracked Markdown file names a file or
#      directory that exists. Links to other sites are not fetched: that
#      needs the network, which the gate does not use;
#   3. every alert in the Helm chart's PrometheusRule names a runbook in
#      docs/runbooks/ that exists, and every runbook has an alert;
#   4. CHANGELOG.md has a section for every version from the workspace
#      version down to 0.0.1, newest first (v0.0.28 once lost 0.0.27's).
set -euo pipefail
cd "$(dirname "$0")/.."

failed=0
fail() {
  echo "docs: $*" >&2
  failed=1
}

for file in SUPPORT.md CITATION.cff docs/ARCHITECTURE.md \
  .github/pull_request_template.md .github/ISSUE_TEMPLATE/config.yml \
  .github/ISSUE_TEMPLATE/bug_report.yml .github/ISSUE_TEMPLATE/feature_request.yml; do
  [[ -f $file ]] || fail "$file is missing"
done

version="$(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '[.packages[] | select(.name == "tunnelward")][0].version')"
if [[ -f CITATION.cff ]] && ! grep -qx "version: \"$version\"" CITATION.cff; then
  fail "CITATION.cff does not name version \"$version\""
fi

patch="${version##*.}"
expected="$(for ((n = patch; n >= 1; n--)); do echo "## [0.0.$n]"; done)"
if [[ $version == 0.0.* && "$(grep '^## \[' CHANGELOG.md)" != "$expected" ]]; then
  fail "CHANGELOG.md does not have one section per version from $version down to 0.0.1, newest first"
fi

rules=deploy/helm/tunnelward/templates/prometheusrule.yaml
runbooks=0
while IFS= read -r page; do
  runbooks=$((runbooks + 1))
  [[ -f docs/runbooks/$page ]] || fail "$rules links runbook $page, which does not exist"
done < <(sed -nE 's#.*runbook_url: .*/([a-z-]+\.md)$#\1#p' "$rules" | sort -u)
for page in docs/runbooks/*.md; do
  name="$(basename "$page")"
  [[ $name == README.md ]] && continue
  grep -q "runbook_url: .*/$name\$" "$rules" || fail "$page is the runbook of no alert in $rules"
  grep -q "($name)" docs/runbooks/README.md || fail "docs/runbooks/README.md does not list $name"
done
alerts="$(grep -c '^ *- alert:' "$rules")"
urls="$(grep -c 'runbook_url:' "$rules")"
[[ $alerts == "$urls" ]] || fail "$rules has $alerts alerts but $urls runbook links"

links=0
while IFS= read -r md; do
  dir="$(dirname "$md")"
  # Inline links and images, [text](target) and ![alt](target), outside
  # code spans and fenced blocks.
  while IFS= read -r target; do
    target="${target%%#*}"
    target="${target%% *}"
    case "$target" in
      "" | http://* | https://* | mailto:*) continue ;;
    esac
    links=$((links + 1))
    if [[ $target == /* ]]; then
      path=".$target"
    else
      path="$dir/$target"
    fi
    [[ -e $path ]] || fail "$md links to $target, which does not exist"
  done < <(awk '/^[[:space:]]*```/ { fenced = !fenced; next } !fenced' "$md" |
    sed -E 's/`[^`]*`//g' |
    grep -oE '\]\([^)]+\)' |
    sed -E 's/^\]\(<?//; s/>?\)$//' || true)
done < <(git ls-files --cached --others --exclude-standard -- '*.md' ':!:target/**')

[[ $failed == 0 ]] && echo "docs: community files present; $runbooks runbooks for $alerts alerts; $links relative links resolve"
exit "$failed"

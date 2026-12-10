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
#      version down to 0.0.1, newest first (v0.0.28 once lost 0.0.27's),
#      each headed with the date of its tag where the tag is here, and
#      each with a link at the foot (they once stopped at 0.0.7);
#   5. no security or compliance document says a control is planned for
#      a release that has shipped (the threat model said "planned,
#      v0.0.37" after v0.0.37 shipped without it);
#   6. every ADR a built row of the threat model cites is cited in the
#      compliance mapping too (the mapping missed ADRs 0019 to 0022).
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
if [[ $version == 0.0.* && "$(grep '^## \[' CHANGELOG.md | sed -E 's/ - [0-9]{4}-[0-9]{2}-[0-9]{2}$//')" != "$expected" ]]; then
  fail "CHANGELOG.md does not have one section per version from $version down to 0.0.1, newest first"
fi
for ((n = patch; n >= 1; n--)); do
  v="0.0.$n"
  dated="$(git for-each-ref --format='%(creatordate:short)' "refs/tags/v$v")"
  grep -qE "^## \[${v//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md || fail "CHANGELOG.md: ## [$v] has no date"
  [[ -z $dated ]] || grep -qxF "## [$v] - $dated" CHANGELOG.md || fail "CHANGELOG.md: ## [$v] is not dated $dated, the date of tag v$v"
  grep -qE "^\[${v//./\\.}\]: https://" CHANGELOG.md || fail "CHANGELOG.md: [$v] has no link at the foot"
done

while IFS=: read -r file planned; do
  n="${planned##*.}"
  ((n <= patch)) && fail "$file says '$planned', but $version has shipped: mark it built or move it"
done < <(grep -oE 'planned(,| for)? \(?v?0\.0\.[0-9]+' docs/security/*.md docs/compliance/*.md || true)

adrs() { grep -oE 'ADRs? [0-9]{4}(, [0-9]{4})*' | grep -oE '[0-9]{4}' | sort -u; }
threats=docs/security/THREAT-MODEL.md mapping=docs/compliance/MAPPING.md
for adr in $(grep -E '^\| .*\| [^|]*[Bb]uilt[^|]*\|$' "$threats" | adrs); do
  adrs <"$mapping" | grep -qx "$adr" || fail "$threats cites ADR $adr for a built control; $mapping does not map it"
done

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

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# One version for the whole ecosystem: every crate (the unpublished ones
# too), the Helm chart and its appVersion, the operator's image, the
# citation, and every SDK manifest carry the workspace's version. The
# website repository (tunnelward.github.io) checks itself against the
# same number. A version bump that misses one fails here.
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '[.packages[] | select(.name == "tunnelward")][0].version')"
failed=0
check() { # <where> <found>
  if [[ $2 != "$version" ]]; then
    echo "version: $1 is ${2:-missing}, not $version" >&2
    failed=1
  fi
}
while IFS=$'\t' read -r name found; do
  check "crate $name" "$found"
done < <(cargo metadata --format-version 1 --no-deps --locked | jq -r '.packages[] | [.name, .version] | @tsv')
check "fuzz/Cargo.toml" "$(sed -nE 's/^version = "([^"]+)"/\1/p' fuzz/Cargo.toml | head -1)"
check "Chart.yaml version" "$(sed -nE 's/^version: *"?([^"]+)"?$/\1/p' deploy/helm/tunnelward/Chart.yaml)"
check "Chart.yaml appVersion" "$(sed -nE 's/^appVersion: *"?([^"]+)"?$/\1/p' deploy/helm/tunnelward/Chart.yaml)"
check "the operator's image" "$(sed -nE 's#.*image: ghcr.io/sebastienrousseau/tunnelward:([^ ]+)$#\1#p' deploy/operator/operator.yaml)"
check "CITATION.cff" "$(sed -nE 's/^version: *"?([^"]+)"?$/\1/p' CITATION.cff)"
check "the .NET SDK" "$(sed -nE 's#.*<Version>([^<]+)</Version>.*#\1#p' sdk/dotnet/Directory.Build.props)"
check "the Java Testcontainers module" "$(sed -nE 's#^  <version>([^<]+)</version>$#\1#p' sdk/java/testcontainers/pom.xml | head -1)"
check "the Java receipt verifier" "$(sed -nE 's#^  <version>([^<]+)</version>$#\1#p' sdk/java/receipt/pom.xml | head -1)"
check "the Java blind helper" "$(sed -nE 's#^  <version>([^<]+)</version>$#\1#p' sdk/java/blind/pom.xml | head -1)"
check "the Java Testcontainers test's image" "$(sed -nE 's#.*ghcr.io/sebastienrousseau/tunnelward:([0-9.]+).*#\1#p' sdk/java/testcontainers/src/test/java/io/github/sebastienrousseau/tunnelward/testcontainers/TunnelwardContainersTest.java)"
while IFS= read -r manifest; do
  check "$manifest" "$(jq -r '.version // empty' "$manifest")"
done < <(git ls-files 'sdk/*package.json')
[[ $failed == 0 ]] && echo "version: the ecosystem is at $version"
exit "$failed"

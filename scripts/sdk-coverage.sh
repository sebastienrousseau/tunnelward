#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Line coverage of the SDKs, held to their floors in .coverage-floor
# (sdk/<language>/<package>), as scripts/coverage.sh holds the crates.
# Each SDK runs its unit tests, where it has them, and its interop checks
# against the Rust side:
#
# - TypeScript under Node's own V8 coverage (NODE_V8_COVERAGE), read by
#   scripts/v8-lines.mjs: no third-party tool.
# - Java under the JaCoCo agent, and .NET under Microsoft's
#   dotnet-coverage, statically instrumented in the image of
#   scripts/dotnet-linux.sh (scripts/dotnet-cover.sh): neither runtime
#   has line coverage built in. Both are test-time tools only, approved
#   by name (plan decision D30), and cached under target/sdk-tools; the
#   JaCoCo jars are checked against the SHA-256 below.
#
# Usage: scripts/sdk-coverage.sh [typescript] [java] [dotnet], every
# language when none is named. Needs Node 24.7 or later for TypeScript,
# JDK 25 or later for Java, and docker for .NET; scripts/sdk-interop.sh
# checks them and runs this last. CI measures Java and .NET; its Node
# has no ML-KEM.
set -euo pipefail
cd "$(dirname "$0")/.."

node="${NODE:-node}"
java="${JAVA:-java}"
out="$PWD/target/sdk-coverage"
tools="$PWD/target/sdk-tools"
jacoco_version=0.8.16
jacoco_agent=37ae2f374ad77e85c59c6e5b46565226c3ac3cb460ac19de0bcb844ac2f43e33
jacoco_cli=1f2a806225623fbd9f53d1ee0e42a6975323de0adebe01c12fc464ed147d756a
dotnet_coverage_version=18.12.0
image=mcr.microsoft.com/dotnet/sdk:10.0-alpine3.23@sha256:3f9c03432d664163a90d20e3ed0a3784d0aa82c1b9cbd1a7dd4609fede95669e
rm -rf "$out"
mkdir -p "$out/v8" "$out/jacoco" "$out/dotnet/runs" "$tools"

fail() {
  echo "sdk coverage: $*" >&2
  exit 1
}

# Runs the rest of the line as a test step, its output to the log.
step() {
  "$@" >>"$out/test.log" 2>&1 || {
    tail -30 "$out/test.log" >&2
    fail "failed: $*; the log is $out/test.log"
  }
}

failed=0
# Holds sdk/<language>/<package> ($1) at $2 of $3 lines to its floor;
# prints the uncovered lines ($4, one file:line each) when it is under.
judge() {
  local name="$1" covered="$2" lines="$3" missed="$4" percent floor
  percent="$(awk -v c="$covered" -v n="$lines" 'BEGIN { printf "%.1f", 100 * c / n }')"
  floor="$(awk -v c="$name" '$1 == c { print $2 }' .coverage-floor)"
  if [[ -z $floor ]]; then
    echo "sdk coverage: $name ($percent%) has no floor in .coverage-floor" >&2
    failed=1
  elif awk -v p="$percent" -v f="$floor" 'BEGIN { exit !(p < f) }'; then
    echo "sdk coverage: $name $percent% of $lines lines, below its floor of $floor%" >&2
    tr ' ' '\n' <<<"$missed" >&2
    failed=1
  fi
  echo "sdk coverage: $name $percent% ($covered of $lines lines, floor ${floor:-none})"
}

typescript() {
  export NODE_V8_COVERAGE="$out/v8"
  step "$node" --test sdk/typescript
  step env NODE="$node" cargo test -q --locked -p tunnelward-mcp --test sdk_interop -- --ignored the_typescript
  step env NODE="$node" cargo test -q --locked -p tunnelward-audit --test sdk_receipts -- --ignored the_typescript
  step env NODE="$node" cargo test -q --locked -p tunnelward-mcp --test answer_vectors -- --ignored the_typescript
  unset NODE_V8_COVERAGE
  local package covered lines
  while read -r package covered lines; do
    judge "sdk/typescript/$package" "$covered" "$lines" \
      "$("$node" scripts/v8-lines.mjs "$out/v8" sdk/typescript --list | grep "^$package/" | tr '\n' ' ')"
  done < <("$node" scripts/v8-lines.mjs "$out/v8" sdk/typescript)
}

# Fetches a JaCoCo jar ($1, its Maven path under org/jacoco) to the
# cache unless it is there, and checks it against its SHA-256 ($2).
jar() {
  local file="$tools/${1##*/}"
  if [[ ! -f $file ]]; then
    curl -fsSo "$file.part" "https://repo1.maven.org/maven2/org/jacoco/$1" || fail "cannot fetch JaCoCo's $1"
    mv "$file.part" "$file"
  fi
  [[ "$(shasum -a 256 "$file" | cut -d' ' -f1)" == "$2" ]] || fail "$file is not the JaCoCo $jacoco_version jar pinned here"
  echo "$file"
}

# Prints `<package> <covered> <lines> <missed file:line ...>` for each
# package of a JaCoCo XML report.
jacoco_lines() {
  sed 's/></>\n</g' "$1" | awk '
    /<package / { match($0, /name="[^"]*"/); p = substr($0, RSTART + 6, RLENGTH - 7); sub(/.*\//, "", p) }
    /<sourcefile / { match($0, /name="[^"]*"/); f = substr($0, RSTART + 6, RLENGTH - 7) }
    /<line / {
      match($0, /nr="[0-9]+"/); nr = substr($0, RSTART + 4, RLENGTH - 5)
      match($0, /ci="[0-9]+"/); ci = substr($0, RSTART + 4, RLENGTH - 5)
      n[p]++; if (ci > 0) c[p]++; else m[p] = m[p] " " f ":" nr
    }
    END { for (k in n) print k, c[k] + 0, n[k], m[k] }'
}

java_sdk() {
  local agent cli wrapper="$out/jacoco/java" classes="$out/jacoco/classes"
  agent="$(jar "org.jacoco.agent/$jacoco_version/org.jacoco.agent-$jacoco_version-runtime.jar" "$jacoco_agent")"
  cli="$(jar "org.jacoco.cli/$jacoco_version/org.jacoco.cli-$jacoco_version-nodeps.jar" "$jacoco_cli")"
  # Only the SDK's classes: the source launcher compiles with javac,
  # whose classes would be counted too.
  printf '#!/usr/bin/env bash\nexec %q -javaagent:%q=destfile=%q,append=true,includes=io.github.sebastienrousseau.tunnelward.*,classdumpdir=%q "$@"\n' \
    "$java" "$agent" "$out/jacoco/jacoco.exec" "$out/jacoco/dump" >"$wrapper"
  chmod +x "$wrapper"
  step env JAVA="$wrapper" cargo test -q --locked -p tunnelward-mcp --test sdk_interop -- --ignored the_java
  step env JAVA="$wrapper" cargo test -q --locked -p tunnelward-audit --test sdk_receipts -- --ignored the_java
  step env JAVA="$wrapper" cargo test -q --locked -p tunnelward-mcp --test answer_vectors -- --ignored the_java
  # The SDK's classes, not the Interop drivers, which are test code. The
  # path is anchored at the dump: a checkout's own path may hold
  # /tunnelward/ (CI's does).
  mkdir -p "$classes"
  find "$out/jacoco/dump/io/github/sebastienrousseau/tunnelward" -name '*.class' ! -name 'Interop.*' -exec cp {} "$classes/" \;
  step "$java" -jar "$cli" report "$out/jacoco/jacoco.exec" --classfiles "$classes" \
    --sourcefiles sdk/java/blind/src/main/java --sourcefiles sdk/java/receipt/src/main/java \
    --xml "$out/jacoco/report.xml"
  local package covered lines missed
  while read -r package covered lines missed; do
    judge "sdk/java/$package" "$covered" "$lines" "$missed"
  done < <(jacoco_lines "$out/jacoco/report.xml")
}

# Prints `<file, lower case> <covered> <lines> <missed file:line ...>`
# for each source file of a Cobertura report, a line counted once.
cobertura_lines() {
  awk '
    /<class / { match($0, /filename="[^"]*"/); f = substr($0, RSTART + 10, RLENGTH - 11); sub(/.*\//, "", f) }
    /<line / {
      match($0, /number="[0-9]+"/); nr = substr($0, RSTART + 8, RLENGTH - 9)
      match($0, /hits="[0-9]+"/); h = substr($0, RSTART + 6, RLENGTH - 7)
      k = f SUBSEP nr; if (!(k in hits) || h > hits[k]) hits[k] = h
    }
    END {
      for (k in hits) { split(k, a, SUBSEP); n[a[1]]++; if (hits[k] > 0) c[a[1]]++; else m[a[1]] = m[a[1]] " " a[1] ":" a[2] }
      for (f in n) { p = tolower(f); sub(/\.cs$/, "", p); print p, c[f] + 0, n[f], m[f] }
    }' "$1"
}

dotnet_sdk() {
  docker info >/dev/null 2>&1 || fail "the .NET SDK is measured in docker (scripts/dotnet-cover.sh), which is not running"
  mkdir -p "$tools/dotnet"
  step docker run --rm -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
    -v "$PWD/sdk/dotnet:/src:ro" -v "$tools/dotnet:/tools" -v "$out/dotnet:/cov" "$image" sh -c "
      set -e
      # A restored target/ cache can hold the store without its shim or
      # its assets file, and install then refuses it: start over.
      if ! /tools/dotnet-coverage --version >/dev/null 2>&1; then
        rm -rf /tools/.store /tools/dotnet-coverage
        dotnet tool install dotnet-coverage --version $dotnet_coverage_version --tool-path /tools
      fi
      mkdir /w && cp /src/Directory.Build.props /w/ && cp -r /src/Interop /src/Tunnelward /w/
      dotnet build -c Release /w/Interop/Interop.csproj -o /cov/out
      cd /cov/out && /tools/dotnet-coverage instrument Tunnelward.dll"
  export TW_DOTNET_COVER="$out/dotnet" TW_DOTNET_TOOLS="$tools/dotnet"
  local cover="$PWD/scripts/dotnet-cover.sh"
  step env DOTNET="$cover" cargo test -q --locked -p tunnelward-mcp --test sdk_interop -- --ignored the_dotnet
  step env DOTNET="$cover" cargo test -q --locked -p tunnelward-audit --test sdk_receipts -- --ignored the_dotnet
  step env DOTNET="$cover" cargo test -q --locked -p tunnelward-mcp --test answer_vectors -- --ignored the_dotnet
  step env DOTNET="$cover" cargo test -q --locked -p tunnelward-audit --test sdk_ed25519 -- --ignored
  step env DOTNET="$cover" cargo test -q --locked -p tunnelward-crypto --test sdk_x25519 -- --ignored
  step docker run --rm -v "$tools/dotnet:/tools:ro" -v "$out/dotnet:/cov" "$image" \
    sh -c '/tools/dotnet-coverage merge -f cobertura -o /cov/merged.xml /cov/runs/*.xml'
  local package covered lines missed
  while read -r package covered lines missed; do
    judge "sdk/dotnet/$package" "$covered" "$lines" "$missed"
  done < <(cobertura_lines "$out/dotnet/merged.xml")
}

(($#)) || set -- typescript java dotnet
for language in "$@"; do
  case "$language" in
    typescript) typescript ;;
    java) java_sdk ;;
    dotnet) dotnet_sdk ;;
    *) fail "unknown language $language: typescript, java or dotnet" ;;
  esac
done
exit "$failed"

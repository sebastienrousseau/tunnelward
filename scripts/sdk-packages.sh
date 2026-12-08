#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Builds what the registries receive for the SDKs, into target/sdk-packages,
# and checks it:
#
#   Tunnelward.<v>.nupkg, .snupkg   for NuGet (dotnet pack in the pinned
#                                   .NET SDK image)
#   central-bundle-<v>.zip          for Maven Central's Publisher Portal:
#                                   tunnelward-receipt, tunnelward-blind and
#                                   tunnelward-testcontainers, each a jar,
#                                   sources, javadoc and pom,
#                                   with .md5 and .sha1, and .asc when
#                                   TW_GPG_KEY names a key to sign with
#
# The Java jars are built with the JDK alone (javac, jar, javadoc): the
# SDKs depend on nothing, so no Maven plugin is needed. The Testcontainers
# module does depend on Testcontainers and Bouncy Castle: Maven resolves
# them (`mvn compile`, as CI's java job already runs it) and its compiler
# plugin's debug line gives the classpath javac and javadoc use here.
# Interop.java, the harness the Rust interop tests run, is left out.
# Nothing is published: the release workflow does that.
# Needs Docker, JDK 25, Maven, openssl and zip.
set -euo pipefail
cd "$(dirname "$0")/.."

DOTNET_SDK='mcr.microsoft.com/dotnet/sdk:10.0-alpine3.23@sha256:3f9c03432d664163a90d20e3ed0a3784d0aa82c1b9cbd1a7dd4609fede95669e'
GROUP=io/github/sebastienrousseau

fail() {
  echo "sdk-packages: $*" >&2
  exit 1
}

version="$(sed -nE 's#^    <Version>([^<]+)</Version>$#\1#p' sdk/dotnet/Directory.Build.props)"
out="$PWD/target/sdk-packages"
rm -rf "$out"
mkdir -p "$out"
# Reproducible jars: every entry dated at the last commit.
date="$(git log -1 --format=%cI)"

# --- NuGet ----------------------------------------------------------------
docker run --rm -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  -v "$PWD/sdk/dotnet:/src:ro" -v "$out:/out" "$DOTNET_SDK" sh -euc '
    cp -r /src /w && rm -rf /w/*/bin /w/*/obj
    dotnet pack /w/Tunnelward/Tunnelward.csproj -c Release -o /out -p:ArtifactsPath=/tmp/a >/dev/null' ||
  fail "dotnet pack failed"
nupkg="$out/Tunnelward.$version.nupkg"
[[ -f "$nupkg" && -f "$out/Tunnelward.$version.snupkg" ]] || fail "no Tunnelward.$version.nupkg and .snupkg"
nuspec="$(unzip -p "$nupkg" Tunnelward.nuspec)"
for want in "<id>Tunnelward</id>" "<version>$version</version>" \
  '<license type="expression">MIT OR Apache-2.0</license>' "<readme>README.md</readme>" \
  '<repository type="git" url="https://github.com/sebastienrousseau/tunnelward"' \
  '<group targetFramework="net10.0" />'; do
  grep -qF "$want" <<<"$nuspec" || fail "the nuspec lacks $want"
done
unzip -l "$nupkg" | grep -q ' lib/net10.0/Tunnelward.dll$' || fail "the nupkg has no lib/net10.0/Tunnelward.dll"
unzip -l "$nupkg" | grep -q ' README.md$' || fail "the nupkg has no README.md"
echo "sdk-packages: Tunnelward.$version.nupkg, no dependencies, readme and symbols"

# --- Maven Central --------------------------------------------------------
# classpath <sdk dir>: the compile classpath Maven resolves for a module.
classpath() {
  (cd "$1" && mvn -B -X -DskipTests clean compile 2>/dev/null) |
    sed -nE 's/^\[DEBUG\] -d [^ ]+ -classpath ([^ ]+) .*/\1/p' | head -1
}

# java_artifact <sdk dir> <artifactId> <release> [classpath]: jar,
# sources, javadoc and pom.
java_artifact() {
  local dir="sdk/java/$1" id="$2" release="$3" cp="${4:-}" work="$out/build/$2"
  local -a libs=()
  [[ -n "$cp" ]] && libs=(--class-path "$cp")
  local dest="$out/bundle/$GROUP/$id/$version" base="$id-$version"
  [[ "$(sed -nE 's#^  <version>([^<]+)</version>$#\1#p' "$dir/pom.xml" | head -1)" == "$version" ]] ||
    fail "$dir/pom.xml is not at $version"
  for element in name description url licenses developers scm; do
    grep -q "<$element>" "$dir/pom.xml" || fail "$dir/pom.xml has no <$element>, which Central requires"
  done
  mkdir -p "$work/src" "$work/classes" "$work/doc" "$dest"
  (cd "$dir/src/main/java" && find . -name '*.java' ! -name Interop.java | cpio -pdm --quiet "$work/src")
  find "$work/src" -name '*.java' >"$work/sources"
  javac --release "$release" -Werror -Xlint:all "${libs[@]}" -d "$work/classes" @"$work/sources"
  javadoc --release "$release" -quiet -Xdoclint:all,-missing "${libs[@]}" -d "$work/doc" @"$work/sources" >/dev/null
  jar --create --date="$date" --file "$dest/$base.jar" -C "$work/classes" .
  jar --create --date="$date" --file "$dest/$base-sources.jar" -C "$work/src" .
  jar --create --date="$date" --file "$dest/$base-javadoc.jar" -C "$work/doc" .
  cp "$dir/pom.xml" "$dest/$base.pom"
  jar --list --file "$dest/$base.jar" | grep -q 'Interop' && fail "$base.jar holds the interop harness"
  for file in "$dest"/*; do
    openssl dgst -md5 -r "$file" | cut -d' ' -f1 >"$file.md5"
    openssl dgst -sha1 -r "$file" | cut -d' ' -f1 >"$file.sha1"
    if [[ -n "${TW_GPG_KEY:-}" ]]; then
      gpg --batch --yes --armor --detach-sign --local-user "$TW_GPG_KEY" --output "$file.asc" "$file"
    fi
  done
  echo "sdk-packages: $base: jar, sources, javadoc and pom"
}
java_artifact receipt tunnelward-receipt 25
java_artifact blind tunnelward-blind 25
tc_classpath="$(classpath sdk/java/testcontainers)"
grep -q 'testcontainers-[0-9.]*\.jar' <<<"$tc_classpath" || fail "Maven gave no classpath for the Testcontainers module"
java_artifact testcontainers tunnelward-testcontainers 17 "$tc_classpath"
tc_pom="$out/bundle/$GROUP/tunnelward-testcontainers/$version/tunnelward-testcontainers-$version.pom"
for want in '<artifactId>testcontainers</artifactId>' '<artifactId>bcpkix-jdk18on</artifactId>'; do
  grep -qF "$want" "$tc_pom" || fail "the Testcontainers pom does not declare $want"
done
(cd "$out/bundle" && zip -qrX "$out/central-bundle-$version.zip" .)
if [[ -z "${TW_GPG_KEY:-}" ]]; then
  echo "sdk-packages: central-bundle-$version.zip is unsigned (no TW_GPG_KEY): Central refuses it until signed"
else
  echo "sdk-packages: central-bundle-$version.zip, signed by $TW_GPG_KEY"
fi

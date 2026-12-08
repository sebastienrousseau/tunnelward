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
#                                   tunnelward-receipt and tunnelward-blind,
#                                   each a jar, sources, javadoc and pom,
#                                   with .md5 and .sha1, and .asc when
#                                   TW_GPG_KEY names a key to sign with
#
# The Java jars are built with the JDK alone (javac, jar, javadoc): the
# SDKs depend on nothing, so no Maven plugin is needed. Interop.java,
# the harness the Rust interop tests run, is left out. Nothing is
# published: docs/PACKAGING.md says how the maintainer does that.
# Needs Docker, JDK 25, openssl and zip.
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
# java_artifact <sdk dir> <artifactId>: jar, sources, javadoc and pom.
java_artifact() {
  local dir="sdk/java/$1" id="$2" work="$out/build/$2"
  local dest="$out/bundle/$GROUP/$id/$version" base="$id-$version"
  [[ "$(sed -nE 's#^  <version>([^<]+)</version>$#\1#p' "$dir/pom.xml" | head -1)" == "$version" ]] ||
    fail "$dir/pom.xml is not at $version"
  for element in name description url licenses developers scm; do
    grep -q "<$element>" "$dir/pom.xml" || fail "$dir/pom.xml has no <$element>, which Central requires"
  done
  mkdir -p "$work/src" "$work/classes" "$work/doc" "$dest"
  (cd "$dir/src/main/java" && find . -name '*.java' ! -name Interop.java | cpio -pdm --quiet "$work/src")
  find "$work/src" -name '*.java' >"$work/sources"
  javac --release 25 -Werror -Xlint:all -d "$work/classes" @"$work/sources"
  javadoc --release 25 -quiet -Xdoclint:all,-missing -d "$work/doc" @"$work/sources" >/dev/null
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
java_artifact receipt tunnelward-receipt
java_artifact blind tunnelward-blind
(cd "$out/bundle" && zip -qrX "$out/central-bundle-$version.zip" .)
if [[ -z "${TW_GPG_KEY:-}" ]]; then
  echo "sdk-packages: central-bundle-$version.zip is unsigned (no TW_GPG_KEY): Central refuses it until signed"
else
  echo "sdk-packages: central-bundle-$version.zip, signed by $TW_GPG_KEY"
fi

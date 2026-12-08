#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Renders the AUR package (PKGBUILD, .SRCINFO) and the winget manifests
# for VERSION from the release archives in DIST, into OUT:
#
#   OUT/aur/PKGBUILD, OUT/aur/.SRCINFO
#   OUT/winget/SebastienRousseau.Tunnelward{,.installer,.locale.en-US}.yaml
#
# Each goes to its registry by hand, by the maintainer (docs/PACKAGING.md).
#
# Usage: scripts/render-packages.sh VERSION DIST OUT
set -euo pipefail
version="$1"
dist="$2"
out="$3"
pkg="$(dirname "$0")/../pkg"

sha() { # target extension
  local file="$dist/tunnelward-$version-$1.$2"
  [[ -f "$file" ]] || { echo "render-packages: missing $file" >&2; exit 1; }
  openssl dgst -sha256 -r "$file" | cut -d' ' -f1
}

# One assignment each: set -e ignores a failure in a substitution that
# is only an argument.
linux_x86="$(sha x86_64-unknown-linux-musl tar.gz)"
linux_arm="$(sha aarch64-unknown-linux-musl tar.gz)"
windows="$(sha x86_64-pc-windows-msvc zip)"
windows_upper="$(tr '[:lower:]' '[:upper:]' <<<"$windows")"
date="$(date -u -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%F 2>/dev/null ||
  date -u -r "${SOURCE_DATE_EPOCH:-$(date +%s)}" +%F)"

render() { # template destination
  sed -e "s/@VERSION@/$version/g" -e "s/@DATE@/$date/" \
    -e "s/@SHA_X86_64_UNKNOWN_LINUX_MUSL@/$linux_x86/" \
    -e "s/@SHA_AARCH64_UNKNOWN_LINUX_MUSL@/$linux_arm/" \
    -e "s/@SHA_X86_64_PC_WINDOWS_MSVC_UPPER@/$windows_upper/" "$1" >"$2"
  if grep -q '@[A-Z0-9_]*@' "$2"; then
    echo "render-packages: a placeholder is left in $2" >&2
    exit 1
  fi
}

mkdir -p "$out/aur" "$out/winget"
render "$pkg/aur/PKGBUILD.in" "$out/aur/PKGBUILD"
render "$pkg/aur/SRCINFO.in" "$out/aur/.SRCINFO"
id=SebastienRousseau.Tunnelward
render "$pkg/winget/manifest.yaml.in" "$out/winget/$id.yaml"
render "$pkg/winget/installer.yaml.in" "$out/winget/$id.installer.yaml"
render "$pkg/winget/locale.yaml.in" "$out/winget/$id.locale.en-US.yaml"
echo "render-packages: $version into $out"

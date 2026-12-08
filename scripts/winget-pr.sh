#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Proposes a release's winget manifests to microsoft/winget-pkgs, from
# the maintainer's fork, for the maintainer to run after each release:
#
#   scripts/winget-pr.sh 0.0.32
#   TW_DRY=1 scripts/winget-pr.sh 0.0.32   # every check, nothing written
#
# The manifests are the release's own (tunnelward-<v>-winget.zip),
# checked against its SHA256SUMS and against the Windows zip they name.
# winget-pkgs is too large to clone for three files, so the branch is
# made through the GitHub API: the fork is synced with upstream, a
# branch is cut from upstream's head, and each manifest is committed to
# it. Sending the pull request is the maintainer's act: Microsoft's bots
# then validate the manifests and may ask for their CLA.
# Needs gh (signed in as the maintainer), curl, openssl, unzip and jq.
set -euo pipefail

version="${1:?usage: scripts/winget-pr.sh VERSION}"
upstream=microsoft/winget-pkgs
id=SebastienRousseau.Tunnelward
path="manifests/s/SebastienRousseau/Tunnelward/$version"
branch="tunnelward-$version"
dry="${TW_DRY:-0}"

fail() {
  echo "winget-pr: $*" >&2
  exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
gh release download "v$version" -R sebastienrousseau/tunnelward -D "$work" \
  -p "tunnelward-$version-winget.zip" -p "tunnelward-$version-x86_64-pc-windows-msvc.zip" -p SHA256SUMS
(cd "$work" && grep -E " (tunnelward-$version-winget\.zip|tunnelward-$version-x86_64-pc-windows-msvc\.zip)$" SHA256SUMS |
  sha256sum --check --quiet 2>/dev/null ||
  grep -E " (tunnelward-$version-winget\.zip|tunnelward-$version-x86_64-pc-windows-msvc\.zip)$" SHA256SUMS |
  shasum -a 256 --check --quiet) || fail "the release files do not match SHA256SUMS"
unzip -q "$work/tunnelward-$version-winget.zip" -d "$work/manifests"
files=("$id.yaml" "$id.installer.yaml" "$id.locale.en-US.yaml")
for f in "${files[@]}"; do
  grep -qx "PackageVersion: $version" "$work/manifests/$f" || fail "$f is not for $version"
done
want="$(openssl dgst -sha256 -r "$work/tunnelward-$version-x86_64-pc-windows-msvc.zip" | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')"
grep -qx "    InstallerSha256: $want" "$work/manifests/$id.installer.yaml" ||
  fail "the installer manifest does not name the release's Windows zip"

me="$(gh api user --jq .login)"
fork="$me/winget-pkgs"
if ! gh api "repos/$fork" --jq .fork >/dev/null 2>&1; then
  [[ "$dry" == 1 ]] && fail "no fork $fork yet (the real run makes it)"
  gh repo fork "$upstream" --clone=false
fi
if gh api "repos/$upstream/contents/$path?ref=master" >/dev/null 2>&1; then
  echo "winget-pr: $upstream already has $id $version"
  exit 0
fi
base="$(gh api "repos/$upstream/git/ref/heads/master" --jq .object.sha)"
echo "winget-pr: $id $version, checked; branch $fork:$branch from $upstream@${base:0:7}"
if [[ "$dry" == 1 ]]; then
  echo "winget-pr: TW_DRY=1, nothing written"
  exit 0
fi

gh repo sync "$fork" --source "$upstream" --branch master
gh api -X POST "repos/$fork/git/refs" -f ref="refs/heads/$branch" -f sha="$base" >/dev/null
for f in "${files[@]}"; do
  gh api -X PUT "repos/$fork/contents/$path/$f" -f branch="$branch" \
    -f message="New version: $id version $version" \
    -f content="$(base64 <"$work/manifests/$f" | tr -d '\n')" >/dev/null
done
gh pr create -R "$upstream" --base master --head "$me:$branch" \
  --title "New version: $id version $version" \
  --body "Tunnelward $version, from https://github.com/sebastienrousseau/tunnelward/releases/tag/v$version. The manifests are the release's own; the installer checksum matches its SHA256SUMS."

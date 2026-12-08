#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Every release tag present (v0.0.N) must carry a good SSH signature by a
# key in docs/security/allowed_signers, so the file users check tags with
# covers every release. Without tags (CI's shallow checkout) there is
# nothing to check; release-preflight runs it with the new tag.
set -euo pipefail
cd "$(dirname "$0")/.."
signers=docs/security/allowed_signers
[[ -n "$(grep -v '^#' "$signers" 2>/dev/null)" ]] ||
  { echo "signers: $signers has no keys" >&2; exit 1; }
checked=0
failed=0
while IFS= read -r tag; do
  if git -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$tag" >/dev/null 2>&1; then
    checked=$((checked + 1))
  else
    echo "signers: $tag is not signed by a key in $signers" >&2
    failed=1
  fi
done < <(git tag -l 'v[0-9]*.[0-9]*.[0-9]*')
[[ $failed == 0 ]] && echo "signers: $checked release tags verify against $signers"
exit "$failed"

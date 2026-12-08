#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Stages `make install` with DESTDIR and PREFIX=/usr, as a packager would,
# and checks the tree: the binary runs from it, the manual page and each
# completion script are there and not empty, and `make uninstall` leaves
# nothing behind. Uses the debug build so the gate does not build twice.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
  echo "install-smoke: $*" >&2
  exit 1
}

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cargo build -q --locked -p tunnelward
bin=target/debug/tunnelward
make -s install DESTDIR="$stage" PREFIX=/usr BIN="$bin" >/dev/null

for file in usr/bin/tunnelward usr/share/man/man1/tunnelward.1 \
  usr/share/bash-completion/completions/tunnelward \
  usr/share/zsh/site-functions/_tunnelward \
  usr/share/fish/vendor_completions.d/tunnelward.fish \
  usr/share/doc/tunnelward/README.md usr/share/doc/tunnelward/LICENSE-GPL; do
  [[ -s $stage/$file ]] || fail "$file is missing or empty"
done
[[ -x $stage/usr/bin/tunnelward ]] || fail "the binary is not executable"

version="$("$stage/usr/bin/tunnelward" --version)"
[[ $version == "tunnelward $(cargo metadata --format-version 1 --no-deps --locked |
  jq -r '[.packages[] | select(.name == "tunnelward")][0].version')" ]] ||
  fail "the staged binary says '$version'"
grep -q '^\.TH TUNNELWARD 1 ' "$stage/usr/share/man/man1/tunnelward.1" ||
  fail "the manual page has no .TH line"
grep -q 'complete -o default -F _tunnelward tunnelward' \
  "$stage/usr/share/bash-completion/completions/tunnelward" ||
  fail "the bash script does not register"
bash -n "$stage/usr/share/bash-completion/completions/tunnelward" ||
  fail "the bash script does not parse"

make -s uninstall DESTDIR="$stage" PREFIX=/usr BIN="$bin" >/dev/null
left="$(find "$stage" -type f)"
[[ -z $left ]] || fail "uninstall left: $left"
echo "install-smoke: staged tree is correct and uninstalls clean"

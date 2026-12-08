#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Prints the OpenVEX 0.2.0 document for release <version>: each statement
# in docs/security/vex/statements.json, applied to that release's crate
# and container image. The timestamp is the commit's, so the same commit
# always gives the same document. Published as the release asset
# tunnelward-<version>.openvex.json; scripts/vex-check.sh validates it.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:?usage: scripts/openvex.sh <version>}"
repo=https://github.com/sebastienrousseau/tunnelward
time="$(TZ=UTC0 git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)"
jq --arg v "$version" --arg time "$time" --arg repo "$repo" '{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "\($repo)/releases/download/v\($v)/tunnelward-\($v).openvex.json",
  "author": "Sebastien Rousseau",
  "role": "Maintainer",
  "timestamp": $time,
  "version": 1,
  "tooling": "scripts/openvex.sh",
  "statements": [.[] | {
    "vulnerability": {"name": .vulnerability},
    "products": [
      {"@id": "pkg:cargo/tunnelward@\($v)"},
      {"@id": "pkg:oci/tunnelward?repository_url=ghcr.io/sebastienrousseau/tunnelward&tag=\($v)"}
    ],
    "status": .status
  } + (with_entries(select(.key == "justification" or .key == "impact_statement" or .key == "action_statement" or .key == "status_notes")))
    + (if .note then {"status_notes": .note} else {} end)]
}' docs/security/vex/statements.json

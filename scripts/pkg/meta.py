# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
"""What every package says about Tunnelward, and the staged tree it holds."""

import os

SUMMARY = "Serve AI agents from behind a firewall with no inbound port"
DESCRIPTION = (
    "Tunnelward lets an MCP server or internal tool behind a firewall dial\n"
    "out to a gateway, prove what it is, and serve AI agents through that\n"
    "gateway, with hybrid post-quantum TLS on every hop and an audit log\n"
    "anyone can verify offline."
)
HOMEPAGE = "https://github.com/sebastienrousseau/tunnelward"
MAINTAINER = "Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>"
LICENSE = "GPL-3.0-only"


def epoch():
    """SOURCE_DATE_EPOCH, for reproducible timestamps; 0 when unset."""
    return int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def staged(stage):
    """The stage's entries, sorted: (path below the stage, mode, bytes),
    bytes None for a directory. Only directories and regular files: a
    link or anything else in the stage is refused."""
    entries = []
    for root, dirs, names in os.walk(stage):
        dirs.sort()
        rel = os.path.relpath(root, stage)
        if rel != ".":
            entries.append((rel, 0o755, None))
        for name in sorted(names):
            path = os.path.join(root, name)
            if not os.path.isfile(path) or os.path.islink(path):
                raise SystemExit(f"package: {path} is not a regular file")
            mode = 0o755 if os.access(path, os.X_OK) else 0o644
            with open(path, "rb") as f:
                entries.append((os.path.join(rel, name), mode, f.read()))
    return entries

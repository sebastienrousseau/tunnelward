#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
"""Writes a Debian package of a staged install, with the standard library.

    scripts/pkg/deb.py STAGE VERSION ARCH OUT

STAGE is `make install DESTDIR=STAGE PREFIX=/usr`; ARCH is Debian's
(amd64, arm64). A .deb is an ar archive of `debian-binary`,
`control.tar.gz` and `data.tar.gz` (deb(5)). Every timestamp is
SOURCE_DATE_EPOCH (0 when unset) and every file belongs to root, so the
same stage makes the same bytes.
"""

import gzip
import hashlib
import io
import os
import sys
import tarfile

sys.dont_write_bytecode = True  # no __pycache__ beside meta.py in the tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from meta import DESCRIPTION, HOMEPAGE, MAINTAINER, SUMMARY, epoch, staged  # noqa: E402


def tar_gz(members, mtime):
    """A gzipped tar of (name, mode, bytes or None for a directory)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, mode, data in members:
            info = tarfile.TarInfo(name)
            info.mode, info.mtime, info.uname, info.gname = mode, mtime, "root", "root"
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=mtime)


def control(version, arch, files):
    size_kib = sum(len(data) for _, _, data in files if data is not None) // 1024 + 1
    fields = [
        ("Package", "tunnelward"),
        ("Version", version),
        ("Architecture", arch),
        ("Maintainer", MAINTAINER),
        ("Installed-Size", str(size_kib)),
        ("Section", "net"),
        ("Priority", "optional"),
        ("Homepage", HOMEPAGE),
        ("Description", SUMMARY + "\n " + DESCRIPTION.replace("\n", "\n ")),
    ]
    return "".join(f"{k}: {v}\n" for k, v in fields).encode()


def ar_member(name, data, mtime):
    head = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n"
    return head.encode() + data + (b"\n" if len(data) % 2 else b"")


def main():
    stage, version, arch, out = sys.argv[1:5]
    mtime = epoch()
    files = staged(stage)
    data = [("./" + name, mode, body) for name, mode, body in files]
    sums = "".join(
        f"{hashlib.md5(body).hexdigest()}  {name}\n"
        for name, _, body in files if body is not None
    ).encode()
    control_tar = tar_gz(
        [("./", 0o755, None), ("./control", 0o644, control(version, arch, files)),
         ("./md5sums", 0o644, sums)], mtime)
    with open(out, "wb") as deb:
        deb.write(b"!<arch>\n")
        deb.write(ar_member("debian-binary", b"2.0\n", mtime))
        deb.write(ar_member("control.tar.gz", control_tar, mtime))
        deb.write(ar_member("data.tar.gz", tar_gz(data, mtime), mtime))


if __name__ == "__main__":
    main()

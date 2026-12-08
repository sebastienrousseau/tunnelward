#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
"""Writes an RPM (format 4) of a staged install, with the standard library.

    scripts/pkg/rpm.py STAGE VERSION ARCH OUT

STAGE is `make install DESTDIR=STAGE PREFIX=/usr`; ARCH is RPM's
(x86_64, aarch64). The file is a lead, a signature header holding the
size and digests of what follows, the main header describing the
package and its files, and a gzipped cpio (newc) payload. Timestamps
are SOURCE_DATE_EPOCH, so the same stage makes the same bytes.

With TW_GPG_KEY set to a key gpg can sign with, the signature header
also carries an OpenPGP signature of the main header, as `rpmsign`
writes it: tag 268 for an RSA key, 267 for EdDSA and ECDSA. That
header holds the payload's SHA-256, so the signature covers every file,
and `rpm -i` accepts the package once the public key is imported.
Without it the package is unsigned, and `rpm -K` checks only digests.
"""

import gzip
import hashlib
import os
import struct
import subprocess
import sys

sys.dont_write_bytecode = True  # no __pycache__ beside meta.py in the tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from meta import DESCRIPTION, HOMEPAGE, LICENSE, SUMMARY, epoch, staged  # noqa: E402

INT16, INT32, STRING, BIN, STRING_ARRAY, I18N = 3, 4, 6, 7, 8, 9
ALIGN = {INT16: 2, INT32: 4}
ARCHNUM = {"x86_64": 1, "aarch64": 19}
RPMLIB = 0x1000000 | 0x2 | 0x8  # rpmlib(...) <= version
EQUAL = 0x8


def encode(kind, value):
    """An entry's bytes and count."""
    if kind == INT16:
        return struct.pack(f">{len(value)}H", *value), len(value)
    if kind == INT32:
        return struct.pack(f">{len(value)}i", *value), len(value)
    if kind == BIN:
        return value, len(value)
    if kind in (STRING, I18N) and isinstance(value, str):
        return value.encode() + b"\0", 1
    return b"".join(v.encode() + b"\0" for v in value), len(value)


def header(entries, region):
    """A header structure: entries sorted by tag, behind a region tag
    whose trailer closes the data store, as rpm writes them."""
    index, store = [], b""
    for tag, kind, value in sorted(entries):
        data, count = encode(kind, value)
        store += b"\0" * (-len(store) % ALIGN.get(kind, 1))
        index.append(struct.pack(">iiii", tag, kind, len(store), count))
        store += data
    count = len(index) + 1
    trailer = struct.pack(">iiii", region, BIN, -16 * count, 16)
    index.insert(0, struct.pack(">iiii", region, BIN, len(store), 16))
    store += trailer
    intro = b"\x8e\xad\xe8\x01" + b"\0" * 4 + struct.pack(">ii", count, len(store))
    return intro + b"".join(index) + store


def cpio(files, mtime):
    """The payload: a cpio newc archive with ./-prefixed names."""
    out = b""
    for ino, (name, mode, data) in enumerate(files + [("TRAILER!!!", 0, b"")], 1):
        path = name if name == "TRAILER!!!" else "./" + name
        kind = 0o040000 if data is None else 0o100000
        body = data or b""
        fields = (ino, kind | mode if mode else 0, 0, 0, 1, mtime if mode else 0,
                  len(body), 0, 0, 0, 0, len(path) + 1, 0)
        head = b"070701" + b"".join(b"%08X" % f for f in fields) + path.encode() + b"\0"
        out += head + b"\0" * (-len(head) % 4) + body + b"\0" * (-len(body) % 4)
    return out


def owned(files):
    """What the package owns: its files, and only its own directories
    (never /usr or /usr/bin, which belong to the system)."""
    return [f for f in files if f[2] is not None or "tunnelward" in os.path.basename(f[0])]


def file_tags(files, mtime):
    paths = ["/" + name for name, _, _ in files]
    dirs = sorted({os.path.dirname(p) + "/" for p in paths})
    regular = [data is not None for _, _, data in files]
    docs = [p.startswith("/usr/share/doc/") or p.startswith("/usr/share/man/") for p in paths]
    return [
        (1028, INT32, [len(d or b"") for _, _, d in files]),
        (1030, INT16, [(0o100000 if r else 0o040000) | m for (_, m, _), r in zip(files, regular)]),
        (1033, INT16, [0] * len(files)),
        (1034, INT32, [mtime] * len(files)),
        (1035, STRING_ARRAY, [hashlib.sha256(d).hexdigest() if d is not None else "" for _, _, d in files]),
        (1036, STRING_ARRAY, [""] * len(files)),
        (1037, INT32, [2 if d and r else 0 for d, r in zip(docs, regular)]),
        (1039, STRING_ARRAY, ["root"] * len(files)),
        (1040, STRING_ARRAY, ["root"] * len(files)),
        (1045, INT32, [-1] * len(files)),
        (1095, INT32, [1] * len(files)),
        (1096, INT32, list(range(1, len(files) + 1))),
        (1097, STRING_ARRAY, [""] * len(files)),
        (1116, INT32, [dirs.index(os.path.dirname(p) + "/") for p in paths]),
        (1117, STRING_ARRAY, [os.path.basename(p) for p in paths]),
        (1118, STRING_ARRAY, dirs),
        (5011, INT32, [8]),  # file digests are SHA-256
    ]


def package_tags(version, arch, files, mtime, payload):
    release = f"{version}-1"
    return [
        (100, STRING_ARRAY, ["C"]),
        (1000, STRING, "tunnelward"), (1001, STRING, version), (1002, STRING, "1"),
        (1004, I18N, SUMMARY), (1005, I18N, DESCRIPTION),
        (1006, INT32, [mtime]), (1007, STRING, "tunnelward-release"),
        (1009, INT32, [sum(len(d or b"") for _, _, d in files)]),
        (1014, STRING, LICENSE), (1016, I18N, "Applications/Internet"),
        (1020, STRING, HOMEPAGE), (1021, STRING, "linux"), (1022, STRING, arch),
        (1044, STRING, f"tunnelward-{release}.src.rpm"),
        (1047, STRING_ARRAY, ["tunnelward", f"tunnelward({arch.replace('_', '-')})"]),
        (1048, INT32, [RPMLIB] * 3),
        (1049, STRING_ARRAY, ["rpmlib(CompressedFileNames)", "rpmlib(FileDigests)",
                              "rpmlib(PayloadFilesHavePrefix)"]),
        (1050, STRING_ARRAY, ["3.0.4-1", "4.6.0-1", "4.0-1"]),
        (1112, INT32, [EQUAL, EQUAL]), (1113, STRING_ARRAY, [release, release]),
        (1124, STRING, "cpio"), (1125, STRING, "gzip"), (1126, STRING, "9"),
        (5092, STRING_ARRAY, [hashlib.sha256(payload).hexdigest()]),
        (5093, INT32, [8]),
    ] + file_tags(files, mtime)


def openpgp_signature(key, data):
    """A binary OpenPGP signature of DATA by KEY, and the signature-header
    tag rpm reads it from: 268 (RSA) or 267 (DSA, ECDSA, EdDSA)."""
    packet = subprocess.run(
        ["gpg", "--batch", "--yes", "--no-armor", "--digest-algo", "SHA256",
         "--local-user", key, "--detach-sign", "--output", "-"],
        input=data, capture_output=True, check=True).stdout
    tag = packet[0]
    if tag & 0x40:  # new-format packet: one- to five-octet length
        first = packet[1]
        start = 2 if first < 192 else 3 if first < 224 else 6
    else:  # old format: the low two bits give the length's size
        start = 1 + {0: 1, 1: 2, 2: 4}[tag & 3]
    version, algorithm = packet[start], packet[start + 3]
    if version != 4:
        raise SystemExit(f"rpm: gpg made a v{version} signature; rpm 4 headers take v4")
    return (268 if algorithm in (1, 3) else 267), packet


def lead(version, arch):
    name = f"tunnelward-{version}-1".encode()[:65]
    return struct.pack(">4sBBhh66shh16s", b"\xed\xab\xee\xdb", 3, 0, 0,
                       ARCHNUM[arch], name, 1, 5, b"")


def main():
    stage, version, arch, out = sys.argv[1:5]
    mtime = epoch()
    files = owned(staged(stage))
    raw = cpio(files, mtime)
    payload = gzip.compress(raw, compresslevel=9, mtime=mtime)
    main_header = header(package_tags(version, arch, files, mtime, payload), 63)
    entries = [
        (269, STRING, hashlib.sha1(main_header).hexdigest()),
        (273, STRING, hashlib.sha256(main_header).hexdigest()),
        (1000, INT32, [len(main_header) + len(payload)]),
        (1004, BIN, hashlib.md5(main_header + payload).digest()),
        (1007, INT32, [len(raw)]),
    ]
    key = os.environ.get("TW_GPG_KEY")
    if key:
        tag, packet = openpgp_signature(key, main_header)
        entries.append((tag, BIN, packet))
    signature = header(entries, 62)
    with open(out, "wb") as rpm:
        rpm.write(lead(version, arch) + signature + b"\0" * (-len(signature) % 8))
        rpm.write(main_header + payload)


if __name__ == "__main__":
    main()

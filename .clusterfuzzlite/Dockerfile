# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# OSS-Fuzz's Rust builder (nightly Rust, cargo-fuzz, libFuzzer), pinned
# by digest: base-builder-rust:latest on 2026-12-10.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:5c525c956402dbbef44910f1c8a48e44927ef949048fc03070bc8346e76e3e0c
COPY . $SRC/tunnelward
WORKDIR $SRC/tunnelward
COPY .clusterfuzzlite/build.sh $SRC/

#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Stands in for `dotnet run ... --project <dir> -- <args>` where the
# platform has no ML-DSA (macOS): runs it in the .NET 10 SDK image on
# Alpine 3.23, whose OpenSSL 3.5 has ML-DSA and ML-KEM, on a copy of
# sdk/dotnet. Needs docker. scripts/sdk-interop.sh uses it on macOS.
set -euo pipefail
project=""
while (($#)); do
  case "$1" in
    --project) project="$2"; shift 2 ;;
    --) shift; break ;;
    *) shift ;;
  esac
done
sdk="$(cd "$project/.." && pwd)"
exec docker run --rm -i -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  -v "$sdk:/src:ro" mcr.microsoft.com/dotnet/sdk:10.0-alpine3.23 \
  sh -c 'cp -r /src /w && rm -rf /w/*/bin /w/*/obj && dotnet run -c Release --project /w/Interop -- "$@" 2>/dev/null' sh "$@"

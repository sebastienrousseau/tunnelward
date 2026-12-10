#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Stands in for `dotnet run ... --project <dir> -- <args>` while
# scripts/sdk-coverage.sh measures the .NET SDK: runs the Interop build
# it made in $TW_DOTNET_COVER (out/, with Tunnelward.dll instrumented by
# dotnet-coverage) under `dotnet-coverage collect` from $TW_DOTNET_TOOLS, in the image
# scripts/dotnet-linux.sh uses, and writes one Cobertura file per run to
# runs/. Static instrumentation, not the profiler: dotnet-coverage ships
# its profiler for x64 only.
set -euo pipefail
: "${TW_DOTNET_COVER:?set by scripts/sdk-coverage.sh}" "${TW_DOTNET_TOOLS:?set by scripts/sdk-coverage.sh}"
while (($#)); do
  case "$1" in
    --) shift; break ;;
    *) shift ;;
  esac
done
run="$(date +%s)-$$-$RANDOM"
exec docker run --rm -i -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  -v "$TW_DOTNET_COVER:/cov" -v "$TW_DOTNET_TOOLS:/tools:ro" mcr.microsoft.com/dotnet/sdk:10.0-alpine3.23@sha256:3f9c03432d664163a90d20e3ed0a3784d0aa82c1b9cbd1a7dd4609fede95669e \
  sh -c 'cd /cov/out && /tools/dotnet-coverage collect --disable-console-output -f cobertura -o "/cov/runs/$0.xml" dotnet Interop.dll "$@" 2>/dev/null' "$run" "$@"

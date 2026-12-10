<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: Install Tunnelward and run a first tunnel -->
<!-- description: Check the download before running it, install the tunnelward binary, and serve a local service to an agent through a gateway and a connector. -->

# 2. Install and a first tunnel

## Install

- From crates.io: `cargo install --locked tunnelward`.
- Pre-built binaries for Linux (static musl, x86_64 and aarch64), macOS
  and Windows are on each
  [GitHub Release](https://github.com/sebastienrousseau/tunnelward/releases),
  with `SHA256SUMS`, its Sigstore bundle, an SBOM and SLSA provenance.
- Container image: `ghcr.io/sebastienrousseau/tunnelward`, signed with
  cosign, its crate SBOM attested.
- Kubernetes: the Helm chart at
  `oci://ghcr.io/sebastienrousseau/charts/tunnelward` (chapter 3).
- Packages: `.deb` and `.rpm` on each release from 0.0.31, a Nix flake,
  and the AUR, Homebrew and winget once published
  ([PACKAGING.md](../PACKAGING.md)).

Check what you downloaded before running it:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/sebastienrousseau/tunnelward/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify tunnelward-<version>-<target>.tar.gz --owner sebastienrousseau \
  --signer-workflow sebastienrousseau/tunnelward/.github/workflows/build.yml
```

The last check requires the binary's SLSA provenance to come from the
isolated build workflow (SLSA Build Level 3), from 0.0.29 on; for an
earlier release, leave out `--signer-workflow`.

`tunnelward doctor` checks the machine: that the binary runs, and given
`--config`, the file.

## A first tunnel

```bash
python3 -m http.server 8080 &              # any local HTTP service
tunnelward dev --to http://127.0.0.1:8080  # gateway and connector, one process
curl http://127.0.0.1:8000/                # a request through the tunnel
```

For a stdio MCP server, give its command after `--` instead of `--to`:
`tunnelward dev -- python3 server.py` starts one server process per MCP
session ([the quickstart](../QUICKSTART.md) walks through it).

`tunnelward dev` starts a gateway and a connector in one process, with
throwaway certificates made at startup, everything on loopback. The
connector still dials the gateway over mutual TLS with post-quantum key
exchange, as in production.

Useful flags:

- `--route mcp/echo` claims one route instead of every path (`*`).
- `--admin 127.0.0.1:9000` serves the admin API: try
  `curl 127.0.0.1:9000/inventory`.
- `--audit audit.key` writes an audit log beside the key, with receipts
  (make the key with `tunnelward audit keygen --out audit.key`).

For a real deployment, the gateway and each connector run from their
own files: chapters 3 and 4.

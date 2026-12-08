<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Security Policy

Tunnelward is a gateway and connector that carry AI-agent traffic into
private networks, so a flaw in it can expose the services behind it. This
policy covers every published crate, the `tunnelward` binary, the
container image and the Helm chart.

## Reporting a Vulnerability

Report security issues through GitHub's private vulnerability reporting on
the repository (Security, then "Report a vulnerability"). Do not open a
public issue.

You will receive an acknowledgement within **72 hours**. A confirmed
vulnerability is fixed and released within **90 days** of the report, or
sooner when a fix is straightforward; if the window cannot be met you will
be told why and given a revised date.

## Coordinated Disclosure

- A report stays private until a fixed release is published, or for 90
  days, whichever comes first; the reporter and the maintainer may agree
  a different date in the advisory.
- The fix ships with a GitHub security advisory and a CVE requested
  through GitHub, and the reporter is credited unless they ask not to be.
- Good-faith research that respects this policy and the privacy of
  others' data is welcome: the maintainer will not pursue or support
  legal action over it.
- The same contacts are published as
  [security.txt](https://tunnelward.com/.well-known/security.txt)
  (RFC 9116).

## Verifying a Release

Release tags are signed with the SSH keys in
[docs/security/allowed_signers](docs/security/allowed_signers), the
maintainer's signing keys as registered on GitHub:

```sh
git -c gpg.ssh.allowedSignersFile=docs/security/allowed_signers verify-tag v0.0.N
```

`scripts/signers-check.sh` checks every release tag against that file,
and the release preflight checks the new tag. Binaries are checked with
`SHA256SUMS`, its Sigstore bundle and the SLSA provenance, as the
[manual](docs/manual/02-first-tunnel.md) shows. From 0.0.29 the
binaries are built and attested in the reusable workflow
`.github/workflows/build.yml` (SLSA Build Level 3), so their provenance
can be required to come from it:

```sh
gh attestation verify tunnelward-<version>-<target>.tar.gz --owner sebastienrousseau \
  --signer-workflow sebastienrousseau/tunnelward/.github/workflows/build.yml
```

## Supported Versions

Only the latest release is supported. A security fix ships as the next
release (the patch number moves by one), never as a backport. From
0.1.0, long-term support lines also get security fixes for 12 months
([docs/POLICIES.md](docs/POLICIES.md#support-and-lts)).

## Security Measures

Each item names what enforces it. Nothing is listed that is not checked
mechanically.

- **No `unsafe` code in Tunnelward crates.** `unsafe_code = "forbid"`
  in `[workspace.lints.rust]` (`Cargo.toml`), applied to every published
  crate. The unpublished benchmark crate has one file of unsafe code, a
  counting allocator for the memory benchmarks; `scripts/unsafe-boundary.sh`
  fails CI if unsafe code appears anywhere else or a crate stops taking
  the workspace's lints.
- **TLS 1.3 only, hybrid post-quantum key exchange first.** `tunnelward-crypto`
  builds every TLS configuration; TLS 1.2 is not compiled in. The
  handshake tests assert `X25519MLKEM768` is negotiated, that
  `HybridOnly` refuses a classical-only peer, and that mutual TLS rejects
  a missing or foreign client certificate
  (`crates/tw-crypto/tests/handshake.rs`).
- **A connector is admitted only through a bounded handshake.** The
  gateway closes a connection that does not negotiate ALPN `tw/1`,
  refuses a frame whose length prefix is over the limit before reading
  its body, answers an invalid frame with `Reject`, and drops a
  connection that sends nothing within the registration timeout
  (`crates/tw-gateway/tests/tunnel.rs`).
- **A client cannot choose its own address.** The ingress believes
  `Forwarded`, `X-Forwarded-For` and PROXY headers only from configured
  trusted proxies, removes whatever forwarding headers a client sent,
  and states the resolved client once (`crates/tw-gateway/tests/ingress.rs`,
  `src/client_addr.rs`, `src/forwarding.rs`). The PROXY protocol parser is
  fuzzed (`fuzz/fuzz_targets/proxy.rs`).
- **No panicking shortcuts outside tests.** `unwrap_used`, `expect_used`
  and `panic` are denied in `[workspace.lints.clippy]`.
- **Dependencies are checked for advisories, licences and sources** by
  `cargo deny` (`deny.toml`) and for provenance by `cargo vet`
  (`supply-chain/`), both run by `cargo xtask ci` on every pull request.
- **GitHub Actions are pinned to commit SHAs** (`.github/workflows/`),
  and Dependabot watches Cargo and Actions (`.github/dependabot.yml`).
- **Every file's licence is machine-readable**, checked by `reuse lint`.
- **Commits are signed and carry a DCO sign-off.**

The threat model, with each control, its test and what is still
planned, is [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md).
The scope given to external reviewers is
[docs/security/REVIEW-SCOPE.md](docs/security/REVIEW-SCOPE.md).

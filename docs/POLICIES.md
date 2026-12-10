<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Policies

## Minimum supported Rust version

The floor is **Rust 1.89**, set by `rust-version` in the workspace
`Cargo.toml` and checked by the `msrv` CI job, which builds every crate
with exactly that toolchain.

- 1.89 matches kyberlib, the sibling crate Tunnelward will use for
  ML-KEM, so the two build on the same toolchain. Edition 2024 needs
  only 1.85.
- The floor may rise in any 0.0.N release, only when a dependency or a
  language feature needs it. The release's CHANGELOG entry names the new
  floor and the reason.
- No Linux distribution's packaged toolchain is promised to build
  Tunnelward. That claim will be made only with a table that maps distro
  toolchains to the floor.

## Versioning

Every release moves the patch number by one (0.0.1, 0.0.2, ...), prepared
on a `feat/v0.0.N` branch and merged through one pull request. Until 0.1.0
any release may change any API; the CHANGELOG says what changed.

## Support and LTS

- **Until 0.1.0**, only the latest release is supported. A security fix
  ships as the next release; nothing is backported.
- **From 0.1.0**, some releases are long-term support (LTS) lines.
  0.1.0 starts the first; each later one is named as LTS in its release
  notes. An LTS line gets fixes for security vulnerabilities, and for
  defects that break its documented behaviour, for 12 months after its
  release. The fixes are public, under the same licences, for everyone;
  support agreements with response times are offered separately.
- **To be decided before 0.1.0**: how an LTS fix is numbered. Each
  release adds 0.0.1 to the version, so the next patch number after an
  LTS release is the next mainline release; the scheme for LTS fixes,
  and the branch they are made on, are set here before 0.1.0 ships.

## Dependencies

No new third-party dependency without the maintainer's approval of that
named dependency (`~/Code/AGENTS.md` section 11): a capability is built
in this repository, so the code is written, tested and vetted here.
Cryptography (`aws-lc-rs`, `rustls`) and the HTTP/2 stack (`h2`, `hyper`)
stay dependencies. `.dependency-baseline` lists every third-party crate
in `Cargo.lock` and may only shrink; `scripts/deps-baseline.sh` enforces
it in `cargo xtask ci`.

Approved by name:

| Package | Scope | Approved | Why |
| :-- | :-- | :-- | :-- |
| `kyberlib` 0.0.21 | test only (`tunnelward-crypto`) | 0.0.22 | expands X-Wing's draft seeds for its known-answer test (ADR 0016), and checks aws-lc-rs's ML-KEM-768 in `tests/ml_kem_differential.rs` (0.0.23); a second ML-KEM implementation, not ours to write |
| `rand_core` 0.6 | test only: `kyberlib`'s own dependency, and from 0.0.23 a direct dev-dependency of `tunnelward-crypto` for `kyberlib`'s RNG trait | 0.0.22 | no package added: the same locked version |
| `signal-hook-registry` 1.4 | runtime (`tunnelward`, through tokio's `signal` feature) | 0.0.23 | graceful shutdown on SIGTERM and SIGINT; a signal handler needs `unsafe` code, which this workspace forbids |
| `errno` 0.3 | runtime, through `signal-hook-registry` 1.4.8 | 0.0.23 | restores `errno` when a signal handler returns (signal-hook-registry 1.4.8) |
| `NuGet/login` action 1.2.0 | release only (`release.yml`'s `nuget` job) | 0.0.32 | NuGet trusted publishing: a short-lived API key from the workflow's OIDC token, so no NuGet key is stored; the same action and pin as the maintainer's pain001 SDK |
| `axe-core` (npm, MPL-2.0) | CI only: the console's accessibility audit | 0.0.32 | WCAG 2.2 rules in a headless browser; one package with no dependencies, run in the Chrome the runner already has, pinned by its registry integrity hash |
| `cargo-fuzz` and `libfuzzer-sys` 0.4 | fuzzing only (`fuzz/`, outside the workspace) | portfolio-wide (`~/Code/AGENTS.md` section 6.1) | the fuzz engine for the 8 targets; never a runtime dependency |
| ClusterFuzzLite actions (`google/clusterfuzzlite`, `v1` at `884713a`) and OSS-Fuzz's `base-builder-rust` image (by digest) | CI only (`cflite.yml`, `.clusterfuzzlite/`) | portfolio-wide (`~/Code/AGENTS.md` section 6.1), adopted 0.0.38 | fuzzes each pull request's changed code with the same targets and seeds |

## Complexity

Every function stays within cyclomatic complexity 10, cognitive complexity
15, Halstead difficulty 30 and 60 source lines, and every file within 500
source lines. Clippy (`clippy.toml`) and `scripts/complexity.sh` enforce
these in `cargo xtask ci`. `.complexity-baseline` lists accepted
offenders and may only shrink; it is empty.

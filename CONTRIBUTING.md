<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Contributing

Tunnelward is a Rust gateway and connector that let a service behind a
firewall serve AI agents without an inbound port. Contributions are
welcome; please read this first.

## Workflow

1. Fork and clone the repository; set up the tools in
   [DEVELOPMENT.md](DEVELOPMENT.md).
2. Branch from `main` and open the pull request against `main`. Release
   work is prepared on `feat/v0.0.N`.
3. Run `cargo xtask ci` before pushing. CI runs the same command.
4. A bug fix starts with a test that fails without the fix. A behaviour
   change comes with a test and a CHANGELOG entry.

## Commits

- [Conventional Commits](https://www.conventionalcommits.org/) headers,
  50 characters at most: `feat`, `fix`, `docs`, `refactor`, `perf`,
  `test`, `build`, `ci`, `chore`.
- Cryptographically signed (SSH or GPG): `git config commit.gpgsign true`.
- A [DCO](https://developercertificate.org) sign-off on every commit:
  `git commit -s`. The trailer certifies you have the right to contribute
  the change under the licence of the crate it touches (see the README's
  licence table).
- The [Contributor License Agreement](docs/cla/README.md), accepted once
  through the CLA bot on your first pull request. It lets the project
  offer a commercial licence, which funds the open core, for code that
  includes yours. You keep your copyright.
- Work assisted by an AI tool says so in an `Assisted-by:` trailer.

## Code rules

- No `unsafe`; no `unwrap`, `expect` or `panic!` outside tests.
- Functions within the complexity ceilings in
  [docs/POLICIES.md](docs/POLICIES.md).
- Every public item documented.
- No new third-party dependency without the maintainer's approval of
  that named dependency ([GOVERNANCE.md](GOVERNANCE.md)): ask before
  writing the code that needs it. An approved one passes `cargo deny`
  and `cargo vet`.
- A change to the wire protocol, the cryptography, the audit log's
  format or a security property starts as a proposal
  ([GOVERNANCE.md](GOVERNANCE.md#proposals)).

## Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). Security
issues go through [SECURITY.md](SECURITY.md), never a public issue.

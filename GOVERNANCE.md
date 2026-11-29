<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Governance

How decisions about Tunnelward are made, by whom, and where they are
written down.

## Who decides

Tunnelward has one maintainer, Sebastien Rousseau, who reviews and
merges every change, cuts every release and holds the signing keys and
the registry accounts. The maintainer has the final word on what is
merged. A second maintainer from another organisation is a goal on the
[roadmap](ROADMAP.md); this document changes when one joins.

## How a change is decided

| Kind of change | How |
| :--- | :--- |
| A bug fix, a test, documentation | A pull request: review, CI green (`cargo xtask ci`), merge |
| A feature within the existing design | A pull request with tests and a CHANGELOG entry |
| The wire protocol, the cryptography, the audit log's format, a security property, a new dependency | A proposal first (below), then an ADR in [docs/adr](docs/adr/README.md) before the code |
| This document, the licences, the CLA | The maintainer alone |

A new third-party dependency of any kind needs the maintainer's
approval of that named dependency, recorded in
[docs/POLICIES.md](docs/POLICIES.md); the project builds what it can
itself.

## Proposals

A proposal for a change in the third row goes to the maintainer
privately: through GitHub's private vulnerability reporting when it
touches security, by email to the address in the commit history
otherwise. Say what problem it solves, the design, what it costs (code,
dependencies, compatibility), and the alternatives considered.

The maintainer answers each proposal. An accepted proposal becomes
an ADR with status "Proposed" on the next release branch, credited to
its author, and reaches "Accepted" when its release ships. A declined
one gets the reason. There is no public RFC queue: the repository keeps
no open issues and one open pull request into `main` at a time, so
proposals are not held there.

## Releases

One release at a time, from a `feat/v0.0.N` branch through a single
pull request into `main`; each release adds 0.0.1 to the version. Tags
are signed and annotated (`tunnelward v0.0.N`), and the release
workflow publishes the binaries, image, chart and crates with their
signatures, SBOM and provenance ([DEVELOPMENT.md](DEVELOPMENT.md)).
Support periods are in [docs/POLICIES.md](docs/POLICIES.md#support-and-lts).

## Security

[SECURITY.md](SECURITY.md): private reporting, acknowledgement within
72 hours, a fix within 90 days.

## Contributions and licences

[CONTRIBUTING.md](CONTRIBUTING.md) sets the workflow. Every commit
carries a DCO sign-off, and contributors accept the
[CLA](docs/cla/README.md) once, which lets the project also offer the
code under a commercial licence. Security features stay in the open
crates: post-quantum TLS, mutual TLS, route ownership, policy and the
audit log are never moved behind the commercial licence.

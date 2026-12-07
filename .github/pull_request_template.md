<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!--
Thanks for contributing to Tunnelward.

Each release is one pull request from `feat/v0.0.N` into `main`. CI runs
only on pull requests into `main`, so open yours against `main`; the
maintainer folds it into the release branch.
-->

## What this changes

<!-- One or two sentences. What is different after this merges? -->

## Why

<!-- The problem, not the patch. If it fixes an issue, link it: Fixes #123 -->

## How it was verified

<!-- Not "it builds". What did you run, and what did you observe? -->

- [ ] `cargo xtask ci` passes
- [ ] New or changed behaviour has a test that fails without the change
- [ ] `scripts/sdk-interop.sh` passes (required if `sdk/` or a wire format changed)
- [ ] A cryptographic change has an ADR in `docs/adr/` and test vectors
- [ ] `CHANGELOG.md` has an entry under the right heading

## Risk

<!--
What could this break, and what would that look like? Anything touching
identity, admission, policy, TLS or the audit log needs a real answer.
-->

- [ ] Commits are signed and carry a DCO `Signed-off-by` trailer (`git commit -s -S`)
- [ ] I have signed the CLA (the `cla` check asks on the first pull request)

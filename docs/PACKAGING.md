<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Packages

Every package installs the same thing: the `tunnelward` binary from the
signed, SLSA-attested release, its manual page, completions for bash,
zsh and fish, and its documentation. Each is built in this repository,
with no packaging tool beyond Python's standard library, the JDK and the
.NET SDK, and each is installed and run in its own distribution before
a release (`scripts/packages.sh`, `scripts/sdk-packages.sh`).

## Installing

| Where | Command | Status |
| :--- | :--- | :--- |
| Debian, Ubuntu | `sudo apt install ./tunnelward_<version>_amd64.deb` (or `arm64`) from the release | Attached to each release |
| Fedora, RHEL | `sudo rpm --import tunnelward-<version>-signing-key.asc`, then `sudo dnf install ./tunnelward-<version>-1.x86_64.rpm` (or `aarch64`), both from the release | Attached to each release, OpenPGP-signed once the maintainer's signing key is set (see below) |
| Arch Linux | `yay -S tunnelward-bin` (or any AUR helper) | Pushed to the AUR by each release once `AUR_PUBLISHING` is on |
| Homebrew | `brew install sebastienrousseau/tap/tunnelward` | In the tap; each release's `tunnelward.rb` goes in by pull request |
| Nix | `nix profile install github:sebastienrousseau/tunnelward` | From this repository's `flake.nix`, built from source |
| Windows | `winget install SebastienRousseau.Tunnelward` | Prepared; in winget once Microsoft accepts the manifests |
| Rust | `cargo install --locked tunnelward` | On crates.io |
| Containers | `ghcr.io/sebastienrousseau/tunnelward:<version>` | Signed with cosign |
| Kubernetes | `oci://ghcr.io/sebastienrousseau/charts/tunnelward` | Signed with cosign |

The SDKs:

| Package | Where | Status |
| :--- | :--- | :--- |
| `Tunnelward` (.NET 10) | NuGet | Published by each release once `NUGET_TRUSTED_PUBLISHING` is on; `Tunnelward.<version>.nupkg` is also attached |
| `io.github.sebastienrousseau:tunnelward-receipt`, `tunnelward-blind` (JDK 25) | Maven Central | Published by each release once `MAVEN_CENTRAL_PUBLISHING` is on; `central-bundle-<version>.zip` is also attached |
| `io.github.sebastienrousseau:tunnelward-testcontainers` (JDK 17) | Maven Central | In the same bundle, with Testcontainers and Bouncy Castle as its declared dependencies |

Whatever the package, the release's `SHA256SUMS` and its Sigstore
bundle cover the file (manual chapter 2).

## Signatures

The rpms and the Maven Central bundle are signed with the maintainer's
OpenPGP key (`4F047EDF5F90F638`, on keys.openpgp.org and
keyserver.ubuntu.com) through a signing subkey that only the release
workflow holds; the primary key never leaves the maintainer's machine.
Each release attaches the public key as
`tunnelward-<version>-signing-key.asc`, covered by `SHA256SUMS` like
every other file. `scripts/packages.sh` checks the signing with a
throwaway key: rpm refuses the package before its key is imported, calls
a damaged signature BAD, and installs it with `rpm -i` alone afterwards.

## Publishing

`release.yml` publishes from the release's own files, each checked
against its `SHA256SUMS`, once the maintainer has done the one-time
setup and turned the job's repository variable on (DEVELOPMENT.md,
"Release settings"):

| Registry | Job | One-time setup |
| :--- | :--- | :--- |
| crates.io | `crates` | Trusted publisher per crate; `CRATES_IO_TRUSTED_PUBLISHING` |
| NuGet | `nuget` | A trusted-publishing policy on nuget.org for this repository and `release.yml`; the `NUGET_USER` secret; `NUGET_TRUSTED_PUBLISHING` |
| Maven Central | `maven-central` | The `io.github.sebastienrousseau` namespace verified in the Central Portal; a user token as `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD`; `MAVEN_CENTRAL_PUBLISHING` |
| AUR | `aur` | An AUR account with an SSH key whose private half is the `AUR_SSH_KEY` secret; `AUR_PUBLISHING` |
| winget | none | `scripts/winget-pr.sh <version>`, run by the maintainer: it opens the pull request to microsoft/winget-pkgs from their fork (`TW_DRY=1` checks without writing) |
| Homebrew tap | none | A pull request putting the release's `tunnelward.rb` in `Formula/`; the tap's CI audits, installs and tests it |

## Not yet

- **APT and DNF repositories.** Today the packages are release assets;
  a repository needs hosting and a signed repository index.

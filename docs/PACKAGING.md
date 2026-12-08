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
| Fedora, RHEL | `sudo dnf install ./tunnelward-<version>-1.x86_64.rpm` (or `aarch64`) from the release | Attached to each release; not OpenPGP-signed, so `dnf` warns and a bare `rpm -i` refuses it |
| Arch Linux | `yay -S tunnelward-bin` (or any AUR helper) | Prepared; on the AUR once the maintainer submits it |
| Homebrew | `brew install sebastienrousseau/tap/tunnelward` | Prepared; in the tap once its pull request merges |
| Nix | `nix profile install github:sebastienrousseau/tunnelward` | From this repository's `flake.nix`, built from source |
| Windows | `winget install SebastienRousseau.Tunnelward` | Prepared; in winget once Microsoft accepts the manifests |
| Rust | `cargo install --locked tunnelward` | On crates.io |
| Containers | `ghcr.io/sebastienrousseau/tunnelward:<version>` | Signed with cosign |
| Kubernetes | `oci://ghcr.io/sebastienrousseau/charts/tunnelward` | Signed with cosign |

The SDKs:

| Package | Where | Status |
| :--- | :--- | :--- |
| `Tunnelward` (.NET 10) | NuGet | Prepared: `Tunnelward.<version>.nupkg` is attached to each release |
| `io.github.sebastienrousseau:tunnelward-receipt`, `tunnelward-blind` (JDK 25) | Maven Central | Prepared: `central-bundle-<version>.zip` is attached to each release, unsigned |
| `io.github.sebastienrousseau:tunnelward-testcontainers` | Maven Central | Not yet: it needs its dependency classpath packaged |

Whatever the package, the release's `SHA256SUMS` and its Sigstore
bundle cover the file (manual chapter 2).

## Publishing (the maintainer)

Nothing in CI publishes to a registry it does not own: each of these is
sent by the maintainer, once per release, after the release workflow
has attached the files.

| Registry | One-time setup | Each release |
| :--- | :--- | :--- |
| AUR | An AUR account with an SSH key; `git clone ssh://aur@aur.archlinux.org/tunnelward-bin.git` | Copy `PKGBUILD` and `.SRCINFO` from `tunnelward-<version>-aur.tar.gz`, commit, push |
| Homebrew tap | None: sebastienrousseau/homebrew-tap is yours | A pull request putting the release's `tunnelward.rb` in `Formula/`; the tap's CI audits, installs and tests it |
| winget | A GitHub account | A pull request to microsoft/winget-pkgs with the three manifests from `tunnelward-<version>-winget.zip`, under `manifests/s/SebastienRousseau/Tunnelward/<version>/` |
| NuGet | A nuget.org account owning the `Tunnelward` ID, and an API key scoped to it | `dotnet nuget push Tunnelward.<version>.nupkg --source https://api.nuget.org/v3/index.json --api-key <key>` (the `.snupkg` goes with it) |
| Maven Central | A Central Publisher Portal account, the `io.github.sebastienrousseau` namespace verified, an OpenPGP key published to a keyserver, and a user token | `TW_GPG_KEY=<key id> scripts/sdk-packages.sh` on the tag, then upload `target/sdk-packages/central-bundle-<version>.zip` in the Portal (or its API) and publish |

## Not yet

- **Signed RPMs.** rpm 6 refuses an unsigned package unless installed
  through `dnf`. Signing needs an OpenPGP key the maintainer owns,
  whose public key users import; the same key can sign the Maven
  bundle.
- **APT and DNF repositories.** Today the packages are release assets;
  a repository needs hosting and a signing key.
- **The Testcontainers module on Maven Central.**

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Development

## Toolchain

- Rust 1.89 or newer (stable is what CI uses for everything but the MSRV
  build).
- The gate's tools: `cargo-deny`, `cargo-vet` 0.10, `reuse`, `jq` and
  `rust-code-analysis-cli` 0.0.25.

```bash
cargo install cargo-deny --locked
cargo install cargo-vet --version 0.10.2 --locked
cargo install rust-code-analysis-cli --version 0.0.25 --locked
pipx install 'reuse[charset-normalizer]'   # the extra detects file encodings
```

## The gate

```bash
cargo xtask ci
```

Runs, in order and stopping at the first failure: `cargo fmt --check`,
`cargo clippy` with warnings denied, `cargo test`, `cargo doc` with
warnings denied, `cargo deny check`, `scripts/licence-boundary.sh`,
`scripts/unsafe-boundary.sh`, `cargo vet` (`scripts/vet.sh`),
`reuse lint`, `scripts/readme-check.sh`, `scripts/version-check.sh`
(one version for every crate, the Helm chart, the operator's image,
the citation and every SDK), `scripts/vex-check.sh` (the OpenVEX
statements valid, covering every advisory the CHANGELOG names and every
`deny.toml` ignore), `scripts/signers-check.sh` (every release tag
signed by a key in `docs/security/allowed_signers`), `scripts/docs-check.sh` (the
community files, `docs/ARCHITECTURE.md`, `CITATION.cff`'s version and
every relative Markdown link), `scripts/install-smoke.sh` (`make
install` staged under `DESTDIR`, then `make uninstall`),
`scripts/quickstart.py` (`docs/QUICKSTART.md` run as written),
`scripts/examples.sh` (`examples/` run as their READMEs say), `scripts/semver.sh` (`cargo
semver-checks` against crates.io, so it needs the network and `cargo
install cargo-semver-checks --locked`), `scripts/complexity.sh` and
`scripts/deps-baseline.sh` (no third-party crate beyond
`.dependency-baseline`) and `scripts/coverage.sh` (each crate's line
coverage at or above its floor in `.coverage-floor`, measured with the
compiler's own instrumentation and the `llvm-tools` rustup component,
which it adds if missing; a floor may only rise). CI runs this
command and nothing else on Linux x86_64, so passing it locally means
that job passes; the test job adds macOS, Windows and Linux aarch64.

## Nightly-only checks

```bash
rustup toolchain install nightly --component miri
cargo install cargo-fuzz --locked
cargo xtask miri        # tunnelward-proto's tests under Miri
cargo xtask fuzz 60     # replay seeds, then 60 s per fuzz target
```

A fuzz crash leaves its input in `fuzz/artifacts/`. Fix the bug, then
commit that input to `fuzz/seeds/<target>/` so every run replays it.

The same targets run in three places. Every pull request replays the
seeds and fuzzes each target for 60 s (`ci.yml`), and ClusterFuzzLite
fuzzes the code the pull request changed for 10 minutes, starting from
the seeds (`cflite.yml`, built by `.clusterfuzzlite/`). Every week each
target also runs for 30 minutes (`fuzz.yml`). To build the
ClusterFuzzLite image and its fuzzers locally:

```bash
docker build --platform linux/amd64 -f .clusterfuzzlite/Dockerfile -t tunnelward-cflite .
docker run --rm --platform linux/amd64 -e FUZZING_ENGINE=libfuzzer \
  -e SANITIZER=address -e ARCHITECTURE=x86_64 -e FUZZING_LANGUAGE=rust \
  -v /tmp/tunnelward-cflite:/out tunnelward-cflite compile
```

## The operator against a cluster

`scripts/operator-e2e.sh` runs `tunnelward operator` from this tree
against a real API server (ADR 0015): it installs the CRDs and the
operator's role in a fresh namespace, then creates, changes, breaks and
deletes a gateway and checks what the operator does each time. CI does
not run it, since a cluster in CI would add a tool. Run it before a
change to `crates/tw-cli/src/operator/` or `deploy/operator/` lands.
Against k3s in colima, whose `kubectl` is inside the VM:

```bash
TW_SERVER=https://127.0.0.1:<port> KUBECTL="colima ssh -- sudo k3s kubectl" \
  scripts/operator-e2e.sh
```

The port is the `server:` in `/etc/rancher/k3s/k3s.yaml` inside the VM.

## Packages

`scripts/pkg/deb.py` and `scripts/pkg/rpm.py` write the Debian and RPM
packages of a staged install (`make install DESTDIR=... PREFIX=/usr`),
with Python's standard library and no packaging tool: the same stage
and `SOURCE_DATE_EPOCH` make the same bytes. `scripts/packages.sh`
builds both twice, then installs, runs, verifies and removes each in
its distribution, does the same with the AUR package, checks the winget
manifests against the Windows zip, and builds the Nix flake, in Docker:

```bash
scripts/packages.sh
```

The images, pinned by digest in the script and approved for tests only
on 2026-12-08: `debian:stable-slim`, `fedora:latest`, `archlinux:latest`
(emulated on arm64) and `nixos/nix:latest`, which builds the flake from source. The RPM is not
OpenPGP-signed, so rpm 6 installs it through `dnf install ./file.rpm`
(which warns) and refuses a bare `rpm -i`; the release's Sigstore bundle
and SLSA provenance cover the file.

## The SDKs

`scripts/sdk-interop.sh` runs the TypeScript and Java agent helpers
(`sdk/typescript/blind`, `sdk/java/blind`) against the Rust connector
side, both directions (ADR 0016), and the TypeScript and Java receipt
verifiers (`sdk/typescript/receipt`, `sdk/java/receipt`) against
receipts the Rust side issues (ADR 0008). It needs Node 24.7 or later
and JDK 25 or later, and fails rather than skips when either is missing.
CI runs the Java blind helper only; its Node has no ML-KEM, so run the
script before every release and after any change to `sdk/` or either
wire format.

It ends with `scripts/sdk-coverage.sh`, which holds every SDK package to
its line floor in `.coverage-floor` over those runs: TypeScript with
Node's own V8 coverage, Java with the JaCoCo agent, and .NET with
Microsoft's `dotnet-coverage`, statically instrumented in the .NET image
of `scripts/dotnet-linux.sh` (its profiler is x64 only), so it needs
docker on every platform. JaCoCo 0.8.16 (from Maven Central, checked
against the SHA-256 in the script) and `dotnet-coverage` 18.12.0 (from
NuGet) were approved by name for tests only on 2026-12-10 (plan
decision D30); both are cached under `target/sdk-tools`.

## MCP compliance: passmcp and the conformance suite

`scripts/passmcp-check.sh` runs passmcp, the suite's MCP validator, on
every MCP server the repository ships or serves: the `stdio-echo`
example on its own and through the whole tunnel (gateway ingress,
connector, stdio bridge), both as an MCP 2025-06-18 server and as one
that speaks only MCP 2026-07-28 (`STDIO_ECHO_STATELESS=1`), where no
check may fail, and the MCP
reference server directly and through `tunnelward dev`, where the
gateway must add no finding (that server's own findings are not ours to
fix). Use the latest passmcp release.

`scripts/mcp-conformance.sh` runs the MCP project's conformance suite
(`@modelcontextprotocol/conformance`, pinned in `scripts/mcp-conformance/`)
against the reference server directly and through `tunnelward dev`, and
fails unless every scenario has the same result both ways. The suite's
scenarios target its own test server, which is not on npm, so some fail
either way.

Both need docker, and both run before every release and after any
change to the ingress, the connector's forwarding or the stdio bridge.

## Test certificates

`crates/tw-testpki/pki/` holds TEST-ONLY certificates and keys,
written by `scripts/gen-test-pki.sh` (needs the `openssl` CLI). They are
valid for 100 years; regenerate them only if a test needs a new one.

## Supply chain

`cargo vet` must pass, and `scripts/vet.sh` fails if the number of
exempted crates changes without `supply-chain/exemptions-baseline.txt`
changing with it. How a dependency gets vetted, and the maintainer's
trust decisions, are in [supply-chain/README.md](supply-chain/README.md).

## Testing the MSRV on macOS

Older toolchains cannot link against a newer macOS SDK (`tapi error:
malformed file`). Point them at an older SDK:

```bash
SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk \
  cargo +1.89 test --workspace --locked
```

## Layout

| Path | What it holds |
| :--- | :--- |
| `crates/tw-*` | One crate per concern; see the README's ecosystem table |
| `crates/tw-cli` | The `tunnelward` binary |
| `crates/xtask` | Developer tasks, including the gate |
| `scripts/` | Shell helpers the gate calls |
| `supply-chain/` | cargo-vet state |
| `docs/` | Policies; the manual and ADRs land here |

## Demo

`make demo` re-renders `.github/demo.gif` from `.github/demo.tape` with
[VHS](https://github.com/charmbracelet/vhs). Re-render it in any change
that alters what it shows.

## Releasing

Each version is one pull request from `feat/vX.Y.Z` into `main`, merged
with a merge commit. Before the merge, `scripts/sdk-interop.sh` (CI runs
only its Java half), `scripts/passmcp-check.sh` and
`scripts/mcp-conformance.sh` must pass. Then, on an up-to-date `main`:

1. `scripts/release-preflight.sh X.Y.Z` must pass: no open alert or
   issue, a clean tree equal to `origin/main`, the version and CHANGELOG
   at the release commit, `docs/releases/vX.Y.Z.md`, and a dry-run
   `cargo publish --workspace`.
2. `git tag -s -a vX.Y.Z -m "tunnelward vX.Y.Z"`, then the preflight
   again, which now also checks the tag's signature, message and target.
3. `git push origin vX.Y.Z`. `.github/workflows/release.yml` builds the
   binaries, SBOM, provenance, signed checksums, Homebrew formula,
   container image and the signed Helm chart
   (`oci://ghcr.io/sebastienrousseau/charts/tunnelward`), and publishes
   the GitHub Release titled `tunnelward X.Y.Z`.

A version bump changes `version` and `appVersion` in
`deploy/helm/tunnelward/Chart.yaml` with the workspace version; the tag
check and the preflight refuse a chart that is behind.

crates.io: the five crates with code are published from 0.0.8. The
first publish is by hand (`cargo publish --workspace` with a crates.io
token), because trusted publishing can only be set up for a crate that
exists. Then each crate names `release.yml` as its trusted publisher on
crates.io, and the repository variable `CRATES_IO_TRUSTED_PUBLISHING` is
set to `true`; from there the workflow's `crates` job publishes every
release without a stored token. docs.rs builds each published version.

### Release settings

What `release.yml` reads besides its own token. A job whose variable is
not `true` is skipped, so a release works before any of this is set.

| Setting | Kind | Used by | What it is |
| :--- | :--- | :--- | :--- |
| `CRATES_IO_TRUSTED_PUBLISHING` | variable | `crates` | `true` once every crate names `release.yml` as its trusted publisher |
| `GPG_PRIVATE_KEY` | secret | `publish` | The maintainer's signing subkey, armoured (`gpg --export-secret-subkeys`), never the primary key |
| `GPG_PASSPHRASE` | secret | `publish` | Its passphrase |
| `PACKAGE_SIGNING` | variable | `publish` | `true` makes a release without `GPG_PRIVATE_KEY` fail instead of shipping unsigned rpms and an unsigned Maven bundle |
| `NUGET_TRUSTED_PUBLISHING` | variable | `nuget` | `true` once nuget.org has a trusted-publishing policy for this repository and `release.yml` |
| `NUGET_USER` | secret | `nuget` | The nuget.org account name the policy belongs to |
| `MAVEN_CENTRAL_PUBLISHING` | variable | `maven-central` | `true` once `io.github.sebastienrousseau` is verified in the Central Portal |
| `CENTRAL_TOKEN_USERNAME`, `CENTRAL_TOKEN_PASSWORD` | secrets | `maven-central` | A Central Portal user token |
| `AUR_PUBLISHING` | variable | `aur` | `true` once the AUR account exists |
| `AUR_SSH_KEY` | secret | `aur` | The private key of the AUR account's SSH key, kept for this job only |

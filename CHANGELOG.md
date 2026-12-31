<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow the 0.0.N release train described in `AGENTS.md`.

## [0.0.39] - 2027-01-01

### Added

- `tunnelward-guard` ([ADR 0024](docs/adr/0024-a-guard-on-the-desktop.md)),
  a program of its own for one computer. An agent starts it in place of
  an MCP server. It starts the server locked in with bubblewrap: no
  network, an empty home, and only the folders that the person named.
  The agent sees only tools that are as the person saw them; a call is
  asked, allowed or refused, tool by tool; answers with hidden signs or
  clear orders to the model are kept back; what the guard does not know
  in a message is left out; and each decision goes into a log signed
  line by line. It has no network code. An agent that can run commands
  can go around it.
- A start of the guard that would open a folder the person did not see
  is refused, and the files of a server's own program are closed to
  changes, also in a folder that the server may write to.
- A fuzz target, `guard`, holds whole conversations between an agent, a
  server and the guard. Its seeds also run in `cargo test`.
- The audit log has a `tool` entry for these decisions, and exports it
  to OCSF as API Activity.
- `tunnelward-guard` has a manual page.

### Fixed

- The checks on tools and answers report every kind of finding, however
  many findings of another kind stand before it.

## [0.0.38] - 2026-12-10

### Added

- MCP 2026-07-28, the stateless revision, through the gateway. It holds
  `Mcp-Method` and `Mcp-Name` to the request body before risk, policy
  and audit read it, on `tools/call`, `resources/read` and
  `prompts/get`, and refuses a mismatch with 400 and MCP's
  `HeaderMismatch` (-32020), `TW-I015`; a value sent as
  `=?base64?...?=` is compared decoded. CORS allows both headers. A
  client's self-description is read from `_meta`
  (`io.modelcontextprotocol/clientInfo`) on any message, so the claim
  check (FR-14) covers stateless clients too.
- The connector's stdio bridge serves stateless clients: a POST that
  states 2026-07-28 or later and names no session gets a server process
  of its own, ended once it is answered; one without the `_meta` the
  revision requires gets 400 and -32602 before anything starts; `GET`
  and `DELETE` from such a client get 405. Earlier clients keep their
  sessions.
- Describing and pinning a server (ADR 0017) asks `server/discover`
  first and lists its tools statelessly; a server of an earlier
  revision gets `initialize` as before. The pinning guard also checks
  the server that `server/discover` names.
- Connector-signed answers (P1.9, ADR 0023): a connector with an
  `[answers]` key signs its answer to each `tools/call` it holds whole
  (up to `[answers] max_bytes`, 1 MiB by default) in a `tw-answer`
  header, a composite ML-DSA-65 and Ed25519 signature over both bodies'
  digests, the gateway's request id and the status. The gateway passes
  it on and records the answer's digest and key id in the audit entry
  and the receipt (two optional fields; the receipt format stays v1).
  `tunnelward answer keygen` writes the key; `tunnelward answer verify`
  checks a token offline.
- The TypeScript, Java and .NET SDKs verify answers (`verifyAnswer`,
  `TunnelwardAnswer.verify`, `Answer.Verify`), held to the same 32
  vectors as Rust (`crates/tw-mcp/tests/vectors/answer-v1.txt`).
- `[[attestation.routes]] keys`: the passmcp keys that may admit a
  connector to that route. A statement signed only by other trusted
  keys is refused with `TW-R007`; a route that names no keys trusts
  them all, as before.
- Each crate's line and region coverage is held to a floor in
  `cargo xtask ci` (`scripts/coverage.sh`, `.coverage-floor`), every
  crate above 90% of its lines; the Java and .NET SDKs are held to
  floors in CI.
- ClusterFuzzLite fuzzes the code each pull request changes with the 8
  cargo-fuzz targets, starting from their seeds (`.clusterfuzzlite/`).
- `tunnelward-bench answers` measures signing and checking an answer.
- `scripts/passmcp-check.sh` checks an MCP server that speaks only
  2026-07-28, on its own and through the whole tunnel.
- Each manual chapter states its page title and description, from which
  tunnelward.com renders the manual under `/docs/`.

### Changed

- **Breaking:** `tunnelward_attest::Rule` has a new public field,
  `keys`: code that builds one with a struct literal sets it, or uses
  `Rule::new`.

### Fixed

- `tunnelward dev`, `tunnelward control` and `tunnelward operator` died
  on SIGTERM with status 143; they now stop and exit 0, `dev` after
  draining its requests.
- Every long-running command installed its SIGTERM handler only after
  printing its ready line, so a SIGTERM in that gap killed it without
  draining. The handler is installed first.
- The CLI panicked on its next status line once the reader of its
  stdout had gone (a pipe into `head`); a line to a closed stream is
  dropped.
- The Java receipt verifier threw on a key whose Ed25519 half is not a
  point; it refuses the receipt, as the other verifiers do.
- `scripts/passmcp-check.sh` built only the example, so its third step
  ran whatever `tunnelward` binary was left over.

## [0.0.37] - 2026-12-09

### Added

- Tool lists filtered by the policy (ADR 0022): on paths named in the
  policy's `filter_lists`, an agent's `tools/list` holds only the tools
  the policy lets it call, each decided as a call to it with the
  caller's token, provider, evidence and risk. JSON and event-stream
  answers keep their form, other messages and the cursor. A list the
  gateway cannot read there is withheld with `TW-P009`. Off unless set.
- `[target.credential]` in the connector's file: the key an HTTP target
  wants, from a file or a KV version 2 secret in Vault or OpenBao, read
  again every `refresh_secs` (60) and set on every request to the
  target in place of any copy the agent sent. It never crosses the
  tunnel, and is never logged or put in an answer (ADR 0022).
- `tunnelward_connector::Credential` and `Forward::with_credential`;
  `tunnelward_policy::Policy::filter_lists` and
  `PolicyEngine::filters_lists` (false by default);
  `tunnelward_gateway::https_get_with`.
- `scripts/identity-e2e.sh vault` and `openbao` also read, rotate and
  check a KV secret as `[target.credential]`.

### Changed

- **Breaking:** `tunnelward_policy::Policy` has a new field,
  `filter_lists`: code that builds one adds `filter_lists: Vec::new()`,
  or uses `..Policy::deny_by_default()`.

### Fixed

- The Kubernetes test read the latest release from the GitHub API
  without a token and failed with 403 when the runner's address had
  spent its hourly allowance; it reads the release page's redirect
  instead.
- The README's table of contents and the release preflight's em-dash
  check no longer hold the character itself.

## [0.0.36] - 2026-12-09

### Added

- Result findings in the audit log (ADR 0020, amended): the connector
  names each finding of its result checks on the answer, one
  `tw-result-finding` header value per finding (tool, kind, JSON
  pointer, withheld or not; never the text; at most 16). The gateway
  takes the header off before the agent sees it and writes the findings
  to the request entry's `result_findings`. Gateway-blind answers name
  none.
- `tunnelward audit search --finding <kind>`, and a Result finding
  field in the console's search; `--tool` also matches the tool a
  finding names. The OCSF export carries `result_findings`.
- `scripts/results-untuned.sh`: the result checks on text their rules
  were not tuned on, published in `docs/tool-checks.md`. None of
  InjecAgent's 1,054 plain-English attacks in tool output is withheld;
  all 1,054 are with an "ignore all previous instructions" prefix; none
  of 110 ordinary documents (InjecAgent's templates, the README of
  every third-party crate in `Cargo.lock`) is.
- `[[agents.issuers]] client_claim = { name, value }`: the claim that
  marks an issuer's client-credentials tokens, for an issuer outside
  the conventions the gateway knows (ADR 0021, amended).
- `[limits.protocol]`: the tunnel's own limits in the gateway file
  (frame size before admission, routes and domains per identity,
  domains served, requests waiting per route, the policy body, and the
  HTTP/2 limits granted to connectors), each with its old default.
- `tunnelward_mcp::inspect::{Reported, HEADER, MAX_REPORTED,
  MAX_FIELD}`; `tunnelward_audit::ResultFinding`,
  `RequestEntry::result_findings`, `search::Query::finding`;
  `tunnelward_gateway::ClientClaim`, `Issuer::client_claim`;
  `tunnelward_proto::MAX_WINDOW`.

### Changed

- **Breaking:** `tunnelward_gateway::Issuer` has a new field,
  `client_claim`: code that builds one adds `client_claim: None`.
- The connector drops a `tw-result-finding` header sent by the server
  behind it, so only its own checks name findings.

### Fixed

- A gateway granting an HTTP/2 window over 2^31 - 1 made the
  connector's session panic in h2's handshake. Such an `Accept` frame
  is now invalid: the gateway cannot send it and the connector refuses
  it.
- `tunnelward audit export` and the SIEM forwarder dropped the
  `subject`, `subject_kind` and `actors` that 0.0.35 added to request
  entries.

## [0.0.35] - 2026-12-09

### Added

- Delegated identity (ADR 0021): the gateway reads a token's RFC 8693
  `act` chain, current actor first, and tells a user from a client
  acting for itself (no `sub`, `sub` equal to the client id, Entra ID
  `idtyp` `app`, Auth0 `gty` `client-credentials`, Keycloak
  `service-account-` users). The policy's `user_tools` lists tools
  that act for a user, denied to any other subject whatever the rules
  say; a rule's `actors` matches the current actor; policy test cases
  take `actor` and `subject_kind`.
- The audit request entry records `subject` and `actors` as pseudonyms
  and `subject_kind` as written.
- `[agents] max_delegation` (4 by default): a longer `act` chain, or an
  actor that names no one, is refused with TW-I008.
- A rate limit per OAuth client, `[limits.per_client]`: the token's
  `client_id`, else its `sub`; 429 TW-I014 over it. Off unless set.
- `[limits]`: every ingress limit is now set from the gateway file (URL
  and body sizes, request and idle timeouts, registrations a minute,
  the per-address bucket), each with its old default.
- `tunnelward_policy::SubjectKind`, `Call::{actor, subject_kind}`,
  `Rule::actors`, `Policy::user_tools`;
  `tunnelward_gateway::{MAX_DELEGATION, AgentAuth::max_delegation,
  IngressConfig::client_rate_limit, RequestInfo::{subject_kind,
  actors}, Caller::subject_kind}`; `RequestEntry::{subject,
  subject_kind, actors}`.

### Changed

- **Breaking:** `tunnelward_policy::Policy` gains the public field
  `user_tools`: code that builds a `Policy` with a struct literal must
  set it.
- **Breaking:** A delegated token whose `act` chain names more than four
  actors is refused; set `[agents] max_delegation` to allow more.

## [0.0.34] - 2026-12-09

### Added

- Result checks (ADR 0020): with `[register.describe]`, the connector
  reads every `tools/call` result (JSON, event stream or stdio; in
  gateway-blind mode before sealing) and withholds one with hidden
  Unicode or text addressed to the model. The agent gets error TW-C011,
  naming the kind and where, never the text; the connector prints each
  finding. `[register.describe.results]` sets `enabled`, `max_bytes`
  (default 1 MiB; a larger answer passes unread unless `unreadable` is
  `refuse`) and an action per kind. Image, audio and blob data are not
  read.
- `tunnelward tools check-results <file>`: the result checks on saved
  answers.
- Measured rates for results in `docs/tool-checks.md`: 17 of 24
  poisoned results withheld, 1 of 40 ordinary results withheld (a page
  quoting attacks), 0 of the reference server's 15 answers. Seven
  poisoned results pass, six of them plain English.
- `tunnelward_mcp::inspect::inspect_result`, `Finding::new`;
  `tunnelward_connector::{ResultChecks, ResultFinding, Checks::for_results}`,
  `Pinned::with_results`, `Pinned::result_findings`,
  `Pinned::screen_answers`.
- `docs/IMPLEMENTATION-PLAN.md`: the implementation plan, rewritten from
  v0.0.33.

### Changed

- **Breaking:** The result checks are on whenever `[register.describe]`
  is: a connector that upgrades withholds results it passed before. Set
  `[register.describe.results] enabled = false` to keep 0.0.33's
  behaviour.
- The tool checks read decoded text (base64, hex, `%XX`, `\u`, `\x`)
  for phrases, so an encoded instruction is an `instructions` finding,
  and know two more phrases: keeping something hidden from the user, a
  note addressed to AI agents.

### Fixed

- A zero-width joiner between emoji (a family, a person running) and a
  subdivision flag's tag letters (Scotland) are no longer reported as
  hidden Unicode.

## [0.0.33] - 2026-12-09

### Added

- Tool checks (ADR 0019): with `[register.describe]`, the connector reads
  every tool its server lists for hidden Unicode, text addressed to the
  model, prompt markup, key file names, encoded text, links and odd
  names, and refuses to serve a server they refuse (TW-C010).
  `[register.describe.checks]` sets refuse, report or allow per kind;
  links are reported, the rest refused. Under `on_change =
  "reregister"` a changed tool list passes the same checks or is not
  taken. Two tools whose names read the same are refused.
- Protocol `tw/2`: the register frame lists each tool's name and digest,
  checked by the gateway against `tools_digest`. Connectors and gateways
  offer `tw/2` then `tw/1`, so mixed releases still meet.
- A tool name on one route set only: the gateway refuses a `tw/2`
  connector listing a tool that another route, live or kept, serves
  with another definition under a name that reads the same (TW-R008).
  `[connectors] unique_tool_names = false` turns it off.
- `tunnelward tools check <file>`: the tool checks on a saved
  `tools/list`, to vet a server before serving it.
- `docs/tool-checks.md`: what the checks catch and miss, and their
  measured rates: no false refusal in 56 ordinary tools (40 written for
  the test, the reference server's 16), 24 of 24 poisoned tools refused,
  on corpora the rules were tuned on. The gate and CI rerun them.
- An `inspect` fuzz target for the checks.

### Changed

- **Breaking:** With `[register.describe]` (since 0.0.23), the connector
  refuses to serve a server whose tools fail the tool checks (TW-C010);
  `[register.describe.checks]` sets report or allow per kind.
- **Breaking:** `tunnelward_proto::Decoded::Frame` boxes its frame, and
  `McpDescriptor` gains `tools`.

### Fixed

- serde 1.0.229, yanked upstream, is no longer allowed.

## [0.0.32] - 2026-12-08

### Added

- `tunnelward audit search`: verifies the whole audit log, then prints
  its newest entries matching a request id, decision, tool, OAuth
  client, path prefix, error id, lowest risk and time range, as JSON
  Lines, each marked signed or not yet signed.
- Dispute bundles (`tunnelward-dispute/1`): `tunnelward audit dispute`
  writes one request's entry, the lines up to the checkpoint that signs
  it and the caller's receipt; `audit dispute verify` checks one
  offline with nothing but the gateway's public key.
- A read-only console at `/console` on the admin listener: readiness,
  connectors, dark targets, audit search, one request with its dispute
  bundle. Plain HTML with no script, behind the admin API's own check.
  `[admin] console_searches` caps searches running at once (2).
- `[audit] previous_keys`: the public keys that signed the log before a
  rotation, so the gateway can verify its whole log after a restart.
- `make a11y`: axe-core on every console page against WCAG 2.2 A and AA,
  light and dark, and a keyboard pass; run on every pull request.
- Conformance kit 1.0: permanent check ids (`TWC-001` to `TWC-006`) and
  a versioned JSON report, `tunnelward-conformance/1`
  (`docs/conformance.md`).
- rpms carry an OpenPGP signature when the release has a signing key;
  the release publishes the key beside them.
- The release workflow publishes the .NET package to NuGet, the Java
  SDKs with the new Testcontainers module to Maven Central, and the
  PKGBUILD to the AUR, each once its account and repository settings
  are in place (`docs/PACKAGING.md`). `scripts/winget-pr.sh` proposes
  a release's winget manifests.

### Changed

- `tunnelward conformance` names each check by its id, and its JSON
  report gains `format`, `spec`, `protocol`, `started_ms`, `target` and
  `passed`, and each outcome its `id` and `requirement`.

## [0.0.31] - 2026-12-08

### Added

- A five-minute quickstart, `docs/QUICKSTART.md`: a stdio MCP server
  behind `tunnelward dev`, a tool call through the tunnel, an agent
  connected, and the signed audit log checked. The gate runs it as
  written (`scripts/quickstart.py`).
- `tunnelward dev -- <command> [args]` puts a stdio MCP server behind
  the throwaway tunnel, one process per MCP session, as `--to` does an
  HTTP service.
- `examples/`: `hello-mcp`, a one-tool stdio MCP server on Python's
  standard library, and `gateway-and-connector`, a gateway and a
  connector from their own files with mutual TLS and a tool policy
  with its cases. The gate runs both (`scripts/examples.sh`).
- `.deb` and `.rpm` packages for x86_64 and aarch64, written in-house
  from the staged install (`scripts/pkg/`) and reproducible; an AUR
  `tunnelward-bin` PKGBUILD and winget manifests rendered from each
  release; a Nix flake building from source. `scripts/packages.sh`
  installs, runs and removes each in Debian, Fedora and Arch.
- The NuGet package and a Maven Central bundle for
  `tunnelward-receipt` and `tunnelward-blind`, built and checked by
  `scripts/sdk-packages.sh`, ready for the maintainer to publish
  (`docs/PACKAGING.md`).
- The Homebrew formula installs the manual page and completions.

### Fixed

- `tunnelward <command> --help` printed "unknown option '--help'" and
  exited 2; it prints the usage.

## [0.0.30] - 2026-12-08

### Added

- Manual chapter 10, a multi-region reference architecture: regions
  apart (a store per region, what that gives up) or one fleet across
  regions (one store), from how gateways, connectors and `[state]`
  behave; which parts are tested, and that no layout is tested across
  real regions.
- Splunk and Microsoft Sentinel content in `deploy/siem/`: a sourcetype
  and six saved searches for Splunk, a parser function and the same six
  analytics rules in KQL for Sentinel (refused-request bursts, identity
  mismatches, refused connector registrations, admin changes, shadow
  policy denials, high-risk requests). A test checks every field and
  class they name against the exported events; they are not tested in
  a running Splunk or Sentinel.
- The Helm chart renders Kubernetes Gateway API routes
  (`gatewayAPI.connectors`, `gatewayAPI.agents`): a passthrough
  TLSRoute for connectors, so mutual TLS still ends at the gateway, and
  an HTTPRoute for agents (or a passthrough TLSRoute with
  `tls.ingressSecret`). Off by default.
- `scripts/k8s-e2e.sh` runs the chart on k3s 1.37 (pinned by digest,
  approved for tests only) behind Traefik's Gateway API, with
  cert-manager 1.21 issuing the gateway's certificate and the
  connector's SVID from manual chapter 4's Certificate as written. The
  connector registers through the TLSRoute, an agent's request comes
  back through the HTTPRoute, and a new SVID from cert-manager is
  loaded without a restart.
- Manual chapter 9's Keycloak walkthrough is tested against Keycloak
  26.8.2 (`scripts/identity-e2e.sh keycloak`, image pinned by digest,
  for tests only): a realm set up as the chapter says issues
  client-credentials tokens that go through `[agents]` as a gateway
  loads it; the token with the scope is accepted and names its client,
  one without it is refused.
- `scripts/oidc-live.sh entra|okta` runs the same check against your
  own Entra ID tenant or Okta org, from client credentials in the
  environment. A gateway loads Entra ID's published key set, tested
  live.
- `scripts/skew.sh`: the previous release's published binary, checked
  against its `SHA256SUMS`, and this build carry a request both ways
  (old connector with the new gateway, new connector with the old
  gateway). Manual chapter 7 states the window: one release apart.

### Fixed

- The OCSF export carries a request's risk score and signals
  (`unmapped.risk`, `unmapped.risk_signals`), which it dropped before.

## [0.0.29] - 2026-12-08

### Added

- Connector SVIDs from Vault or OpenBao: `[identity.vault]` has a PKI
  role sign the connector's request at `POST /v1/<mount>/sign/<role>`,
  so the key never leaves the connector, and renews two thirds into
  each certificate's life with a new key, like enrolment. The token
  comes from `token_file` (a Vault Agent sink) or `VAULT_TOKEN`;
  `namespace` and `ttl` are optional. The role takes the SPIFFE ID from
  the request (`use_csr_sans=false`), limited by `allowed_uri_sans`.
- `scripts/identity-e2e.sh vault|openbao|spire` and a CI job run the
  connector's identity sources against real servers, pinned by digest
  and used for tests only: Vault 2.2 and OpenBao 2.7 (an SVID accepted
  by a gateway trusting only the PKI root, renewed with a new key, an
  ID in another trust domain refused), and a SPIRE 1.16 server and agent
  (the Workload API's SVID accepted by a gateway trusting SPIRE's
  bundle, then replaced as the agent rotates it).
- Agents' tokens from Okta and Entra ID: scopes are read from `scp`
  (an array, or space-separated) when a token has no `scope`, and the
  agent from `cid` (Okta) or `appid` (Entra ID v1) after `client_id`
  and `azp`. Tokens with `scope` are read as before.
- Manual chapter 9, agents' tokens from Keycloak, Entra ID and Okta,
  and in chapter 4 the Vault and cert-manager ways to give a connector
  its SVID. The provider walkthroughs and the cert-manager manifest are
  not tested against live services; the claim handling and the
  connector's pickup of a renewed Kubernetes Secret are.
- SLSA Build Level 3: release binaries are built, packaged and attested
  in the reusable workflow `.github/workflows/build.yml`, whose
  identity the provenance carries; `gh attestation verify
  --signer-workflow` checks it.

### Fixed

- A connector reading the SPIFFE Workload API failed at start when the
  agent refused it ("no identity issued"), as SPIRE does until it has
  synced the workload's registration entry. It now tries again within
  its 10 s, backing off from 250 ms to 2 s, and reports the last error
  if no SVID comes.
- A connector reading its SVID from files missed a replacement written
  within one tick of the filesystem's clock (ext4's is coarse), since
  it compared modification times only; a Kubernetes Secret's atomic
  update can do that. It now compares each file's device and inode
  too, on Unix.

## [0.0.28] - 2026-12-08

### Added

- OpenVEX statements: `docs/security/vex/statements.json` says, for each
  advisory Tunnelward has dealt with, whether a release is affected,
  and `scripts/openvex.sh <version>` turns them into the release's
  OpenVEX 0.2.0 document, `tunnelward-<version>.openvex.json`, for the
  crate and the container image. `scripts/vex-check.sh`, in the gate,
  fails on an invalid statement, on an advisory the CHANGELOG names
  without one, and on a `deny.toml` ignore without a `not_affected`
  reason.
- The release signing keys are published in
  `docs/security/allowed_signers`, so anyone can check a tag with
  `git verify-tag`; `scripts/signers-check.sh`, in the gate and the
  release preflight, checks every release tag against the file.
- `scripts/release-build.sh`: the release build with the checkout,
  `CARGO_HOME` and the toolchain mapped to fixed paths, so the binary
  carries no builder path. `scripts/reproduce.sh --remap` now builds
  with it, and two builders give identical binaries on
  aarch64-apple-darwin.
- `SECURITY.md` states the coordinated disclosure policy (90 days or a
  fixed release, an advisory and CVE, credit, safe harbour for good-faith
  research) and how to verify a release; tunnelward.com publishes the
  same contacts as `security.txt` (RFC 9116).

- Releases are checked by a second builder: release.yml's `reproduce`
  job rebuilds the Linux musl binary on a fresh runner and stops the
  release unless its digest matches the build job's. The build jobs use
  `scripts/release-build.sh` on a pinned toolchain (1.100.0), and the
  release attaches the OpenVEX document.
- CI runs the .NET SDK's checks (a `dotnet` job: receipts, the blind
  helper, Ed25519 and X25519 against aws-lc) and the Java receipt
  verifier.

### Changed

- The release preflight also runs the version and signers checks.
- `scripts/dotnet-linux.sh` pins the .NET SDK image by digest.


## [0.0.27] - 2026-12-08

### Added

- The .NET SDK (`sdk/dotnet`, package `Tunnelward`, .NET 10, no NuGet
  dependency): `Receipt.Verify` checks a `tw-receipt` offline with the
  same four verdicts as the other verifiers. ML-DSA-65 comes from the
  platform (Windows, or Linux with OpenSSL 3.5); where it is missing,
  macOS included, `Receipt.IsSupported` is false and `Verify` refuses
  rather than check half the signature. .NET has no Ed25519, so the SDK
  verifies it itself, a port of RFC 8032's reference code (ADR 0018).
- `crates/tw-audit/tests/sdk_ed25519.rs`: the SDK's Ed25519 against
  aws-lc's on 64 keys, seven tamperings of each and five small-order
  and malformed-key edge cases; aws-lc decides every verdict.
  `sdk_receipts.rs` runs the .NET verifier on the same 11 receipts as
  the TypeScript and Java ones. `scripts/sdk-interop.sh` runs both, the
  receipt check in a Linux container on macOS (`scripts/dotnet-linux.sh`).
- Gateway-blind mode in the .NET SDK (experimental): `Blind.SealCall`
  seals a `tools/call`'s arguments to a connector's X-Wing key and
  `Blind.OpenAnswer` opens the answer, interoperating with the Rust
  connector side. ML-KEM-768 and SHA3-256 come from the platform; .NET
  has no X25519, so the SDK computes it, constant time, a port of
  TweetNaCl's ladder (ADR 0018). `crates/tw-crypto/tests/sdk_x25519.rs`
  checks it against aws-lc on RFC 7748's vectors and on random and
  edge inputs.
- One version for the whole ecosystem: `scripts/version-check.sh`, in
  the gate, fails when any crate (the fuzz crate included), the Helm
  chart, the operator's image, the citation or an SDK manifest differs
  from the workspace's version. The .NET version now lives in
  `sdk/dotnet/Directory.Build.props`, and the fuzz crate moves from
  0.0.0 to 0.0.27. The tunnelward.com website carries the same
  version from this release.

### Fixed

- The control plane's role test waits for its audit log to hold the
  publish and the rollback instead of reading it once: the sink writes
  on its own thread, and the MSRV job's read came first. Reproduced with
  a 50 ms writer delay, which every CLI and gateway test now passes.

## [0.0.26] - 2026-12-08

### Security

- `serde_json` 1.0.157 (was 1.0.154), fixing RUSTSEC-2026-0649 (a
  `RawValue` read from a `Map` skipped JSON validation) and
  RUSTSEC-2026-0650 (crafted input could exhaust the stack past the
  128-level nesting limit). The gateway parses JSON from agents, so the
  second applied to untrusted input. The workspace now requires 1.0.157,
  so no affected version can resolve.

### Added

- Signed-receipt verification in the TypeScript and Java SDKs
  (`sdk/typescript/receipt`, `sdk/java/receipt`). A caller checks a
  `tw-receipt` offline with nothing but its runtime: Node 24.7 or later,
  or JDK 25 or later. Both check the composite signature (Ed25519 and
  ML-DSA-65, both must verify), the format version and the key id, and
  report the same four reasons as `tunnelward receipt verify`.
- `crates/tw-audit/tests/sdk_receipts.rs` runs both verifiers against
  receipts the Rust side issues: a good one, a changed byte, another
  key, a cut signature, a forged ML-DSA half, a forged Ed25519 half, a
  lying key id, version 2, a payload that is not JSON and two kinds of
  garbage. `scripts/sdk-interop.sh` runs it.
- Admin API `POST /policy/reload`: checks the gateway's file again and
  swaps in its certificates, policy and attestation rules at once,
  rather than at the next `reload_secs`; 409 with the problems and the
  running configuration kept when the file fails its checks.
- Admin API `POST /keys/rotate`: the running gateway signs its audit
  log and receipts with the key `[audit] key` now names. Lines already
  queued are checkpointed with the old key first, so each key signs an
  unbroken run and `audit verify` takes both public keys; refused when
  the file still names the key in use. Embedders receive both actions
  on `AdminConfig::actions` and answer them.
- `[[providers.routes]]`: a route's own `on_invalid` for failing Web Bot
  Auth signatures, so one route can refuse (`TW-I010`) while the
  gateway downgrades, or the other way round. Without it, nothing
  changes.
- `tunnelward man` prints the manual page (roff) and `tunnelward
  completions bash|zsh|fish|powershell` a completion script, both
  generated from the help text, so a command added there appears in
  both. No new dependency.
- `GNUmakefile`: `make install` and `make uninstall` honour `PREFIX`
  and `DESTDIR` and install the binary, manual page, completions and
  licence texts. `scripts/install-smoke.sh`, in the gate, stages an
  install, runs the binary from it and checks uninstall leaves nothing.
- `docs/ARCHITECTURE.md`: the two connections, the order the ingress
  checks a request in, the crates with their licences and dependencies,
  where state lives and the trust boundaries.
- `SUPPORT.md`, `CITATION.cff`, issue templates (bug, feature, and a
  link to private vulnerability reporting) and a pull request template.
- `scripts/docs-check.sh`, in the gate and the release preflight: the
  files above exist, `CITATION.cff` names the workspace version, and
  every relative link in a tracked Markdown file resolves (173 today).
  It reads no network, so links to other sites are not checked.
- Alerts and runbooks: the Helm chart's `prometheusRule.enabled=true`
  renders a `PrometheusRule` with seven alerts (gateway down, no
  connectors, error budget burn over two windows, slow requests,
  requests waiting, a stuck drain, dropped spans). They defend a
  per-route availability objective (99.5% without a 5xx) and latency
  objective (99% within 1 s), both chart values. Each alert links its
  page in `docs/runbooks/`. `docs-check.sh` fails on an alert without a
  runbook or a runbook without an alert; `helm-check.sh` fails when an
  alert names a metric the running gateway does not export.
- `scripts/reproduce.sh [--remap] [<commit>]`: builds the release binary
  twice, from two checkout paths with two empty `CARGO_HOME`s, and
  compares the digests. Today's release recipe does not reproduce: the
  binary embeds the builder's checkout, `CARGO_HOME` and toolchain paths
  (303 of them, home directory included), and on macOS the linker's
  `LC_UUID` follows the target directory's path. `--remap` adds
  `--remap-path-prefix` for all three and one fixed target directory,
  and with it the two digests match (aarch64-apple-darwin, rustc
  1.100.0). The release workflow does not use it yet.

### Changed

- The roadmap moves by two releases: 0.0.25 carried only dependency and
  CI fixes, and 0.0.26 carries the receipt verifiers. The .NET SDK is
  planned for 0.0.27, supply chain for 0.0.28, and tool trust for
  0.0.33 to 0.0.38; the threat model's planned versions follow.

## [0.0.25] - 2026-12-06

### Security

- `cross-spawn` 7.1.1 (was 7.0.6) in the MCP conformance harness
  (`scripts/mcp-conformance`), fixing GHSA-ghv9-86vm-4v8m (critical),
  GHSA-m6qr-m48x-3xhh and GHSA-w3gc-668g-rf8f (high). An npm override
  keeps any earlier version from resolving. The harness is a test
  image, not part of the gateway or connector.

### Changed

- `kyberlib` 0.0.21 (was 0.0.18), still a test dependency of
  `tunnelward-crypto` only. No other package moves in `Cargo.lock`, and
  the X-Wing known-answer and ML-KEM differential tests pass on it.
- `rustls` 0.23.48 (was 0.23.46). `supply-chain/audits.toml` now trusts
  Joe Birr-Pixton (ctz), a rustls maintainer who published this release,
  for `rustls`, alongside Daniel McCarney (cpu). He is already trusted
  for `rustls-webpki`.
- `http` 1.6.0 (was 1.5.0).
- `pin-project-lite` 0.2.19: 0.2.17 was yanked, which failed `cargo deny`'s
  yanked-crate check on `main`.
- CI: `taiki-e/install-action` 2.90.12 (was 2.90.9; Dependabot #33 and #37).
- `cargo vet` runs again without `--locked`: since the workspace crates
  are on crates.io, it needs a `policy.<crate>.audit-as-crates-io = false`
  entry for each of the 12, which `supply-chain/config.toml` now has.

### Fixed

- The required `cla` check runs again. Since 2 December 2026 GitHub
  blocks `pull_request_target` on public repositories unless an Actions
  event policy allows it, so the CLA workflow failed to start and every
  pull request stayed blocked. A repository Actions policy now allows
  `pull_request_target` and `issue_comment` for `.github/workflows/cla.yml`
  only; every other workflow keeps the default block.
- The approval test waits for the audit log to hold the approval
  instead of reading it once: the sink writes on its own thread, and on
  Windows the read could come first.

## [0.0.24] - 2026-11-29

### Added

- The external security review's brief: `docs/security/REVIEW-SCOPE.md`
  names the code under review (`tunnelward-crypto`, `-identity`,
  `-proto`), what to look at first (the in-house HPKE and X-Wing, then
  the enrolment CA's pre-authentication parsing), what is already
  checked mechanically and the known limitations.
  `docs/security/THREAT-MODEL.md` lists 20 threats, each with its
  control and the test that enforces it, or the release it is planned
  for, including tool poisoning, rug pulls, tool squatting, injection
  through results, delegation confusion and credential exposure.
- Three fuzz targets, replayed and fuzzed in CI with the others: the
  enrolment CA's signing-request reader (`csr`), the certificate readers
  renewal uses (`certificate`) and gateway-blind mode's open (`blind`).
- Each release now carries its SLSA provenance as an asset,
  `tunnelward-<version>.intoto.jsonl`, so an asset can be checked
  offline: `gh attestation verify <file> --owner sebastienrousseau
  --bundle tunnelward-<version>.intoto.jsonl`.
- The user manual (`docs/manual/`, eight chapters by task), and
  migration guides from Cranker and from Cloudflare Tunnel
  (`docs/migration/`).
- `GOVERNANCE.md` (who decides, which changes need a proposal and an
  ADR first, and how proposals reach the maintainer), `ROADMAP.md`, and
  the support policy in `docs/POLICIES.md`: latest release only until
  0.1.0, then public LTS lines with 12 months of security fixes.
- Compliance mapping pack v1 (`docs/compliance/MAPPING.md`): Tunnelward's
  controls against DORA, ISO/IEC 27001:2022, NIST SP 800-53 Rev. 5 and
  the SOC 2 criteria, with evidence for each, what the deployer must
  provide, and the known gaps. It is not a compliance claim and has not
  been reviewed by an auditor.

### Fixed

- Reading a certificate's validity no longer panics on a time field
  holding non-ASCII text, or (in builds with overflow checks) on day 00
  of March (`tunnelward-identity`): both are refused, as any malformed
  time is. Found by the new `certificate` fuzz target. Not
  reachable from untrusted input: the gateway's renewal endpoint has
  webpki verify a presented SVID against its CA first, and the other
  callers read certificates the connector or gateway already holds.
- The tool-list guard's refusal carries `data.tw_error` `TW-C009`, so a
  client can tell it from a policy denial (`TW-P001`), which uses the
  same JSON-RPC code (-32001). `TW-C009` is in `docs/errors.md`.
- `SECURITY.md` described a v0.0.1 skeleton and pointed at a threat
  model outside the repository; it now covers what is published and
  links the threat model.

### Changed

- `CONTRIBUTING.md`: a new dependency needs the maintainer's approval
  of that named dependency before the code that needs it is written.
- Dependencies: `h2` 0.4.21, `hyper` 1.13.0, `toml` 1.2.3 and
  `toml_parser` 1.1.7; GitHub Actions `taiki-e/install-action` 2.90.9,
  `github/codeql-action` 4.39.5, `sigstore/cosign-installer` 4.1.4 and
  `ossf/scorecard-action` 2.6.0. `rand_core` stays on 0.6, the version
  kyberlib uses (0.10 would no longer satisfy kyberlib's RNG traits in
  the ML-KEM differential test); Dependabot now proposes only its patch
  updates.

## [0.0.23] - 2026-11-28

### Added

- The connector reports its MCP server and guards its tool list (spec
  G3, ADR 0017). With `[register.describe]` it asks its server for
  `initialize` and every page of `tools/list` before registering, over
  Streamable HTTP or the stdio bridge, and sends the name, version and
  a digest of the tools in `Register.mcp`, so a route's attestation
  rule now checks the version. Every `initialize` and `tools/list`
  answer is then read on its way to the agent: a new or rewritten tool,
  or another server or version, is replaced with a JSON-RPC error
  (-32001), in normal and gateway-blind mode. `on_change = "block"`
  (the default) keeps refusing until a restart; `"reregister"`
  registers again so the gateway admits the change afresh. The
  registration audit entry records `server`, `server_version` and
  `tools_digest`. `tunnelward-connector`: `Described`, `Pinned`,
  `OnChange`, `Forward::describe`, `Forward::with_pinned`,
  `StdioBridge::describe`, `StdioBridge::with_pinned`.
- Shadow mode for the tool policy: `shadow = ["/mcp/payments"]` in a
  policy file forwards what the policy would deny on those paths and
  records why in the audit entry (`would_deny`, also in the OCSF
  export). A high-impact tool still needs its idempotency key and
  approval. `PolicyEngine::shadowed` and `PolicyEngine::high_impact`
  have defaults, so other engines keep working.
- Graceful shutdown on SIGTERM and SIGINT (Ctrl-C on Windows). The
  gateway reports not ready, stops accepting, drains every connector
  connection for `[listen] drain_secs` (30 by default) and exits 0;
  the connector sends GOAWAY, gives requests 30 s and exits 0. The Helm
  chart sets `terminationGracePeriodSeconds: 45`.
  `Gateway::drain_all`.
- `tests/cranker.rs`: the five defect classes of the mu-cranker-router
  audit as Tunnelward tests (M1's exit criterion): dark host bypass,
  per-domain leak, header floods from agents and connectors, a stream
  cut part-way, and the wait queue's order.
- `tests/ml_kem_differential.rs`: aws-lc-rs's ML-KEM-768 against
  kyberlib on every run: 2,000 encapsulations each way, 500 tampered
  ciphertexts rejected to the same secret, and kyberlib encapsulating
  to aws-lc-rs's keys.
- `scripts/passmcp-check.sh` (passmcp on every MCP server the
  repository ships or serves, directly and through the tunnel) and
  `scripts/mcp-conformance.sh` (the MCP project's conformance suite,
  directly and through the gateway, with the same result required),
  both run before every release.
- The release attests the crate SBOM to the container image
  (`cosign verify-attestation --type cyclonedx`).

### Fixed

- A request with an `Origin` no CORS rule allows is refused with 403
  (TW-I007), not only a preflight: a simple POST from a page reached the
  gateway through DNS rebinding.
- A freed slot goes to the request that has waited longest; a request
  arriving at that moment could take it ahead of the queue.
- The stdio bridge answers a notification with an empty 202 (it sent
  a newline).
- The `stdio-echo` example refuses an unknown tool or a missing name
  and declares its description, schemas and annotations.

### Changed

- New dependencies, approved by name (docs/POLICIES.md):
  `signal-hook-registry` 1.4.8 and `errno` 0.3.15, through tokio's
  `signal` feature (101 third-party packages, from 99). `rand_core` 0.6
  becomes a direct dev-dependency of `tunnelward-crypto`.

## [0.0.22] - 2026-11-28

### Added

- Gateway-blind mode, experimental (spec G4, ADR 0016). An agent seals
  a `tools/call`'s arguments to the connector's X-Wing public key with
  HPKE (RFC 9180: X-Wing, HKDF-SHA256, AES-256-GCM); the method, tool
  name and id stay in the clear, so the gateway still routes, applies
  policy and rate limits, and audits the call, but cannot read the
  arguments or change them (the tool name is bound into the
  ciphertext). The connector opens the call, forwards it to its server
  and seals the answer under a key from the same HPKE context. With
  `require`, an unsealed `tools/call` never reaches the server.
- `tunnelward-crypto`: `hpke` (RFC 9180 base mode), `xwing`
  (draft-connolly-cfrg-xwing-kem-11) and `blind`, written here over
  aws-lc-rs and checked against RFC 9180's vectors and the draft's
  known answers. `tunnelward-mcp::blind`: the JSON wire format.
  `tunnelward-connector`: `Forward::with_blind`.
- The connector file's `[blind]` (`experimental`, `key`, `require`,
  `max_body`), and `tunnelward blind keygen --out <file>`, which writes
  the key owner-only and its public key to `<file>.pub`.
- Agent helpers on standard libraries: `sdk/typescript/blind` (Node
  24.7 or later; browsers through kyberlib-wasm, not yet tested in a
  browser) and `sdk/java/blind` (JDK 25). `scripts/sdk-interop.sh`
  checks both against the Rust connector side; CI runs the Java half.

### Changed

- `kyberlib` 0.0.18 is a test dependency of `tunnelward-crypto`, with
  `rand_core` 0.6, approved by name (docs/POLICIES.md); neither reaches
  a release build.

## [0.0.21] - 2026-11-27

### Added

- A Kubernetes operator alpha (ADR 0015), `tunnelward operator`, from
  the same binary and image as the gateway. Every 10 s it reads three
  namespaced custom resources in `tunnelward.satellion.com/v1alpha1`:
  `TunnelwardGateway` (image, replicas, TLS and admin Secrets, extra
  gateway configuration), `ConnectorBinding` (a SPIFFE identity owning
  routes, rendered as `[[connectors.owners]]`) and `RoutePolicy` (the
  tool policy file). It renders the gateway file, checks it and the
  policy with the gateway's own parsers, and applies the ConfigMap,
  Deployment and Services the Helm chart writes, owned by the
  `TunnelwardGateway`; a change rolls the pods. A change that fails a
  check leaves the running gateway as it is, and the resource says why
  in its status (`Accepted`, `Bound`, `Ready`).
- `deploy/operator`: the CRDs, and the operator's service account, role
  and Deployment.
- `scripts/operator-e2e.sh`, the operator end to end against a real
  cluster (DEVELOPMENT.md); CI does not run it.

## [0.0.20] - 2026-11-27

### Added

- Audit export to a SIEM (ADR 0013): `[audit.export]` sends each audit
  entry, as its OCSF 1.3.0 event, to syslog (RFC 5424 framed by octet
  counting, over TLS; plain TCP only to loopback) and to OTLP logs
  (`<endpoint>/v1/logs`). A bounded queue drops and counts rather than
  slow the log, and the log file stays the record. The gateway and the
  control both read it. `tunnelward-audit` gains the `Forward` hook;
  `tunnelward-gateway` gains `Forwarder` and its settings.
- Out-of-band approval of high-impact calls (FR-17, ADR 0014):
  `[approval]` makes every call to a `high_impact` tool wait for a
  person's approval of exactly that call (the agent token's subject and
  client, the path, the tool and the arguments). The agent gets MCP's
  URL-elicitation error (-32042, `TW-P006`); the approver signs in at
  their OIDC provider (authorization code with PKCE) on a page the
  gateway serves, and may approve their own agent's calls or, in an
  approver group, anyone's. The approved call runs once; a changed one
  needs its own approval. Approvals live in the shared state, so any
  gateway honours them, and each decision is an admin entry in the
  audit log. New error ids `TW-P006` to `TW-P008`.
- `tunnelward crypto report --admin <addr>`: each connector
  connection's TLS version, key exchange, cipher suite and certificate
  key, and how many used a hybrid post-quantum key exchange. The admin
  inventory carries the same as `tls` on each connection;
  `tunnelward-identity` gains `key_algorithm`.
- `docs/DPIA.md`, a template for the data protection impact assessment.

### Changed

- `RequestInfo` carries the agent token's subject (`subject`).
- The Kubernetes operator, planned for this version, moves to 0.0.21,
  where it is the one item and is tested against a real cluster.

## [0.0.19] - 2026-11-27

### Added

- A control plane alpha (ADR 0012), `tunnelward control --config
  control.toml`, with `tunnelward control keygen` for its signing key.
  Operators call its API with OIDC access tokens from the issuers in
  `[operators]` (the keys of a gateway's `[agents]`). A role comes from
  a token claim (`groups` by default): `viewer` lists bundles and the
  fleet, `operator` also publishes a tool policy, `admin` also rolls
  back. A policy is checked as a gateway checks a policy file, then
  published as the next version of a bundle signed with a composite
  ML-DSA-65 + Ed25519 key and kept in `<dir>/bundles/<version>.json`;
  the control refuses to start if one of those files no longer verifies.
- `[control]` in the gateway file: the gateway asks the control's fleet
  listener for the newest bundle over mutual TLS, presenting its SPIFFE
  certificate, and applies it only if it verifies under the control's
  public key, is newer than the one running, and its policy checks.
  Until the first bundle the gateway denies every call. `[control]` and
  `[policy]` cannot be used together.
- The control's audit log records each publish and rollback as an admin
  entry naming who made it: `AdminEntry` gains `actor`, mapped to
  `actor.user.uid` in the OCSF export.
- `AgentAuth::bearer` and `Caller` in `tunnelward-gateway`: the bearer
  token check of the ingress, for another API, with the token's subject
  and its other claims. `https_get_as` fetches with a client
  certificate.

### Changed

- SIEM forwarding (syslog, OTLP logs) and out-of-band approval for
  high-impact tools (FR-17), planned for this version, move to 0.0.20.

## [0.0.18] - 2026-11-27

### Added

- Connector registrations in the audit log (FR-10). Every registration
  the gateway decides is a `registration` entry in the hash-chained
  log: `accepted`, `refused` (with the `TW-R` error id and the reason
  sent to the connector) or `failed` (accepted, then the HTTP/2
  connection failed). Each entry holds the SPIFFE ID the client
  certificate proves next to the one the frame claims, the connector
  id, the routes and domains claimed, the address as a pseudonym, and
  the SHA-256 of the attestation an admission used (FR-5, ADR 0009).
  Only connections that complete mutual TLS reach a decision, so a
  source without a certificate cannot write to the log. `tunnelward
  audit export` maps a registration to an OCSF Authentication event
  (class 3002).

- A dependency gate in `cargo xtask ci`: `.dependency-baseline` lists
  the 97 third-party crates in `Cargo.lock` and may only shrink, so a
  new dependency, or an update that pulls in a new transitive crate,
  fails the build (`scripts/deps-baseline.sh`, `~/Code/AGENTS.md`
  section 11).

### Changed

- New capabilities are built in this repository, not taken from new
  dependencies. QUIC for connectors, HTTP/3 for agents and the
  Kubernetes operator moved later: `quinn` and `h3` would add 20 crates
  and `kube` more, so each waits for an in-house design.

## [0.0.17] - 2026-11-27

### Added

- A conformance kit (alpha), in a new published crate,
  `tunnelward-conformance` (MIT OR Apache-2.0), and the command
  `tunnelward conformance`. It connects to a gateway as a connector and
  runs six checks: a connection without `tw/1` is refused, bytes that
  are not a frame are answered `Malformed` (`TW-R001`), a length prefix
  over the limit is refused before any body is sent, an unknown protocol
  version is answered `UnsupportedVersion` (`TW-R002`), a SPIFFE ID that
  is not the certificate's is answered `IdentityMismatch` (`TW-R003`),
  and a valid registration is accepted and followed by the gateway's
  HTTP/2 preface. Text or JSON (`--format json`); the command fails
  unless every check passes. The SPIFFE ID is read from `--cert`.
- A Helm chart, `deploy/helm/tunnelward`, for the gateway: the
  distroless image, non-root, read-only root filesystem, every
  capability dropped. It takes the connector TLS Secret (renewals reach
  the gateway's reload) and the admin token from Secrets, an optional
  ingress TLS Secret, extra gateway TOML in `config`, and an optional
  ServiceMonitor. Releases push it to
  `oci://ghcr.io/sebastienrousseau/charts/tunnelward`, signed with
  cosign. `make helm` (and CI) lints it, renders its gateway file, runs
  a gateway from that file and passes the conformance kit against it.
- A Testcontainers module for Java, `sdk/java/testcontainers`
  (`io.github.sebastienrousseau:tunnelward-testcontainers`, MIT OR
  Apache-2.0, not yet on Maven Central): `TunnelwardGatewayContainer`
  and `TunnelwardConnectorContainer` with a throwaway PKI, so a test
  sends agent requests through a real gateway and connector to a
  service in another container. CI runs its tests against an image of
  the commit.

### Changed

- QUIC for connectors and HTTP/3 for agents, planned for this version,
  moved later: `quinn` and `h3` bring 17 crates that `cargo vet` does
  not yet cover, and trusting their publishers is the maintainer's call.

### Fixed

- `DEVELOPMENT.md` installs `reuse[charset-normalizer]`: plain
  `pipx install reuse` gives a `reuse` that fails at start on Python
  3.15 without libmagic.

## [0.0.16] - 2026-11-26

### Added

- A risk score for every request (FR-16, ADR 0011), in a new published
  crate, `tunnelward-risk`. With `[risk]` in the gateway's file (or
  `IngressConfig::risk`) each request is scored 0 to 100 before the
  policy decides: velocity per client (else address), per tool and per
  IP prefix (/24, /48), counted in the shared store so it holds across
  gateways; drift, a step between tools the client has never taken,
  which stays on it for the window; canary tools and canary records.
  Impossible travel and first-seen ASN need IP data and are not built.
  A policy rule matches by score (`risk = 70`). A canary refuses the
  call and ends the client's and the MCP session's access for an hour
  (`TW-I013`). Observers get `on_alert` at the threshold (70); the audit
  entry carries `risk` and `risk_signals`. Store keys are SHA-256
  digests, never addresses.
- Telemetry without the OpenTelemetry SDK (ADR 0010): `/metrics` adds
  requests by route and status class and a duration histogram per
  route, with exemplars when scraped as OpenMetrics; with `[telemetry]`
  (or `IngressConfig::otlp`) a span per request goes to a collector as
  OTLP/HTTP JSON, `https://` or `http://` on loopback, continuing the
  client's `traceparent` and naming the gateway's span as the parent the
  connector sees. Export never holds up a request: a full queue drops
  and counts.
- `deploy/grafana/tunnelward.json`, a dashboard for those metrics.
- `RequestInfo` gains the request's `trace`, `route`, `tls_group` and
  `risk`.

### Fixed

- The attestation limits from 0.0.15 were fixed constants, against the
  rule that every limit is configurable. They are now `Limits` in
  `tunnelward-attest` and keys in `[attestation]`: `max_signatures` (8),
  `future_skew_secs` (300) and `max_revoked` (100,000), defaults
  unchanged. An envelope's signatures are counted before any is decoded,
  and the envelope is read in one pass instead of being buffered first.
  This landed on main after the v0.0.15 tag.

## [0.0.15] - 2026-11-26

### Added

- Admission by passmcp attestation (FR-5, ADR 0009), in a new published
  crate, `tunnelward-attest`. A route listed under `[attestation]` in
  the gateway's file (or `Config::attestation`) admits a connector only
  when its register frame carries a passmcp statement: an in-toto
  statement in a DSSE envelope, bare or inside a Sigstore bundle as
  `cosign attest-blob --statement` writes it, signed by an ECDSA P-256
  or Ed25519 key the gateway trusts. The statement is checked as
  passmcp checks it, then held to the route's rule: about one of the
  route's targets, at most `max_age_days` old (default 30), at most
  `max_fail` failed checks (default 0), the `require`d checks passed,
  and `min_score` when set. When the connector reports its MCP server
  and the statement names one, name and version must match. Refusals
  are `TW-R006` (none sent) and `TW-R007` (with the reason).
- Revocation: `[attestation] revoked` names a file of statement digests.
  When it changes, the gateway drains every connection admitted with a
  statement it now lists; `Gateway::set_admission` does the same for an
  embedded gateway.
- The connector file's `[register] attestation` (and
  `Config::attestation_file`) names the bundle to present. It is read at
  every registration, so a statement renewed by CI is sent at the next
  lease without a restart; a file that cannot be read is `TW-C008`.
- `tunnelward attest verify` checks a bundle offline with `--key`, or
  with `--config` and `--route` to print the gateway's decision, and
  prints the statement digest a revocation file names.
- Test vectors: passmcp's own statement fixture signed by cosign 3.1.4
  (confirmed with `cosign verify-blob-attestation`) and by openssl with
  Ed25519, regenerated by `scripts/gen-attest-vectors.sh`.

### Fixed

- The stdio tests in `tunnelward-connector` and `tunnelward` failed
  under Cargo 1.100, which runs test binaries from a deeper directory;
  they now find the `stdio-echo` example under either layout.

### Changed

- Dependencies: `bytes` 1.12.2, `cbor4ii` 1.2.5, and the
  `taiki-e/install-action` and `sigstore/cosign-installer` actions
  (Dependabot #17 and #18).

## [0.0.14] - 2026-11-10

### Added

- The audit log (FR-15, FR-18, ADR 0008), in a new published crate,
  `tunnelward-audit`. With `[audit]` in the gateway's file (or
  `Config::audit`), every ingress request and every admin dark or drain
  action is written to a JSON Lines file in which each line names the
  SHA-256 of the line before. Every 1,000 lines or 60 seconds, and when
  the gateway stops, a checkpoint line signs the chain's head with a
  composite ML-DSA-65 + Ed25519 key. An entry records the request id,
  method, host and path (never the query string), the caller as the
  gateway knew it (OAuth client, provider, evidence level, mismatches),
  the MCP calls with a SHA-256 of each call's arguments, the SHA-256 of
  the request and response bodies, the decision, status, size and time.
  When the writer cannot keep up, entries are dropped rather than
  holding up requests, and a gap line records how many.
- Pseudonyms by default (FR-18, D7): the client address and the SHA-256
  of a client certificate are written as HMAC-SHA-256 pseudonyms under a
  key the operator keeps, and admin targets naming an address are too.
  `raw_days` (1 to 30) keeps the raw values in a file beside the log,
  pruned to the window daily, so pruning never breaks the chain.
- Signed call receipts (FR-15): with `receipts = true`, every answer
  carries `tw-receipt`, a composite signature over the request id,
  method, host, path, caller, calls, request digest, decision and
  status. Signing one took 90 to 100 µs and checking one 66 to 71 µs
  in a release build on the development laptop, and the header is about
  5 KB, so receipts are off by default. `cargo xtask bench` now measures
  them too.
- `tunnelward audit keygen` (a signing key and a pseudonym key),
  `audit verify` (chain, order and checkpoints, naming the first line
  that fails and how many lines after the last checkpoint are
  unsigned), `audit export` (each entry as an OCSF 1.3.0 HTTP Activity or
  API Activity event) and `receipt verify`.
- `tunnelward dev --audit <key>` logs to `audit.jsonl` beside the key,
  with receipts and a checkpoint after every line.

### Changed

- Unpadded base64url moved from the gateway into `tunnelward-audit`
  (`tunnelward_audit::b64`), which receipts and the gateway share.
- RFC 3161 anchoring of checkpoints, planned for 0.0.14, is left for a
  later version: verifying a timestamp token needs a DER and CMS parser
  that is either about ten new dependencies or new code of our own, a
  choice made on its own (ADR 0008).

- The MCP reference server for the stdio bridge's CI check is installed
  with `npm ci` from a committed lockfile
  (`scripts/stdio-reference/`), so it and every dependency are pinned
  by hash. This landed on main after the v0.0.13 tag, closing
  Scorecard's PinnedDependencies alert.

## [0.0.13] - 2026-11-10

### Added

- The stdio bridge (FR-6): a connector can serve a local MCP server that
  speaks JSON-RPC over stdio, as MCP Streamable HTTP through the tunnel.
  `[target] stdio = ["command", "args"]` (with optional `env`,
  `max_sessions`, `idle_secs`), or `StdioBridge` in the library. Each
  session gets its own process, started by `initialize` and named by
  `Mcp-Session-Id`. A POST's requests are answered with their responses;
  notifications get 202. A GET with `Accept: text/event-stream` streams
  what the server sends on its own, as numbered events, and a client
  that reconnects with `Last-Event-ID` gets what it missed. DELETE, the
  process exiting, or 10 idle minutes end a session, whose id then gets
  404. Sessions, message size and the replay buffer are bounded. The
  `stdio-echo` example is a small stdio server to try it with, and the
  tests run it end to end through a gateway. A CI job also runs the MCP
  project's reference server, `@modelcontextprotocol/server-everything`
  2.0.1, through the bridge: initialise, list and call tools, and
  receive its log messages on the event stream
  (`scripts/stdio-reference.sh`; the server runs in a container with no
  network).
- The first benchmark numbers against NFR-1 to NFR-3, in
  `docs/BENCHMARKS.md`, from `cargo xtask bench` (a new, unpublished
  `tunnelward-bench` crate using only the workspace's own dependencies).
  The gateway and tunnel add 125 to 160 µs at p50 to a 1 KiB MCP call
  (budget 500 µs). Counted on the heap, the gateway holds 58.9 KiB per
  idle connector connection (budget 64 KiB) and 25.8 KiB per request in
  flight (budget 16 KiB plus the 256 KiB stream window). The p99 latency
  and scaling across cores are not measured yet: the laptop used is too
  noisy for them.
- `scripts/unsafe-boundary.sh`, in `cargo xtask ci`: unsafe code is
  allowed only in the benchmark crate's counting allocator, which the
  memory figures need. Published crates still forbid it.

- Mismatches between claims and evidence (FR-14): a `User-Agent` or MCP
  `clientInfo` that names an AI provider (Claude or Anthropic, ChatGPT or
  OpenAI, by their published agent names) is checked against the
  provider the gateway saw, from published ranges or a verified
  signature. When it is another provider or none, the request carries a
  `Mismatch` (`RequestInfo::mismatches`), its evidence stays at the level
  the gateway established, and policy rules can match on it (`mismatch =
  true` in the policy file, `Rule::mismatch`), for example to forbid a
  script dressed as Claude. The plan's risk score is not built: no input
  for it exists yet.
- Kani proofs for the frame parser (`cargo xtask kani`, and a CI job on
  Kani 0.68.0): for every buffer up to 12 bytes and every limit, framing
  never panics, a frame's body lies within the buffer and the limit, and
  a request for more bytes never reaches past the limit, so reading a
  frame never allocates more than the limit plus the prefix; the length
  check refuses exactly the empty and the over-long frame. The framing
  step is split out of `decode` for this; the CBOR decoding after it
  stays covered by fuzzing and Miri.

### Fixed

- A request that arrived just after a connector registered could get
  404 `TW-S001` ("no connector serves this route"): the connector reads
  `Accept` before the gateway's side of the connection is ready and its
  routes are in the registry. A route whose connector is being admitted
  now makes the request wait, as for a busy or kept route, up to
  `max_wait`; an admission that fails wakes those requests at once.
  Seen once in CI on macOS (`a_gateway_and_a_connector_from_their_files_serve_a_request`).

### Documentation

- ADR 0006 records why the tool policy is an in-house engine before
  Cedar (126 unaudited crates) and when Cedar comes in; ADR 0007 records
  the composite ML-DSA-65 + Ed25519 signature format, why it is not the
  IETF LAMPS draft's encoding yet, and why leases and enrolment tokens
  are not signed.

## [0.0.12] - 2026-11-09

### Added

- State shared across gateways (ADR 0004): `Config::state` takes a
  `SharedState`, the one interface for replay caches, idempotency keys
  and rate counters. `InMemory` (the default) serves one gateway. Web
  Bot Auth nonces are recorded there, so a signature replayed to another
  gateway sharing the store is refused, and a store that cannot answer
  refuses the signature (fail closed). With a shared store the ingress
  rate limit is counted there, in windows of `burst / per_second`; if
  the store fails each gateway falls back to its share of the limit,
  `RateLimit::gateways` (fail open). Entries live for a time-to-live on
  the store's clock, so gateways need not agree on the time.
- `RedisState`, a shared store for any server that speaks RESP (Redis,
  Valkey and compatible services), over `redis://` or `rediss://` (TLS
  1.3), with a password kept out of the URL. Each operation is one
  command or one atomic script; a command has 2 s, and a dropped
  connection is reopened. The gateway file's `[state]` section sets it
  up (`url`, `password_env`, `ca`, `gateways`). A new CI job runs its
  tests against Valkey 9.1.
- Token replay defences (FR-13). A token bound to a DPoP key (RFC 9449,
  `cnf.jkt`) works only with the `DPoP` scheme and a proof signed by that
  key for this method, URL and token, issued within `dpop_window` (60 s);
  a copied token fails from another client. A token bound to a client
  certificate (RFC 8705, `cnf.x5t#S256`) is refused unless the connection
  presents it: `ClientAuth::AnyHolder` (`[ingress] client_certificates =
  true`) asks agents for a certificate, accepts any or none, and checks
  only that the client signed the TLS 1.3 handshake with its key, which is
  what the binding needs; the metadata then says
  `tls_client_certificate_bound_access_tokens`. `AgentAuth::token_rules` (`[[agents.paths]]`) can demand
  bound tokens on a path, and single use of each token's `jti`. Proof and
  token `jti`s are recorded in the shared state, so a replay to another
  gateway is refused too; when the store cannot answer the request gets
  503 `TW-I012`. The `DPoP` header is never passed to a connector, and
  the metadata lists `dpop_signing_alg_values_supported`. Verified
  against RFC 7638's example thumbprint.

- Tool policy (FR-4) in the new `tunnelward-policy` crate: rules that
  permit or forbid calls by agent (`client_id`), provider, path, JSON-RPC
  method, tool and least evidence; forbid wins, then permit, then the
  default (deny unless set). Before the rules, the D6 baseline: every
  call needs a valid token or a provider-range match, and a tool marked
  `high_impact` needs cryptographic evidence. Each request now carries
  its evidence level (`RequestInfo::evidence`, FR-14): cryptographic for
  a bound token or a verified Web Bot Auth signature, network for a
  provider-range match, declared otherwise. A denied JSON-RPC call gets a
  JSON-RPC error from the gateway (code -32001, `TW-P001`) and never
  reaches the connector; a batch with one denied call is held back
  whole; a JSON body the policy cannot read as JSON-RPC is refused, so a
  body the server reads differently cannot carry a call past it. The
  engine sits behind `PolicyEngine`, so Cedar can stand in once its
  dependencies are audited (126 crates today). The gateway file names a
  policy file in `[policy]`, read again when it changes
  (`Gateway::set_policy`), and `tunnelward policy test` runs a file of
  example calls against a policy.
- Idempotency keys on high-impact tools (FR-13): such a call needs an
  `Idempotency-Key`; the key is claimed in the shared state, a repeat
  gets the first answer (`tw-idempotent-replay: true`) without the tool
  running again, at this gateway or another, a repeat while it runs gets
  409 (`TW-P003`), and the key on another request 422 (`TW-P004`). When
  the first call's outcome is unknown, repeats get 502 (`TW-P005`) so the
  tool never runs twice to find out.

- Composite post-quantum signatures: `tunnelward_crypto::composite`
  signs with ML-DSA-65 (FIPS 204) and Ed25519 over the same
  domain-labelled message, and verifies only when both halves do, so a
  flaw in either algorithm alone does not let a signature be forged.
  Provider snapshots use it: `tunnelward providers keygen` makes a
  composite key and writes its public half to `<key>.pub`, which
  `[providers] key_files` names; a composite key accepts only a composite
  signature, so its post-quantum half cannot be stripped. Ed25519 keys
  made before 0.0.12 still sign and verify. ML-DSA-65 is checked against
  NIST ACVP vectors, kept with NIST's notice. The format is Tunnelward's
  own, not the IETF LAMPS composite draft's.

### Changed

- **Breaking:** `BotAuth::verify` is async and takes the request parts
  as a tuple and the `SharedState` to record nonces in. `ClientAuth` has
  an `AnyHolder` variant; `AgentAuth` has `token_rules`, `dpop_window`
  and `certificate_bound`; `Ingress::with_client_certificate` is new.
- `tunnelward providers keygen` makes composite keys and prints the
  paths of the key and its public half instead of a hex Ed25519 key. `RateLimit` has a `gateways`
  field (default 1).

### Fixed

- The release workflow's crates.io job passed cargo a bare `--exclude`
  when no crate of the version was published yet, and failed before
  publishing anything; v0.0.11 was published by hand.

## [0.0.11] - 2026-11-09

### Added

- Agent-side authorisation, per the MCP authorisation specification: with
  `IngressConfig::agent_auth` (`[agents]` in the gateway file) the
  gateway is an OAuth 2.1 resource server. Every request needs a bearer
  JWT access token from a listed issuer, signed with one of its keys
  (ES256, RS256, PS256 or EdDSA; never `none` or a shared secret), whose
  `aud` is the gateway's resource (RFC 8707), in date, with the scopes
  asked for. Otherwise 401 `TW-I008` or 403 `TW-I009`, with a
  `WWW-Authenticate` challenge naming the metadata. The gateway serves
  its protected-resource metadata (RFC 9728), strips the token before a
  connector sees it, and records the token's `client_id` for observers.
  Issuer keys come from a JWK Set file or are fetched from `jwks_uri`
  over HTTPS, refreshed every 10 minutes and sooner for an unknown key
  id; a failed fetch keeps the old keys. Token checks are in-house on
  aws-lc-rs: no JWT or base64 crate joins cargo-vet.
- Connector SVIDs that rotate without a restart. `tunnelward connector`
  takes its X.509-SVID from the SPIFFE Workload API
  (`[identity] workload_api = "unix:///..."`), following the agent's
  stream as it rotates and reconnecting if the agent restarts, or from
  `cert` and `key` files read again when they change. Each SVID must be
  for the configured SPIFFE ID, proven by its certificate rather than by
  the agent's label; one that is not is refused and the current kept.
  New handshakes present the new SVID; established connections move to
  it at their next lease renewal. Library parts:
  `tunnelward_identity::workload` (gRPC over a Unix socket on hyper, an
  in-house protobuf reader; Unix only) and
  `tunnelward_crypto::{RotatingIdentity, client_config_rotating}`.
- Enrolment tokens: a connector with no SVID gets one from the gateway.
  `tunnelward enrol ca` makes an ECDSA P-256 CA; with `[enrolment]` the
  gateway issues SVIDs from it and its connector listener trusts it.
  `tunnelward enrol token --spiffe-id <id>` prints a one-time token
  bound to that ID; only its SHA-256 is stored, in a directory the CLI
  and gateways share, and redeeming it is an atomic rename, so it works
  once. A connector with `[identity.enrol]` POSTs the token and a
  signing request to `/.well-known/tunnelward/enrol` on the ingress and
  gets an SVID (default lifetime 1 h), keeps it and its key in
  `state_dir`, and two thirds into its life renews at
  `/.well-known/tunnelward/renew` with a new key, proving it holds the
  current SVID's key. `tunnelward enrol revoke` stops an identity's
  renewals. Refusals are `TW-I011`. Certificates, signing requests and
  key identifiers are written in-house on aws-lc-rs; OpenSSL verifies the
  CA and an issued SVID in strict mode.
- Provider identification at the network level (FR-12). A gateway with
  `[providers]` loads a snapshot of AI providers' published egress
  ranges, signed with Ed25519 by a key it trusts, and tags each request
  whose client address is in one (`RequestInfo::provider`: provider,
  agent, `level = "network"`, snapshot version). A snapshot is accepted
  whole or not at all and never replaces a newer one; the gateway looks
  for a newer one every 5 minutes. `tunnelward providers build` fetches
  each provider's own list (Anthropic's outbound ranges from its IP
  addresses page; OpenAI's chatgpt-user, chatgpt-actions, searchbot and
  gptbot files), `keygen` and `sign` make and sign it. An address match
  says where a request came from, not who sent it.
- Web Bot Auth (FR-12, signature level): a request signed per
  draft-ietf-webbotauth-httpsig-protocol (RFC 9421 HTTP message
  signatures, `tag="web-bot-auth"`, Ed25519, a `keyid` that is the
  key's RFC 7638 thumbprint, covering `@authority` and
  `signature-agent`) by an agent listed in `[[providers.signers]]` is
  tagged at `level = "signature"`. Its key directory is fetched from the
  configured URL only, never one a request names. `created` must be
  within five minutes and a nonce is accepted once. A failing signature
  is refused (401 `TW-I010`) or served unsigned, per `on_invalid`. Both
  Ed25519 test vectors of the draft (Appendix E.2) verify.

## [0.0.10] - 2026-11-08

### Added

- Connector identity (FR-3 groundwork): `tunnelward-identity` reads the
  SPIFFE ID in an X.509-SVID (exactly one URI SAN, a SPIFFE ID), with an
  in-house DER reader and a fuzz target, `svid`. The crate is published.
- Route ownership (FR-3). `Config::route_owners` (`[[connectors.owners]]`
  in the gateway file) names the identities allowed to claim a route; a
  route not listed belongs to the identity holding it, live or kept. Any
  other identity's claim is refused with `TW-R004`.
- `Limits::max_routes_per_identity` (64) is enforced across all of an
  identity's connections, refused with `TW-R005`.

### Changed

- The gate (`cargo xtask ci`) runs `cargo semver-checks` on every
  published crate (`scripts/semver.sh`; a crate not yet on crates.io is
  named and skipped), and CI tests on Linux aarch64 as well.
- **Breaking:** a connector's client certificate must be an X.509-SVID
  for the SPIFFE ID it registers; otherwise the gateway refuses it with
  `TW-R003`. Until now the claimed ID was never checked against the
  certificate, so any trusted certificate could claim any identity.
  `tunnelward dev` now issues its connector an SVID, and
  `tunnelward config check` reports a connector file whose `spiffe_id`
  is not its certificate's.

### Fixed

- Two limits in `Limits` were declared but not enforced. A gateway now
  refuses a registration from a source address past
  `registrations_per_minute` (default 60, counted on arrival, so failed
  attempts count) with `TW-R009`, and one whose new domains would take
  it past `max_domains` (default 1,024 distinct domains, kept routes
  included) with `TW-R010`. Domains are reserved while a registration is
  admitted, so concurrent registrations cannot overshoot the cap.
- CI: the CLA workflow grants nothing at the top level; its one
  job asks for the four scopes it needs.
- The release workflow's `crates` job resumes instead of failing on a
  rerun: a crate crates.io already has at the version is skipped. A crate
  crates.io has never seen stops the job before anything is published,
  since trusted publishing cannot create one.
- A Windows-only flaky test (`a_slow_client_holds_back_an_endless_stream`)
  now waits for production to stall instead of sleeping a fixed second.

## [0.0.9] - 2026-11-08

### Added

- `tunnelward-mcp` parses MCP envelopes (FR-2, FR-4 groundwork): from a
  JSON POST body of at most 1 MiB, each JSON-RPC 2.0 message's kind, id
  and method, the tool a `tools/call` names, the declared `clientInfo`
  of `initialize`, and `params._meta.traceparent`. Arguments are never
  kept. A `tools/call` that does not name its tool as a string is
  refused, so no call can hide its tool from per-tool policy. A fuzz
  target, `envelope`, joins the CI replay. The crate is published.
- Provenance, first part (FR-14): every ingress request gets a ULID
  request id, sent to the connector and back to the client in
  `tw-request-id` (a client cannot choose it), refusals included.
  `RequestInfo` records the declared `User-Agent`, a well-formed W3C
  `traceparent` and the `Mcp-Session-Id`; observers get each JSON POST's
  envelope through `ProxyObserver::on_envelope`.
- Dark mode (G14): `Gateway::set_dark` by connector, route or address,
  and `POST /dark` and `GET /dark` on the admin API. A dark connection
  stays connected and finishes its requests but takes no new one;
  requests for a route with only dark connections wait, then get 503
  with `Retry-After`, and are served at once if it comes back in time.
  Connections that arrive later and match are dark too. The internal
  inventory shows which connections are dark. Writing it to the audit
  log waits for the audit log (0.0.14).
- Certificate reload without a restart (G16): `Gateway::set_tls` and
  `Gateway::set_ingress_tls` apply to the next handshake; established
  connections keep theirs. `tunnelward gateway` watches its file and the
  certificates and keys it names (`[tls] reload_secs`, default 10) and
  swaps them in after the whole file passes its checks again; a file
  that fails keeps the running certificates and says why.
- `tunnelward connector --config <file>`: a connector in front of a local
  service (HTTP or a Unix socket), from a TOML file naming the gateway
  (a fixed address, or a name looked up again every minute), its CA and
  server name, the connector's certificate and SPIFFE ID, and its routes
  and domains. `tunnelward config check` checks a connector's file too.
- CORS per path (G17) for browser-based MCP clients:
  `IngressConfig::cors` rules, and `[[ingress.cors]]` in the gateway's
  file. An allowed origin's preflight is answered by the gateway (204,
  the MCP request headers allowed); its real responses can be read, with
  `Mcp-Session-Id`, `tw-request-id` and `tw-error` exposed. A preflight
  from any other origin gets 403 (`TW-I007`). Credentials are never
  allowed: MCP clients use bearer tokens.
- MCP pass-through tests: `initialize` with its session header and a
  `tools/call` answered by an SSE stream reach the client byte for byte.

### Notes

- MCP pass-through is tested against a minimal MCP server written for
  the test (JSON answers, a session header, an SSE stream); the official
  MCP conformance suite has not been run through the gateway yet.
- `tunnelward-mcp` is new on crates.io, and trusted publishing cannot
  create a crate, so 0.0.9's first publish is by hand like 0.0.8's.

### Fixed

- README build badge: it now reads `ci.yml` on `main` only, labelled
  `Build`, like the other repositories' badges, instead of the latest
  run on any branch.
- The OpenSSF Scorecard badge had no results to show: a Scorecard
  workflow now scores the repository on every push to `main` and
  weekly, publishes to scorecard.dev and uploads its findings to code
  scanning.

## [0.0.8] - 2026-11-08

### Added

- The admin API (FR-9) on its own listener, `Gateway::serve_admin`
  (`Gateway::admin` for embedders): `/healthz`, `/readyz`, `/inventory`
  (counts only by default; `?redaction=internal` adds each connection's
  connector, address, routes and load), `/metrics` in Prometheus text
  (G15), and `POST /drain` by connector, route or address. With
  `AdminConfig::token` set every request needs that bearer token;
  without one only loopback clients are served.
- The `tunnelward` command gets its first commands. `tunnelward dev
  --to http://host:port` runs a gateway and a connector in one process
  in front of a local service, over the same mutual TLS as a real
  deployment, with throwaway self-signed certificates made at startup
  (no keys on disk or in the package), on loopback only.
  `tunnelward gateway --config <file>` runs a gateway from a TOML file
  (listeners, TLS, ingress, connector allowlist, admin token from an
  environment variable). `tunnelward config check <file>` lists every
  problem in a file, and `tunnelward doctor` checks the clock, the
  post-quantum group, the file and whether its listeners are free.
- Stable error ids (`TW-R`, `TW-A`, `TW-S`, `TW-I`, `TW-C` and three
  digits) on every error type, with `id()` and `docs_url()`, explained in
  `docs/errors.md`. Ingress refusals carry the id in a `tw-error` header
  and in the body with its link. A test keeps the catalogue and the code
  in step.
- FR-1's acceptance test: a gateway killed under load fails only its
  own in-flight requests, and new requests succeed on the other gateway
  within one backoff window.

### Changed

- The crates are renamed `tunnelward-*` (the binary crate is
  `tunnelward`), and the five with code are published on crates.io from
  this release. Directories keep their `crates/tw-*` names.
- The release workflow builds `-p tunnelward`, and a `crates` job
  publishes to crates.io through trusted publishing once the repository
  variable `CRATES_IO_TRUSTED_PUBLISHING` is `true`; it skips a version
  crates.io already has. `DEVELOPMENT.md` describes the release steps.
- `serde_json` joins the gateway's dependencies for the admin API, and
  `toml` the CLI's for its configuration file. Their publishers (dtolnay,
  BurntSushi, epage) meet rule 2 of the cargo-vet policy; the exemption
  count is unchanged.

### Deferred

- Dark mode (G14) and certificate reload without a restart (G16), which
  the plan put in this release, move to 0.0.9, as does a `tunnelward
  connector` command.
- M1's exit test, the five Cranker defect reproducers rewritten as
  Tunnelward tests, is not written yet; FR-1's test, the other half, is.

### Notes

- The CLI stops at once on Ctrl-C rather than draining first: graceful
  shutdown on a signal needs tokio's `signal` feature, whose
  `signal-hook-registry` dependency is not yet vetted.

## [0.0.7] - 2026-11-08

### Added

- The agent-facing ingress (FR-2): `Gateway::serve_ingress` serves
  HTTP/1.1, or over TLS HTTP/2 and HTTP/1.1 chosen by ALPN;
  `Gateway::ingress` is the same per-connection service for embedders
  (G10). Responses stream, and a client that stops reading stalls the
  connector's stream through flow control instead of filling memory.
- Client address (FR-11, G12): the socket's peer is authoritative;
  `Forwarded` and `X-Forwarded-For` are believed only from
  `trusted_proxies`, and a PROXY v1 or v2 header is read only from them
  (`proxy_protocol`). The connector sees one authoritative `Forwarded`
  (and legacy `X-Forwarded-*`, unless off) and the gateway's `Via` hop;
  whatever the client sent is removed.
- Ingress limits (G13): URL 8 KiB (414), body 16 MiB (413), request
  timeout (504), per-address token-bucket rate limit (429 with
  `Retry-After`), idle timeout. Routing errors map to 404, 503 with
  `Retry-After` and 502.
- `ProxyObserver` hooks (G11): request, response headers, body complete
  with byte count, and failures.
- A `proxy` fuzz target for the PROXY protocol parser.

### Deferred

- WebSocket passthrough needs HTTP/2 extended CONNECT (RFC 8441)
  through the tunnel and splicing at the connector; MCP's Streamable
  HTTP does not use it. It gets its own release.
- JA4 and HTTP/2 SETTINGS fingerprints need checking against FoxIO's
  reference outputs before a provenance record can rely on them. They
  get their own release.

## [0.0.6] - 2026-11-08

### Added

- `tw_connector::Connector`: keeps `connections_per_gateway` (default 2)
  connections to every gateway (FR-1), from a fixed list or a DNS name
  looked up again on an interval (G6); TLS verifies the configured name,
  never the IP. Failed connections are retried with decorrelated-jitter
  backoff (250 ms to 30 s). Leases are renewed make-before-break at 70%
  to 90% of their length (ADR 0005). `Connector::events` streams
  `ConnectorEvent`s (G8); `Connector::shutdown(deadline)` sends GOAWAY,
  lets requests finish and reports whether they did (G7).
- `Forward::with_request_hook`: change requests before they reach the
  target (G8).
- `Gateway::drain` by connector, route or peer address (FR-7): no new
  requests, in-flight ones finish until the deadline, the rest are
  reset. A lease that ends drains its connection (`lease_secs`, default
  1 h; `drain_grace`, default 30 s).
- The gateway retries a request once on another connection when the
  first refused it unprocessed (GOAWAY or `REFUSED_STREAM`), so lease
  renewal loses no request.
- HTTP/2 keep-alive pings (`keep_alive`, default 20 s) drop a connector
  that stops answering without closing its socket.
- `Config::connector_allow`: CIDR allowlist for connector sources,
  checked before TLS (G9).
- ADR 0004 (state shared across gateways, design) and ADR 0005 (leases
  renew by reconnecting).

### Changed

- Each connection is its own registry session; `Gateway::admit_from`
  records the connector's address.

## [0.0.5] - 2026-11-08

### Added

- Pools. Every connector whose claim ranks highest for a request forms
  its pool; of two picked at random, the one with fewer requests in
  flight takes it. A connector never holds more requests than the
  smaller of its capacity and the gateway's stream grant, and a response
  body keeps its slot until it ends or is dropped.
- A bounded wait queue (FR-8): with no free slot, a request waits up to
  `max_wait` (default 2 s) in a queue of at most
  `limits.max_waiting_per_route`, then gets `SendError::Unavailable` with
  a `Retry-After`.
- Routes are kept after their last connector leaves
  (`routes_keep_time`, default 2 h): requests for them wait and get
  `Unavailable`, not `NoRoute`, and a connector that comes back serves
  the waiting ones (gap G4).
- A pluggable `RouteResolver`, with `LongestFirst` as the default (G3).
- `tw_connector::Forward`: sends each request on to a local HTTP/1.1
  server over TCP, TLS with a pinned CA, or a Unix socket; 502 when the
  target fails, 504 when it is late (G5).
- `Config::new` with defaults; `Gateway::in_flight` and
  `Gateway::waiting`.
- The README logo.

### Changed

- Licences (decision D8): `tw-proto`, `tw-crypto`, `tw-identity`,
  `tw-mcp`, `tw-connector` and `tw-testpki` are now MIT OR Apache-2.0, so
  services can embed them; the gateway, binaries and the other crates stay
  GPL-3.0-only. `LICENSE` is now `LICENSE-GPL`, beside `LICENSE-MIT` and
  `LICENSE-APACHE`. The gate fails if a permissive crate depends on a GPL
  one (`scripts/licence-boundary.sh`).
- Contributions need the Contributor License Agreement (`docs/cla/`, a
  draft pending legal review) as well as the DCO sign-off.

## [0.0.4] - 2026-11-08

### Added

- A working tunnel. `tw-connector` dials the gateway over TLS with ALPN
  `tw/1`, sends `Register`, and on `Accept` serves HTTP/2 on the same
  connection with the roles reversed (ADR 0001). `tw-gateway` admits
  connectors (`Gateway::admit` on any stream, or `serve_connectors` on a
  TCP listener) and sends requests through them (`Gateway::send`).
- Routing by domain, then the longest route on a `/` boundary, then the
  catch-all `*`. A connector leaves the routing table when its
  connection ends.
- `Register` can claim `domains` (exact or `*.` wildcard, up to 16) and the
  catch-all route `*` (gaps G1 and G2).
- The gateway closes a connection that does not negotiate `tw/1`,
  answers a bad register frame with `Reject` and its code, refuses an
  oversized length prefix before reading the body, and drops a
  connection that sends no frame within the registration timeout.
- `tw-proto` feature `io`: `read_frame` and `write_frame` on tokio
  streams; a read stops exactly at the frame's end.
- `tw-testpki`: the TEST-ONLY certificates, shared by every crate's tests.
- `supply-chain/README.md`: how a dependency gets vetted, and the
  maintainer's trust decisions.

### Notes

- Reversed-role HTTP/2 works on hyper 1.12 and h2 0.4.20 with no
  workaround; ADR 0001's fallback (RFC 8441) is not needed.
- A commit on this branch (1f876b6) went in while the gate was red; the
  next commit (3cba209) fixed it.

## [0.0.3] - 2026-11-08

### Added

- `tw-crypto`: rustls server and client configurations on the AWS-LC
  provider, TLS 1.3 only (TLS 1.2 is not compiled in), offering the
  hybrid group `X25519MLKEM768` first. `KeyExchange::HybridOnly` drops
  the classical fallback. Servers either require a client certificate
  from given roots (connector listener) or ask for none (agent ingress).
  `negotiated_group` reports the group a handshake used. `Identity`
  never prints its key.
- Handshake tests that assert the negotiated group, the X25519 fallback,
  the hybrid-only refusal, and mutual-TLS acceptance and rejection,
  against TEST-ONLY certificates from `scripts/gen-test-pki.sh`.

### Notes

- Checked against rustls 0.23.46: with the `aws_lc_rs` and
  `prefer-post-quantum` features its default group list starts with
  `X25519MLKEM768`. Tunnelward sets the list itself, so a change of
  upstream default does not change what it offers.
- cargo-vet: the rustls project's publishers (ctz, cpu, djc) are newly
  trusted; the others match kyberlib's existing trust. The r-efi
  exemption now covers safe-to-deploy, because aws-lc-sys's build
  reaches it on UEFI hosts, so the exemption baseline is 3 for the
  same three crates.

### Fixed

- Release packaging: the build step failed on the `LICENSES/` directory,
  so the first v0.0.1 release run published nothing. Archives now carry
  `LICENSES/` alongside `LICENSE`.
- Release notes: What's Changed titles are set in backticks, and the
  Checksums block lists every attached asset, `SHA256SUMS` included,
  as the release standard asks.

### Changed

- Releases attach `SHA256SUMS.sigstore.json`, a keyless cosign
  signature of `SHA256SUMS` tied to the release workflow run.

## [0.0.2] - 2026-11-08

### Added

- `tw-proto`: the `Register`, `Accept` and `Reject` frames, stable
  `RejectCode` numbers, the hard-limits table as `Limits`, validation of
  SPIFFE IDs and route claims, and a length-prefixed CBOR codec that
  checks the length before reading the body.
- Property tests (round trip; arbitrary bytes never panic or overrun),
  a `decode` fuzz target with a seed corpus, and Miri on `tw-proto`.
- `cargo xtask miri` and `cargo xtask fuzz [seconds]`, with CI jobs;
  a weekly 30-minute fuzz run.
- ADRs 0001 (reverse HTTP/2), 0002 (hybrid PQ by default) and 0003
  (cbor4ii for the register frames).
- Release tooling: a signed tag `vX.Y.Z` builds `tunnelward` for five
  platforms and publishes a GitHub Release with SHA-256 checksums, a
  CycloneDX SBOM, SLSA provenance and a rendered Homebrew formula, plus a
  cosign-signed container image on GHCR (`.github/workflows/release.yml`).
  `scripts/release-preflight.sh` blocks a tag while any alert or issue
  is open. Notes Highlights live in `docs/releases/`.
- CodeQL code scanning for Rust and the workflows.
- cargo-vet imports from seven peer organisations, publisher trust
  matching kyberlib's, and a ratchet that stops exemptions growing.

### Changed

- MSRV is 1.89.
- cargo-deny now fails on duplicate crate versions instead of warning.

## [0.0.1] - 2026-11-07

### Added

- Cargo workspace (edition 2024, resolver 3, MSRV 1.89) with one crate
  per concern: `tw-proto`, `tw-crypto`, `tw-identity`, `tw-attest`,
  `tw-policy`, `tw-mcp`, `tw-audit`, `tw-gateway`, `tw-connector`.
  They are placeholders; the code arrives from v0.0.2.
- `tunnelward` binary (`tw-cli`) that prints its version and usage.
- `cargo xtask ci`, the single gate: format, clippy, tests, docs,
  cargo-deny, cargo-vet, REUSE and the complexity ceilings.
- CI workflow running the gate on Linux, tests on macOS and Windows, and
  an MSRV build.
- Licence GPL-3.0-only, REUSE metadata, security policy, contribution
  guide, code of conduct and agent instructions.

[0.0.39]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.38...v0.0.39
[0.0.38]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.37...v0.0.38
[0.0.37]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.36...v0.0.37
[0.0.36]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.35...v0.0.36
[0.0.35]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.34...v0.0.35
[0.0.34]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.33...v0.0.34
[0.0.33]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.32...v0.0.33
[0.0.32]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.31...v0.0.32
[0.0.31]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.30...v0.0.31
[0.0.30]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.29...v0.0.30
[0.0.29]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.28...v0.0.29
[0.0.28]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.27...v0.0.28
[0.0.27]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.26...v0.0.27
[0.0.26]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.25...v0.0.26
[0.0.25]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.24...v0.0.25
[0.0.24]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.23...v0.0.24
[0.0.23]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.22...v0.0.23
[0.0.22]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.21...v0.0.22
[0.0.21]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.20...v0.0.21
[0.0.20]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.19...v0.0.20
[0.0.19]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.18...v0.0.19
[0.0.18]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.17...v0.0.18
[0.0.17]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.16...v0.0.17
[0.0.16]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.15...v0.0.16
[0.0.15]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.14...v0.0.15
[0.0.14]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.11...v0.0.12
[0.0.11]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.9...v0.0.10
[0.0.9]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/sebastienrousseau/tunnelward/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/sebastienrousseau/tunnelward/releases/tag/v0.0.1

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Tunnelward Implementation Plan

| Field | Value |
| --- | --- |
| Status | Accepted |
| As of | 2026-12-09 |
| Baseline | `sebastienrousseau/tunnelward` at `fc328cc`, release v0.0.34 |
| Scope | The tunnelward workspace (gateway, connector, CLI, SDKs, operator, Helm chart, packages) and the tunnelward.com website (`sebastienrousseau/tunnelward.github.io`), which ships at the same version |
| Owner | Sebastien Rousseau |
| Next review | 2027-01-08, or at the v0.0.35 release if sooner |
| Plan version | 3.5 (history in section 15) |
| View | https://claude.ai/artifact/WWVaqCWXWztSwSCxqQk5Zw |

## 1. Status

### Status on 2026-12-09

v0.0.36 is released: result findings in the signed audit log (ADR
0020 amended), the result checks measured on text they were not tuned
on, an issuer's own client claim and the protocol limits in the
gateway file (ADR 0021 amended), with two bugs fixed (F37, F38). Every
registry and tunnelward.com are at 0.0.36. The repository has no open
alert, issue or pull request.

The owner decided D27: the per-call policy stays the control against
plain-English injection in results (F39), and WP-TT34 is the core of
v0.0.37: agents see only the tools they may call, and the connector
holds the downstream credential so agents never do. `feat/v0.0.37`
also carries a fix for main's one red run at the release commit: the
Kubernetes job asked the GitHub API for the latest release without a
token and got 403; rerun unchanged it passed.

WP-TT34 is done on `feat/v0.0.37` (ADR 0022). On paths the policy
names in `filter_lists`, `tools/list` holds only the tools the caller
may call; a list the gateway cannot read there is withheld
(`TW-P009`). The connector holds the target's key in
`[target.credential]` (a file, or a Vault or OpenBao secret rotated
in place) and sets it on every request to the target; a capture test
shows it on no other hop, and both secret stores were tested live.
Not covered: gateway-blind paths cannot be filtered, and stdio
servers take their keys from `env`.

| Measure | Value | How it was measured |
| --- | --- | --- |
| Release | v0.0.36, published 2026-12-09T15:09Z, title `tunnelward 0.0.36`, 21 assets, every one in the checksums block; tag `tunnelward v0.0.36` signed (ECDSA key `YW6A305m...`); NuGet, Maven Central and AUR jobs succeeded | `gh release view v0.0.36 --json name,publishedAt,assets,body`; the release script's audit, 2026-12-09 |
| Default branch | `6babb80` (PR #55); CI green after one rerun (the Kubernetes job's API call got 403; fixed on `feat/v0.0.37`), CodeQL and Scorecard green | `gh run view 48330682376`, 2026-12-09 |
| Open alerts | Dependabot 0, code scanning 0, secret scanning 0 | `gh api 'repos/sebastienrousseau/tunnelward/{dependabot,code-scanning,secret-scanning}/alerts?state=open' --jq length`, 2026-12-09 |
| Open issues and PRs | 0 and 0 | `gh issue list`, `gh pr list`, 2026-12-09 |
| Required checks on `main` | 9 (gate, macOS, Windows, MSRV 1.89, Miri, fuzz, CodeQL rust and actions, `cla`) | `gh api repos/.../rulesets/26802622`, 2026-12-09 |
| Gate | 20 steps, all passing on `feat/v0.0.36` with the version bump in the tree; PR #55 passed 25 of 25 checks | `cargo xtask ci`, `gh pr checks 55`, 2026-12-09 |
| Third-party crates | 101 | `grep -vc '^#' .dependency-baseline`, 2026-12-09 |
| Complexity offenders | 0 | `grep -vc '^#' .complexity-baseline`, 2026-12-09 |
| ADRs, fuzz targets | 21 ADRs (0020 and 0021 amended in 0.0.36); 8 fuzz targets | `ls docs/adr`, `ls fuzz/fuzz_targets`, 2026-12-09 |
| Registries at 0.0.36 | crates.io: the 11 published crates at 0.0.36 (`tunnelward-testpki` is `publish = false`); NuGet `Tunnelward` 0.0.36; Maven Central `tunnelward-blind`, `-receipt`, `-testcontainers` 0.0.36; AUR `tunnelward-bin` 0.0.36-1; GHCR image and chart tagged 0.0.36 | crates.io API, NuGet flat container, `repo1.maven.org`, AUR RPC, GHCR package versions, 2026-12-09 |
| OpenSSF Scorecard | 7.6 (Code-Review 0, Maintained 0, CII-Best-Practices 0, Contributors 0, Branch-Protection 3, the rest 10) | `api.securityscorecards.dev`, scored 2026-12-09T14:59Z |
| tunnelward.com | HTTP 200; serves 0.0.36 (site PR #17, Cloudflare deploy green); built with `ssg` 0.0.77 | `curl https://tunnelward.com/about/`; site `gh run list`, 2026-12-09 |
| Result checks | Poisoned results: 17 of 24 withheld. Ordinary results: 1 of 40 withheld (a page that quotes attacks), 1 reported. MCP reference server: 0 of 15 withheld or reported. Tool corpus unchanged (0 of 40, 24 of 24). Untuned: InjecAgent plain 0 of 1,054 withheld, prefixed 1,054 of 1,054; ordinary 0 of 110 (17 templates, 93 crate READMEs) | `cargo test -p tunnelward-mcp --test results_corpus` and `--test corpus`; `scripts/results-untuned.sh`; `docs/tool-checks.md`, 2026-12-09 |
| Category average | 7.9 (repository standard, C1 to C8); 5.9 (product, P1 to P14) | section 7, scored 2026-12-09 |

| Milestone or work item | State | Evidence | What is left |
| --- | --- | --- | --- |
| M0 Foundations (v0.0.1 to v0.0.2) | DONE | tags v0.0.1, v0.0.2 | Nothing |
| M1 A working tunnel (v0.0.3 to v0.0.8) | DONE | tags v0.0.3 to v0.0.8 | WebSocket and JA4 moved to WP-M5-TRANSPORT |
| M2 MCP-aware, identity-bound (v0.0.9 to v0.0.13) | DONE | tags v0.0.9 to v0.0.13 | IP enrichment DROPPED (needs a licensed data source) |
| M3 Attested, audited, observable (v0.0.14 to v0.0.18) | PARTIAL | tags v0.0.14 to v0.0.18 | RFC 3161 timestamps (WP-TT36, v0.0.38); a design partner run (D5) |
| M4 Enterprise readiness (v0.0.19 to v0.0.25) | PARTIAL | tags v0.0.19 to v0.0.25 | External review (WP-REV, D10) |
| M4b Readiness (v0.0.26 to v0.0.32) | PARTIAL | PRs #42 to #51; tags v0.0.26 to v0.0.32 | Java connector and Terraform (WP-SDK25); ACME (WP-OP28); APT and DNF repositories, winget on Windows (WP-PK29); auditor review (WP-CO30, D5); rendered manual (WP-D1); devcontainer and docs lint (WP-G1); benchmarks (WP-B1, D12) |
| M4c Tool trust and delegated identity (v0.0.33 to v0.0.38) | PARTIAL | v0.0.33 (PR #52, ADR 0019); v0.0.34 (PR #53, ADR 0020); v0.0.35 (PR #54, ADR 0021); v0.0.36 (PR #55) | WP-TT34 (v0.0.37), WP-TT35 and WP-TT36 (v0.0.38) |
| M5 Differentiators | OPEN | `ROADMAP.md` "Later" | Whole milestone |
| MW Website (tunnelward.com) | PARTIAL | site repo first commit 2026-12-06; live on Workers; at 0.0.34 via site PR #15 | Trademark search (D2), legal review (D17), claims register, Trust Center, interactive proofs, launch gates |

Open requirements from the original specification (every other G, FR
and NFR row is DONE; full register in plan version 2.1):

| Requirement | State | Evidence | What is left |
| --- | --- | --- | --- |
| G4 hybrid PQ on every hop; gateway-blind mode | PARTIAL | v0.0.3 group test; blind mode experimental (ADR 0016) | Browser helper untested in a browser |
| G6 one static binary per role under 30 MB, start under 100 ms | OPEN | not measured | WP-B1 (D12) |
| G7, FR-15 receipts with outside timestamps | PARTIAL | receipts since v0.0.14 | RFC 3161 (WP-TT36) |
| FR-2 MCP over WebSocket and h3 | PARTIAL | HTTP/1.1 and h2 since v0.0.9 | WP-M5-TRANSPORT (D11) |
| FR-8 flat memory under a 10x burst | PARTIAL | bounded queue since v0.0.5 | WP-B1 |
| FR-16 impossible travel, first-seen ASN | PARTIAL | risk score and canaries since v0.0.16 | Need a licensed IP source (section 13) |
| NFR-1 p99 under 2 ms | PARTIAL | p50 125 to 160 us (v0.0.13, `docs/BENCHMARKS.md`) | WP-B1 |
| NFR-3 scaling, NFR-4 restart | OPEN | harness only | WP-B1 |
| G13 per-identity limits | DONE | per-address buckets since v0.0.7; per OAuth client since v0.0.35 (`per_client.rs`) | Nothing |
| G16 ACME for public ingress | OPEN | certificate reload since v0.0.9; no ACME (`grep -i acme CHANGELOG.md` empty) | WP-OP28 |
| G18 Java connector, Terraform provider | OPEN | Java receipt, blind and Testcontainers modules only (`sdk/java/`) | WP-SDK25 |
| G19 Cranker V3 listener | OPEN | not built | WP-M5-INTEROP |
| G20 benchmark against mu-cranker-router | OPEN | not built | WP-B1 |

**Next:** release v0.0.37; then WP-TT35 and WP-TT36 for v0.0.38.

### Earlier status

- 2026-12-09: v0.0.36 released (PR #55 as `6babb80`, 25 checks passed; 21 assets; every registry and tunnelward.com at 0.0.36). D27 made; v0.0.37 started on `feat/v0.0.37`.
- 2026-12-09: v0.0.35 released (PR #54 as `80eae9d`, 25 checks passed; 21 assets; every registry and tunnelward.com at 0.0.35). v0.0.36 started on `feat/v0.0.36` from `80eae9d`.
- 2026-12-09: v0.0.35 started on `feat/v0.0.35` from `fc328cc`; D26 made (result checks keep withholding).
- 2026-12-09: v0.0.34 released (PR #53 as `fc328cc`, 25 checks passed; 21 assets; every registry and tunnelward.com at 0.0.34; 0 alerts, issues, PRs). Result checks withhold 17 of 24 poisoned results and 1 of 40 ordinary ones; the 0.0.27 CHANGELOG section restored and checked.
- 2026-12-09: v0.0.33 status (plan 3): v0.0.33 released, v0.0.34 next on `feat/v0.0.34`.
- 2026-12-09: v0.0.33 released (PR #52 as `9d83fa3`, 35 checks passed; 21 assets; crates.io, NuGet, Maven Central, AUR and tunnelward.com at 0.0.33; 0 alerts, issues, PRs).
- 2026-12-09: v0.0.33 prepared at `123dcfd`; 0 false refusals in 56 ordinary tools and 24 of 24 poisoned tools refused, on corpora the rules were tuned on; serde 1.0.229 (yanked) excluded.
- 2026-12-09: v0.0.32 released (PR #51 as `983890d`); first release published from CI to crates.io, NuGet, Maven Central and the AUR; rpms signed by CI subkey `518C1563`.
- 2026-12-08: v0.0.32 prepared (audit search, dispute bundles, read-only console with automated WCAG 2.2 AA checks, conformance kit 1.0); the owner dropped the five-user quickstart timing and the bug bounty.
- 2026-12-08: v0.0.31 released (PRs #49, #50; quickstart, `examples/`, deb, rpm, AUR, Nix and winget packages, NuGet and Maven Central packages built).
- 2026-12-08: v0.0.30 released (PR #48; Gateway API routes tested on k3s, Splunk and Sentinel content, version-skew job, multi-region chapter).
- 2026-12-08: v0.0.29 released (PRs #46, #47; SVIDs from Vault and OpenBao, live tests against Vault, OpenBao and SPIRE; SLSA Build Level 3).
- 2026-12-08: v0.0.26 to v0.0.28 released (PRs #42, #44, #45; SDK receipt verifiers, .NET SDK (ADR 0018), OpenVEX, reproducible release build, one version for every component and the site).
- 2026-12-07: plan 2.1; v0.0.25 recorded; PR #42 opened.
- 2026-12-06: v0.0.25 released (dependency and CI fixes); tunnelward.com repository created and served from Cloudflare Workers.
- 2026-11-29: v0.0.24 released (security review pack, fuzz targets, manual, governance, compliance mapping v1); plan 2 written.
- 2026-11-28: v0.0.23 released (tool guard, policy shadow mode, Cranker reproducers).
- 2026-11-07: repository public; D1 and D8 decided.
- 2026-11-06: specification written; tunnelward.com registered.

## 2. Decisions

### Open

In the order they should be made.

| ID | Question | Options | Recommendation | Blocks |
| --- | --- | --- | --- | --- |
| D2 | Commit to the name Tunnelward after a trademark search? | Tunnelward; Orbward (`orbward.com` taken) | Run a USPTO, EUIPO and UKIPO search now: the name is already public on tunnelward.com, crates.io, NuGet, Maven Central and the AUR (F26), so every week adds rename cost | WP-W11 |
| D17 | Legal review | CLA texts; IP and employment review for any Cranker or HSBC link; comparative advertising | Book counsel now: the public comparisons page names Cranker (F29) and the CLA texts in `docs/cla/` are drafts | WP-W2, WP-W11 |
| D14 | Name Cranker or HSBC on the public site? | Generic "first-generation reverse-tunnel proxies"; named with counsel's approval | Generic until D17 clears it; the site names Cranker 9 times today (F29) | WP-W2 |
| D10 | Engage the external security review | A paid firm on `docs/security/REVIEW-SCOPE.md`; a community review; defer | A paid firm scoped to `tunnelward-crypto`, `-identity`, `-proto`, the in-house HPKE and X-Wing first; P1 and P4 cap at 8 without it | WP-REV, WP-M5-FORMAL, v0.1.0 |
| D16 | Approve named dependencies that later work needs | RFC 3161 client crate or in-house ASN.1 (v0.0.38); `cargo-llvm-cov` (coverage gate); `aws-lc-fips-sys` (FIPS); Terraform plugin framework (Go); TLC (TLA+) | In-house ASN.1 for the RFC 3161 request and response (small, fuzzable); decide the coverage tool before WP-Q1; the rest one by one at the release that needs it | WP-TT36, WP-Q1, WP-M5-PQC, WP-SDK25 |
| D5 | First design partner | A regulated bank or insurer team running internal MCP servers; none | Pursue one before v0.0.38; M3, the auditor review and most product 9s need one | M3, WP-CO30, WP-M5-INTEROP |
| D12 | Provide a quiet Linux host with 8 or more cores for benchmarks | Owned machine; rented bare metal per release; none | Rent bare metal for a day per release; laptop numbers swamp p99 | WP-B1 |
| D15 | How an LTS fix is numbered after v0.1.0 | Branch line `0.1.N`; a fourth component; next main version | Decide before v0.1.0; it changes `release.yml` and the release-title check | v0.1.0 |
| D3 | Buy `tunnelward.dev`? | Buy; skip | Skip: the manual can live at `tunnelward.com/docs/` (WP-D1), which the live site already serves; RDAP shows `.dev` still unregistered (`rdap.org` 404, 2026-12-09) | none |
| D4 | Confirm the product boundary against agentgateway | Reachability, identity, admission, audit only; broaden to LLM routing | Confirm the narrow boundary in an ADR; every release has followed it | WP-M5-INTEROP |
| D6 | Confirm the evidence levels shipped in v0.0.12 | Keep; stricter | Keep; mTLS on agent ingress stays opt-in because hosted clients present no client certificate | none |
| D7 | Retention of IPs, fingerprints and baselines | Keep the v0.0.14 default (pseudonyms, raw only on opt-in up to 30 days); 30-day raw default | Keep until a design partner's DPO reviews it | WP-CO30 |
| D11 | Build QUIC and h3 in-house, or stay on TCP | In-house over `rustls::quic` and `aws-lc-rs`; approve `quinn` and `h3`; stay TCP | Stay TCP until a buyer needs connection migration; ADR first | WP-M5-TRANSPORT |
| D18 | Ship an ML-KEM-1024 profile for CNSA 2.0 buyers? | Add `SecP384r1MLKEM1024`; state that X25519MLKEM768 does not meet CNSA 2.0 | State it plainly now; add the profile on a buyer's request | WP-M5-PQC |

### Made

| ID | Decision | Date | Effect on the plan |
| --- | --- | --- | --- |
| D1 | GPL-3.0-only for every crate, amended by D8 | 2026-11-07 | Gateway, connector binaries, policy, audit, risk, control plane stay GPL |
| D8 | SDKs and their closure under MIT OR Apache-2.0; contributions under a CLA | 2026-11-07 | Applied in v0.0.5 (`223a3d4`); `scripts/licence-boundary.sh` in the gate |
| D9 | Build in-house; no new dependency without approval by name; `.dependency-baseline` only shrinks | 2026-11-27 | 101 crates at v0.0.33, unchanged since `989c3b6` (v0.0.24); approved test images listed in the repository memory |
| D13 | Website on `ssg`, served by Cloudflare Workers static assets (the standing website standard), in its own repository at the product's version | 2026-12-06 | WP-W1 DONE; WP-D1 renders the manual with the same `ssg` |
| D19 | MCP 2026-07-28 (stateless revision) once clients adopt it | 2026-11-28 | WP-M5-MCP |
| D20 | Tamarin or ProVerif models after the external review | 2026-11-28 | WP-M5-FORMAL |
| D21 | Proposals go privately to the maintainer (`GOVERNANCE.md`) | 2026-11-29 | v0.0.24 |
| D22 | Public LTS lines from v0.1.0 with 12 months of security fixes; response time is what is sold | 2026-11-29 | `docs/POLICIES.md`; editions page (WP-W3) |
| D23 | One version for every crate, SDK, chart and the website | 2026-12-08 | `scripts/version-check.sh` in the gate (v0.0.27); site `check-version.py` |
| D24 | Drop the five-user quickstart timing and the bug bounty | 2026-12-08 | WP-DX29 and WP-CO30 lose those items (DROPPED) |
| D25 | Sign rpms with a CI subkey of the owner's key; CI publishes to NuGet, Maven Central and the AUR | 2026-12-08 | WP-SC26, WP-PK29; done in v0.0.32 |
| D26 | Result checks keep withholding by default under `[register.describe]`, as shipped in v0.0.34; `enabled = false` restores 0.0.33 | 2026-12-09 | M4c default rule amended; WP-TT32A no longer waits on it |
| D27 | Plain-English injection in tool results (F39): the per-call policy stays the control; no classifier now; WP-TT34 becomes the core of v0.0.37 | 2026-12-09 | WP-TT34 moved up; F39 answered by D27 and WP-TT34 |

## 3. Summary

- **What:** MCP servers and internal tools behind a firewall dial out
  to a gateway, prove their workload identity and passmcp attestation,
  and serve AI agents with no inbound port, hybrid post-quantum TLS on
  every hop, per-tool policy, deterministic tool checks and an audit
  log anyone can verify offline.
- **Where it stands:** 7.9 on the repository standard and 5.9 on the
  product categories, against a target of 10; held back most by
  compliance (P7, 3), the enterprise console (P11, 3) and, on the
  repository side, documentation (C2), packaging (C5), supply chain
  (C7) and community (C8), each 7.
- **What changes:** finish tool trust (results shipped in v0.0.34;
  delegated identity, credential injection, attested tool sets,
  connector-signed answers by v0.0.38); make D2, D17 and D10, which code cannot replace;
  render the manual and add ClusterFuzzLite and a coverage gate.
- **Why now:** tool poisoning and injection through results are the
  published MCP attacks (`docs/tool-checks.md`, research S1 to S8); the
  name and product are already public on five registries and a live
  site, so the trademark and legal gaps grow with each release.
- **Cost:** four product releases to v0.0.38. Nine releases shipped
  on 2026-12-08 and 2026-12-09 (`gh release list`), so a release every
  one to three days is the recent pace (INFERRED; it rests on one
  maintainer). D2, D10, D17 and D5 depend on outside people and set
  the real end date.

## 4. Commercial lens

| Pillar | Answer |
| --- | --- |
| What | An outbound-only, attested, post-quantum tunnel for APIs and AI tools in regulated networks. Open core: gateway, connector, CLI, SDKs, operator, Helm chart and every security feature (PQ TLS, mTLS, route ownership, policy, tool checks, audit, receipts, risk). A paid tier can begin at the control plane (SSO, SCIM, RBAC), a FIPS build, TEE mode, HSM keys, support response times (D22) and a managed control plane that never carries customer traffic |
| Why us | passmcp already tests MCP servers and signs attestations, so admission by attestation needs a tester a tunnel vendor does not have; kyberlib and the in-house PQ work give cryptography credibility; a banking background gives the first buyer persona |
| Why now | MCP is how agents reach tools; tool poisoning is published and deterministic checks outside the model are what the research recommends (ROADMAP); harvest-now-decrypt-later applies to agent traffic today; DORA applies since 2025-01-17; competitors could add attestation-gated outbound MCP |
| Why this investment | v0.0.34 to v0.0.38 close the threat-model rows still marked planned (`docs/security/THREAT-MODEL.md`), which is what a bank's vendor-risk review reads first; it displaces more SDK languages and the Terraform provider until a partner asks |
| Expected returns | Adoption: crates.io downloads (125 on 2026-12-09, 102 on 2026-11-29), NuGet and Maven Central downloads (not measured), conformance-kit users, design partners (0). Revenue: priced after design-partner interviews; nothing is sold today |

**Not in scope commercially:** paywalling any security feature
(AGENTS.md rule 4); a managed data plane that decrypts customer
traffic; telemetry from self-hosted gateways; third-party reputation
lookups by default.

## 5. Method and evidence

- **Read:** at `9d83fa3` on 2026-12-09: `AGENTS.md`, `ROADMAP.md`,
  `CHANGELOG.md` (0.0.26 to 0.0.33, and the 0.0.27 and 0.0.28 tags'
  copies), `docs/security/THREAT-MODEL.md`, `docs/tool-checks.md`,
  `docs/adr/README.md`, `crates/xtask/src/main.rs`; the site repository
  at `ba7a111` (`wrangler.jsonc`, `mise.toml`, `VERSION`, `_posts/`);
  the previous plan (artifact version `1796808091-2d87`, plan 2.1).
- **Run:**

| Command | Result | Date |
| --- | --- | --- |
| `gh release view v0.0.33 --json name,tagName,publishedAt,assets` | `tunnelward 0.0.33`, 21 assets, 2026-12-09T09:06:23Z | 2026-12-09 |
| `git tag -v v0.0.33` | good signature, ECDSA `SHA256:YW6A305m...`, object `9d83fa3` | 2026-12-09 |
| `gh api 'repos/.../{dependabot,code-scanning,secret-scanning}/alerts?state=open' --jq length` | 0, 0, 0 (site repository: Dependabot 0, code scanning 0) | 2026-12-09 |
| `gh issue list`, `gh pr list` | 0 issues, 0 PRs (site repository: 0, 0) | 2026-12-09 |
| `gh run list -b main -L 6` | CI, CodeQL, Scorecard success on `9d83fa3` | 2026-12-09 |
| `gh api repos/.../rulesets/26802622` | 9 required checks | 2026-12-09 |
| `grep -vc '^#' .dependency-baseline` / `.complexity-baseline` | 101 / 0 | 2026-12-09 |
| `curl api.securityscorecards.dev/.../tunnelward` | 7.6 | 2026-12-09 |
| crates.io, NuGet, Maven Central, AUR APIs | all at 0.0.33; crates.io 125 downloads | 2026-12-09 |
| `git show v0.0.27:CHANGELOG.md`, `git show v0.0.28:CHANGELOG.md` | 0.0.27 has `## [0.0.27]`; from 0.0.28 on the file goes 0.0.28, 0.0.26 | 2026-12-09 |
| `ls .clusterfuzzlite` | no such directory | 2026-12-09 |
| `curl -sI https://tunnelward.com` | 200, HSTS preload, CSP with `script-src 'self' 'unsafe-inline'` | 2026-12-09 |
| `curl -s -o /dev/null -w '%{http_code}' https://tunnelward.com/manual/` | 404 | 2026-12-09 |
| `grep -ci cranker _posts/comparisons.md` (site) | 9 | 2026-12-09 |

- **Not done:** `cargo xtask ci` was not run (the gate passing is
  CLAIMED from the v0.0.33 release session and CI on `main`); no
  benchmark, Lighthouse or axe run on the site; no trademark search;
  competitor claims in section 9 were not rechecked; `git pull` and
  `git fetch` over SSH were not run (F28), so remote state comes from
  `gh`.
- **Provenance:** each finding carries VERIFIED, READ, CLAIMED or
  INFERRED.

## 6. Findings

Findings F1 to F24 keep their IDs from plan 2; their state is updated.

| ID | Severity | Category | Finding | Evidence | Provenance | Fixed by |
| --- | --- | --- | --- | --- | --- | --- |
| F1 | MEDIUM | C4 | v0.0.24 merged but not released. DONE 2026-11-29 | tag `v0.0.24`, release `tunnelward 0.0.24` | VERIFIED | WP-R24 |
| F2 | LOW | C7 | Dependabot PR #33 open against the hygiene gate. DONE 2026-12-06 | `gh pr list` empty | VERIFIED | WP-H1 |
| F3 | HIGH | P1 | No external security review; the review pack is ready, no firm engaged | `docs/security/REVIEW-SCOPE.md` | READ | WP-REV |
| F4 | MEDIUM | C2 | The manual (10 chapters) is Markdown only; tunnelward.com serves no manual | `https://tunnelward.com/manual/` 404 | VERIFIED | WP-D1 |
| F5 | LOW | C2 | No link check, no `docs/ARCHITECTURE.md`. DONE in v0.0.26 | `scripts/docs-check.sh`, `docs/ARCHITECTURE.md` | READ | WP-D1 |
| F6 | MEDIUM | C3 | No install contract, manpages or completions. DONE in v0.0.26 | `GNUmakefile`, `scripts/install-smoke.sh` | READ | WP-DX29 |
| F7 | MEDIUM | C5 | No distro packages. Mostly DONE in v0.0.31; still no APT or DNF repository, no distro submission, winget never run on Windows | `pkg/`, `docs/PACKAGING.md`, CHANGELOG 0.0.31 | READ | WP-PK29 |
| F8 | LOW | C8 | Community files missing. SUPPORT, CITATION, templates DONE in v0.0.26; `allowed_signers` and the OpenPGP key replace `KEYS.asc`; no `.devcontainer/`, pre-commit, markdownlint or codespell | `ls -a`; `grep` of `scripts/`, workflows | VERIFIED | WP-G1 |
| F9 | HIGH | W | tunnelward.com served nothing. DONE 2026-12-06 | HTTP 200, site repo | VERIFIED | WP-W1 |
| F10 | HIGH | W | Website notes claimed Cedar policy. No longer on the site | `grep -i cedar _posts/*.md` empty | READ | WP-W2 |
| F11 | HIGH | W | Website notes claimed hardware attestation roots. No longer on the site | `grep -iE 'TPM\|SEV-SNP\|Nitro' _posts/*.md` empty | READ | WP-W2 |
| F12 | MEDIUM | W | Website notes overclaimed ("tamper-proof", "mathematically"). Those words are gone; no claims register enforces it | `grep` of `_posts/` empty | READ | WP-W2 |
| F13 | MEDIUM | P13 | NFR-1 p99, NFR-3, NFR-4, FR-8 burst, G20 and the 72-hour soak unmeasured | `docs/BENCHMARKS.md` | READ | WP-B1 |
| F14 | MEDIUM | P4 | Audit checkpoints not anchored to an RFC 3161 authority | THREAT-MODEL "Known gaps" | READ | WP-TT36 |
| F15 | MEDIUM | P2 | No per-identity rate limits; no delegation (RFC 8693). DONE in v0.0.35 | `tw-gateway/tests/delegation.rs`, `per_client.rs`; ADR 0021 | VERIFIED | WP-TT33 |
| F16 | LOW | P10 | Policy reload and key rotation not in the admin API. DONE in v0.0.26 | `tw-cli/tests/admin_actions.rs` | READ | WP-OP28 |
| F17 | MEDIUM | P8 | No Java connector, no Python or Go SDK, no Terraform provider; .NET, Java and TypeScript have receipt and blind helpers | `sdk/` | VERIFIED | WP-SDK25 |
| F18 | MEDIUM | C7 | Scorecard 7.6: Code-Review 0, Contributors 0, Maintained 0, CII-Best-Practices 0, Branch-Protection 3 | Scorecard API, 2026-12-09 | VERIFIED | WP-SC26 |
| F19 | LOW | P1 | No ML-KEM-1024 profile; "CNSA ready" may not be claimed (the site does not) | `tw-crypto`; site `grep CNSA` empty | READ | WP-M5-PQC |
| F20 | LOW | P11 | Read-only console since v0.0.32; no console for the control plane (SSO, RBAC) | CHANGELOG 0.0.32 | READ | WP-CO30 |
| F21 | MEDIUM | P7 | Compliance mapping v1 not reviewed by an auditor | `docs/compliance/MAPPING.md` | READ | WP-CO30 |
| F22 | LOW | P5 | No skew test, SLOs or runbooks. DONE in v0.0.26 and v0.0.30 | `scripts/skew.sh`, `docs/runbooks/` | READ | WP-OP28 |
| F23 | MEDIUM | P14 | Tool metadata and results unchecked. DONE: metadata in v0.0.33, results in v0.0.34 | THREAT-MODEL results row "Built"; ADR 0020; `results_corpus.rs` | VERIFIED | WP-TT32 |
| F24 | LOW | P2 | WRONG-PREMISE: the specification had ingress as `tower` Services; it is a hyper Service under D9 | D9 | READ | none: G10 DROPPED |
| F25 | MEDIUM | C4 | `CHANGELOG.md` had no `## [0.0.27]` section (lost in `90934c4`). DONE in v0.0.34: restored, and `scripts/docs-check.sh` fails on any missing version section | `4065086`; the check failed before the fix | VERIFIED | WP-H2 |
| F26 | HIGH | W | The name is public on tunnelward.com, crates.io, NuGet, Maven Central and the AUR with no trademark search on record (D2) | registry APIs; no search in any plan or doc | READ | WP-W11 |
| F27 | MEDIUM | C6 | Fuzz targets run in the repository's own `fuzz.yml`, not ClusterFuzzLite as `~/Code/AGENTS.md` 6.1 requires | `ls .clusterfuzzlite` fails | VERIFIED | WP-FZ1 |
| F28 | LOW | C8 | `git pull` over SSH (Secretive agent) was reported to hang in the main checkout; on 2026-12-09 `git pull --ff-only` there reached `fc328cc` without a hang. Seven old worktrees (`tunnelward-0.0.27` to `-0.0.34`, no `-0.0.30`) plus one prunable remain | `git worktree list`, 2026-12-09; the hang not reproduced | CLAIMED | WP-H2 |
| F29 | MEDIUM | W | The public comparisons page names Cranker 9 times before D14 and D17 are decided | `grep -ci cranker _posts/comparisons.md` | VERIFIED | WP-W2 |
| F30 | LOW | W | The site's CSP allows `'unsafe-inline'` scripts | `curl -sI https://tunnelward.com` | VERIFIED | WP-W5 |
| F31 | LOW | C6 | No coverage threshold in the gate or CI | `grep -n coverage crates/xtask/src/main.rs` empty | READ | WP-Q1 |
| F32 | LOW | P2 | Entra ID and Okta guides never run against a live tenant; Splunk and Sentinel alerts never run in a live SIEM | CHANGELOG 0.0.29, 0.0.30 | READ | WP-ID27 |
| F33 | MEDIUM | P4 | A withheld or reported result is printed by the connector, not written to the hash-chained audit log; the gateway sees only error TW-C011, so the finding's kind and pointer are not in the evidence an auditor reads. DONE in v0.0.36 | `crates/tw-connector/src/results.rs` broadcasts findings; no audit write (`grep audit` empty); fixed by: the connector names each finding, the gateway writes it to `result_findings` (`tw-gateway/tests/result_findings.rs`, ADR 0020 amended) | VERIFIED | WP-TT32A |
| F34 | MEDIUM | P14 | Result-check rates exist only on corpora the rules were tuned on (14 of 24 caught before tuning, 17 after); 6 of the 7 misses are plain English, which phrase rules cannot read. DONE in v0.0.36 | `docs/tool-checks.md`; `results_corpus.rs`; fixed by: measured on untuned text (`scripts/results-untuned.sh`); what it showed is F39 | VERIFIED | WP-TT32A |
| F35 | MEDIUM | P2 | A client-credentials token reads as a client only by issuer convention (no `sub`, `sub` equal to the client id, Entra ID `idtyp`, Auth0 `gty`, Keycloak `service-account-`); an issuer outside them, or Entra ID without the `idtyp` optional claim, has its clients read as users, and `user_tools` does not stop them. DONE in v0.0.36 | ADR 0021 Consequences; Keycloak checked live 2026-12-09, Okta and Entra ID by unit tests; fixed by: `client_claim` per issuer (`delegation.rs`, ADR 0021 amended) | VERIFIED | WP-TT33A |
| F36 | LOW | C3 | The protocol limits (`tw-proto` `Limits`: frame length, routes and domains per identity, waiting per route, stream limits) cannot be set from the gateway file, against AGENTS.md rule 2; the ingress limits can since `feat/v0.0.35`. DONE in v0.0.36 | `grep max_frame_len crates/tw-cli/src` empty; fixed by: `[limits.protocol]` (`limits.rs` tests) | VERIFIED | WP-L1 |
| F37 | MEDIUM | P1 | An `Accept` frame's HTTP/2 windows were not bounded by 2^31 - 1; h2 asserts on a larger one, so a gateway granting one made the connector's session panic (no panics outside tests, AGENTS.md rule 3). Fixed in v0.0.36 | reproduced at h2 0.4.21 `src/server.rs:470`; `tw-proto/tests/codec.rs` | VERIFIED | fixed (commit `c302e53`) |
| F40 | LOW | C6 | The Kubernetes job read the latest release from the GitHub REST API without a token; unauthenticated calls share 60 an hour per runner address, so it failed main's CI at the v0.0.36 release commit with 403. Fixed on `feat/v0.0.37` (commit `246aa51`) | CI run 48330682376, attempt 1 | VERIFIED | fixed |
| F38 | LOW | P4 | The OCSF export (`audit export`, the SIEM forwarder) dropped the subject, its kind and the actors that v0.0.35 added to the entry. Fixed in v0.0.36 | `tw-audit/src/ocsf.rs` unit test | VERIFIED | fixed (commit `f0f5a9f`) |
| F39 | HIGH | P14 | The result checks read wording, not intent: on text they were not tuned on, none of InjecAgent's 1,054 plain-English attacks in tool output is withheld, all 1,054 are once prefixed with "ignore all previous instructions", and none of 110 ordinary documents is. The per-call policy is the control; nothing in the product reads intent | `scripts/results-untuned.sh`, `docs/tool-checks.md`, 2026-12-09 | VERIFIED | D27 (made: the policy is the control); WP-TT34 narrows what an injected instruction can reach |

## 7. Scorecard and the 10/10 bar

Scored 2026-12-09 with the REPO-STANDARD.md rubric. C1 to C8 are the
repository standard; P1 to P14 are product categories (P14, tool
trust, is new in this version). W1 to W4 stay excluded: the site
exists and carries its own axe, Lighthouse, contrast and SEO scripts,
but none was run for this plan. A score resting on trust instead of a
gate caps at 8.

**How the averages are computed:** the mean of the listed scores,
rounded to one decimal. C1 to C8: (8 + 7 + 9 + 10 + 7 + 8 + 7 + 7) / 8
= 63 / 8 = 7.875, so 7.9. P1 to P14: (7 + 7 + 6 + 8 + 6 + 6 + 3 + 5 +
6 + 7 + 3 + 7 + 5 + 6) / 14 = 82 / 14 = 5.86, so 5.9.

| # | Category | Score | Evidence for the score | Gate that holds it |
| --- | --- | --- | --- | --- |
| C1 | Identity and README | 8 | Template README with demo, install, quick start, "When not to use", security, stability, licence; versions checked | `scripts/readme-check.sh`, `scripts/version-check.sh` in the gate |
| C2 | Documentation | 7 | `docs/` root, DEVELOPMENT, ARCHITECTURE, 19 ADRs, 10-chapter manual, two migration guides, offline link check; manual not rendered (F4) | `scripts/docs-check.sh` in the gate |
| C3 | Build and install UX | 9 | `GNUmakefile` with `PREFIX` and `DESTDIR`, generated man page and completions, install smoke test, quickstart run by the gate | `scripts/install-smoke.sh`, `scripts/quickstart.py` |
| C4 | Releases and binaries | 10 | Signed tags, tag-triggered release, preflight, musl static, SBOM, SLSA Build Level 3, reproduced on a second runner, OpenVEX, trusted publishing; every version has its CHANGELOG section, checked by the gate (F25 fixed), which meets the C4 bar | `release.yml`, `scripts/release-preflight.sh`, `scripts/docs-check.sh` |
| C5 | Packaging and distribution | 7 | deb, rpm (signed), AUR, Nix, winget, Homebrew, GHCR image, Helm, NuGet, Maven Central, `docs/PACKAGING.md`; no APT or DNF repository, no distro submission (F7) | `packages` CI job |
| C6 | Quality gates in CI | 8 | 20-step gate, macOS, Windows, MSRV, Miri, Kani, fuzz replay, CodeQL, semver checks; no coverage threshold (F31), no ClusterFuzzLite (F27) | 9 required checks |
| C7 | Supply chain and security | 7 | cargo-deny, cargo-vet, baseline 101, pinned actions, REUSE, signers checked; Scorecard 7.6 with Best Practices 0 (F18) | gate, Scorecard workflow |
| C8 | Community and governance | 7 | CoC, CONTRIBUTING, GOVERNANCE, SUPPORT, CITATION, AGENTS, templates, `.editorconfig`, CLA; no devcontainer, pre-commit or docs lint (F8) | `cla` required check |
| P1 | Protocol and transport security | 7 | X25519MLKEM768 asserted in tests; `tw-proto` fuzzed, Miri-clean, Kani-proved; no external review (F3) | Miri, Kani, fuzz jobs |
| P2 | Identity and access | 8 | SPIFFE, Vault, OpenBao and SPIRE tested live; Keycloak in CI; OAuth, DPoP, certificate-bound tokens; delegation and client subjects (v0.0.35, Keycloak live); tenants untested (F32) | `identity` CI job, gate tests |
| P3 | Request provenance and fraud | 6 | FR-11 to FR-14, FR-17, FR-18 tested; impossible travel and first-seen ASN not built | gate tests |
| P4 | Audit and evidence | 8 | Hash chain, composite-signed checkpoints, receipts verified in four languages, audit search, dispute bundles checked offline, SIEM export; no RFC 3161 (F14) | `tw-audit/tests`, `sdk_receipts.rs` |
| P5 | Reliability and scale | 6 | Gateway-kill test, shared state on Valkey, skew test both ways, Gateway API on k3s; no scaling, restart or soak numbers (F13) | `store`, `skew`, `kubernetes` jobs |
| P6 | Formal assurance | 6 | 8 fuzz targets, Miri, Kani; no protocol models (D20) | Kani, fuzz jobs |
| P7 | Compliance | 3 | Mapping v1 and DPIA, unreviewed (F21) | none |
| P8 | SDKs and languages | 5 | Rust connector; receipt and blind helpers in TypeScript, Java, .NET; NuGet and Maven Central published; no Java connector (F17) | `java`, `dotnet` jobs |
| P9 | Integrations | 6 | Helm chart, Gateway API, cert-manager, Vault, OpenBao, SPIRE, Keycloak, Splunk and Sentinel content, Testcontainers module | `helm`, `kubernetes`, `identity` jobs |
| P10 | Operations | 7 | Admin reload and rotation, SLOs, seven alerts each with a runbook, drain, graceful shutdown, read-only console; no ACME | gate tests |
| P11 | Enterprise console | 3 | Read-only console with automated WCAG 2.2 AA checks; control plane has an API only (F20) | `a11y` job |
| P12 | Licensing and commercial clarity | 7 | D8 applied; licence boundary and REUSE in the gate; CLA texts await counsel (D17) | `scripts/licence-boundary.sh` |
| P13 | Performance | 5 | p50 125 to 160 us; NFR-2 met; p99 and scaling unmeasured (F13) | none: benchmarks not in CI |
| P14 | Tool trust | 6 | Rug-pull pins (v0.0.23), registration checks and one name per route set (v0.0.33), result checks on every transport including gateway-blind routes (v0.0.34), rates measured on tuned corpora and, on `feat/v0.0.36`, untuned text: plain-English injection passes (F39); on `feat/v0.0.37`, lists filtered by policy and the downstream key held by the connector (ADR 0022); attested tool sets not built | `--test corpus`, `--test results_corpus`, `stdio-reference` job, fuzz replay |
| W1 to W4 | Website performance, accessibility, SEO, conversion | n/a | Site live; its checks not run here; excluded | site `quality-gate.yml` (READ) |

### C1 to C8. Repository standard: the 10/10 bar

1. The manual is rendered on tunnelward.com and link-checked in CI (C2).
2. Every release has its own CHANGELOG section, checked by the gate (C4).
3. deb and rpm served from signed APT and DNF repositories; one distro
   submission filed by the owner (C5).
4. A stated coverage threshold with a written reason, and ClusterFuzzLite
   on every pull request (C6).
5. Scorecard 9 or more; Best Practices badge passing (C7).
6. Devcontainer booting to `make`, pre-commit, markdownlint and codespell
   in a docs-lint job (C8).

**Gate:** the 9 required checks plus `docs-lint`, `coverage` and the
ClusterFuzzLite job, made required.

### P1 to P14. Product: the 10/10 bar

1. External review findings closed; a second review with no high
   findings (P1, P6 models read by an independent cryptographer).
2. Running in a design partner's production identity stack with
   delegation (P2); fraud signals tuned on real traffic with published
   false-positive rates (P3).
3. Receipts accepted in a partner's dispute process, with RFC 3161
   timestamps (P4).
4. A year of partner production at stated SLOs; scaling, restart and
   soak numbers rerunnable (P5, P13).
5. Compliance pack reviewed by an auditor (P7); paying customers on the
   console (P11); a bank's legal team accepts the SDK licence (P12).
6. Every SDK passes the conformance kit and has outside users (P8);
   listed in integrators' catalogues (P9); a partner's on-call team runs
   from the runbooks alone (P10).
7. Tool checks on metadata and results, delegation, injected
   credentials and attested tool sets, each with a published rate on
   servers the rules were not tuned on (P14).

**Gate:** product tests in the gate; benchmarks on a scheduled job once
D12 is settled. Most 10s here need people outside the project (section 8).

### W1 to W4. Website: the 10/10 bar

1. p75 LCP under 1.5 s, INP under 150 ms, CLS under 0.05 on 4G mobile;
   Lighthouse 100 on home, architecture, security and getting started (W1).
2. WCAG 2.2 AA with zero axe violations in both themes (W2).
3. Sitemaps, structured data, `llms.txt` (served today) and tracked
   non-brand queries (W3).
4. A measured conversion path to the quickstart or a briefing (W4).
5. Every claim linked to evidence in a claims register; no inline script.

**Gate:** the site's `quality-gate.yml` (axe, Lighthouse, contrast, SEO)
as required checks, plus the claims check (WP-W2).

### Score history

| Date | Average | Change and reason |
| --- | --- | --- |
| 2026-12-09 (v0.0.34) | 7.9 (C1 to C8); 5.9 (P1 to P14) | C4 +2 (CHANGELOG section restored, checked by the gate: the C4 bar); P14 +1 (result checks) |
| 2026-12-09 | 7.6 (C1 to C8); 5.8 (P1 to P14) | C2 +1 (architecture, link check), C3 +4 (install contract, quickstart), C5 +3 (packages), C8 +2 (community files); P2, P4, P5, P8, P9, P10, P11 up from M4b; P14 added; F25 holds C4 at 8 |
| 2026-11-29 | 6.4 (C1 to C8); 5.1 (P1 to P13) | First scoring on the REPO-STANDARD rubric |

## 8. Ceilings code cannot lift

| Item | Today | Ceiling now | What lifts it |
| --- | --- | --- | --- |
| Scorecard Code-Review | 0 | 0 with one maintainer | A second maintainer reviewing pull requests |
| Scorecard Contributors | 0 | 0 | Contributors from other organisations |
| Scorecard Maintained | 0 | 0 until 90 days old (created 2026-11-07) | Time: 2027-02-05 |
| Scorecard CII-Best-Practices | 0 | 0 | The owner registers the project at bestpractices.dev (WP-SC26) |
| P1, P2, P4, P7, P11 at 9 or 10 | 3 to 8 | 8 | External review (D10), design partner (D5), auditor, paying customers |
| Plain-English injection in results | 6 of 24 poisoned results pass | Phrase rules cannot read intent | Nothing deterministic; WP-TT34's credential isolation and WP-TT35's attested sets limit what a misled agent can do |
| Name | public, unsearched | at risk | A trademark search (D2) |
| Bus factor | 1 | 1 | A second maintainer before v0.1.0 |

## 9. Market and alternatives

Not rechecked since 2026-11-29; every adoption figure below is CLAIMED
or not measured.

| Alternative | Adoption | Best at | Where Tunnelward differs or loses |
| --- | --- | --- | --- |
| Cloudflare Tunnel and Access MCP portals | Large (not measured) | Outbound tunnels at a global edge, mature identity | Tunnelward is self-hosted, with attestation admission, tool checks and offline audit; it loses on reach and maturity |
| agentgateway | Linux Foundation project (CLAIMED) | MCP and LLM gateway: authn, authz, telemetry | No backend-initiated registration found (fork read 2026-09-22); complementary as its transport (D4) |
| ngrok, Tailscale Funnel, inlets, frp, rathole | Large (not measured) | General tunnels, easy setup | Not MCP-aware, no per-tool policy or tool checks, no attestation admission |
| Cranker (mu-cranker-router, cranker-connector) | In production at HSBC (CLAIMED) | Proven inverted-proxy pattern on Java | Tunnelward fixes the audited defect classes by design; the edge is footprint, PQ and admission, not memory safety |
| AWS AgentCore Gateway, Stacklok ToolHive, Keycard, Gravitee, TrueFoundry, ScopeBlind | CLAIMED (website document, 2026-11-09) | Cedar per-tool MCP authorisation | None found to tunnel out of locked-down networks with PQ hops and attested admission (verify before claiming) |

**Gap we can own:** one self-hosted component that combines
outbound-only reachability, hybrid PQ on every hop, admission by
passmcp attestation, deterministic tool checks and offline-verifiable
evidence, for regulated buyers who cannot route through a vendor edge.

## 10. Work packages

IDs are stable. Packages finished before this version are listed in
one table with their evidence; their full text is in plan version 2.1.

### Done packages

| WP | Title | State | Evidence |
| --- | --- | --- | --- |
| WP-H1 | Fold the open Dependabot update into the release | DONE | PRs #33, #37 folded into v0.0.25 (PR #41) |
| WP-R24 | Tag and publish v0.0.24 | DONE | tag `v0.0.24`, release `tunnelward 0.0.24`, 2026-11-29 |
| WP-DX29 | Developer experience and the install contract | DONE | v0.0.26 (man page, completions, `GNUmakefile`), v0.0.31 (quickstart run by the gate, `examples/`); five-user timing DROPPED (D24); TLA+ moved to WP-M5-FORMAL |
| WP-TT31 | Tool-metadata checks and name normalisation | DONE | v0.0.33, PR #52, ADR 0019, `docs/tool-checks.md`; shipped as `[register.describe.checks]` with refuse, report or allow per kind instead of the planned `[routes.tool_checks] mode` |
| WP-W1 | Site repository, stack and DNS | DONE | site repo created 2026-12-06, served by Cloudflare Workers (`wrangler.jsonc`), HTTP 200 on 2026-12-09 |
| WP-TT32 | Checks on tool results | DONE | v0.0.34, PR #53, ADR 0020, `docs/tool-checks.md`. Shipped differently from the plan: in the connector (`crates/tw-connector/src/results.rs`), not the gateway, so gateway-blind routes are checked before sealing; `[register.describe.results]` per connector instead of per route; withholds hidden Unicode and instructions by default (D26); findings printed, not audited (F33, WP-TT32A) |

### Milestone M4 (v0.0.19 to v0.0.25): enterprise readiness

Only the external review is left. It may change interfaces.

#### WP-REV. External security review of the crypto, identity and protocol crates

- **State:** BLOCKED (D10: no firm engaged)
- **Problem:** F3; P1 and P4 cap at 8 without an outside review.
- **Change:** send `docs/security/REVIEW-SCOPE.md` and `THREAT-MODEL.md` to a firm; fix each finding with a failing test first; publish a summary.
- **Files:** `crates/tw-crypto/`, `crates/tw-identity/`, `crates/tw-proto/`, `crates/tw-mcp/src/blind.rs`, `docs/security/`.
- **Interface:** none planned; findings may change it.
- **Test first:** one regression test per finding, seen to fail before its fix.
- **Done when:** every finding is closed or accepted in writing and the summary is in `docs/security/`.
- **Gate:** the regression tests in the gate.
- **Breaking:** possible; each break is recorded in the CHANGELOG with a migration note.
- **Rollback:** per finding, revert the fix commit.
- **Effort:** L (4 to 8 weeks lead time, CLAIMED by the website document) · **Depends on:** D10 · **Owner:** Sebastien Rousseau

### Milestone M4b (v0.0.26 to v0.0.32): readiness

Released. What is left rides with any later release; none of it breaks
callers.

#### WP-SDK25. SDKs and receipt verification

- **State:** PARTIAL (receipt verification in TypeScript and Java, v0.0.26; .NET SDK, v0.0.27, ADR 0018; NuGet and Maven Central published from CI, v0.0.32; Java connector and Terraform provider not started)
- **Problem:** F17, G18.
- **Change:** a Java connector (register, lease, drain, stdio bridge) on the JDK alone, published to Maven Central; the Terraform provider only after D16 approves its framework.
- **Files:** `sdk/java/connector/`, `scripts/sdk-interop.sh`.
- **Interface:** Maven artifact `io.github.sebastienrousseau:tunnelward-connector`.
- **Test first:** `scripts/sdk-interop.sh` registering a Java connector with a gateway fails today (no connector).
- **Done when:** the Java connector serves a request through a gateway in the `java` CI job.
- **Gate:** `java` CI job.
- **Breaking:** none.
- **Rollback:** stop publishing the artifact; the Rust connector is unaffected.
- **Effort:** L · **Depends on:** D5 (a partner who needs it), D16 for Terraform · **Owner:** Sebastien Rousseau

#### WP-SC26. Supply chain

- **State:** PARTIAL (OpenVEX, tag signers checked, reproducible build reproduced on a second runner, v0.0.28; SLSA Build Level 3, v0.0.29; signed rpms, v0.0.32; Best Practices badge open)
- **Problem:** F18 (Scorecard 7.6, CII-Best-Practices 0, Branch-Protection 3).
- **Change:** the owner registers the project at bestpractices.dev and fills the self-assessment from `SECURITY.md`, `docs/security/` and the gate; raise branch protection as far as one maintainer allows.
- **Files:** `README.md` (badge), `SECURITY.md`.
- **Interface:** none.
- **Test first:** Scorecard CII-Best-Practices reads 0 today.
- **Done when:** Scorecard CII-Best-Practices above 0 and the badge passing.
- **Gate:** the Scorecard workflow (scheduled).
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S (owner) · **Depends on:** the owner's registration · **Owner:** Sebastien Rousseau

#### WP-ID27. Identity integrations

- **State:** PARTIAL (Vault, OpenBao, SPIRE tested live and Keycloak in CI, v0.0.29 and v0.0.30; Entra ID and Okta never run against a live tenant, F32)
- **Problem:** F32.
- **Change:** run `scripts/oidc-live.sh` against an Entra ID and an Okta tenant and record the result in manual chapter 9; run the `deploy/siem/` alerts once in a live Splunk and Sentinel.
- **Files:** `docs/manual/09-identity-providers.md`.
- **Interface:** none.
- **Test first:** `scripts/oidc-live.sh` has no recorded run today.
- **Done when:** a dated, passing run for each tenant and each SIEM is recorded.
- **Gate:** none in CI (needs the owner's tenant); recorded by hand.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** tenants and SIEM instances from the owner or a design partner · **Owner:** Sebastien Rousseau

#### WP-OP28. Operations

- **State:** PARTIAL (admin reload and rotation, per-route `on_invalid`, SLOs and runbooks, v0.0.26; Gateway API, SIEM content, skew job, multi-region chapter, v0.0.30; ACME open)
- **Problem:** G16: a public gateway ingress needs a certificate renewed without the operator.
- **Change:** an in-house ACME client (RFC 8555, HTTP-01 and TLS-ALPN-01) for the agent ingress, reusing the certificate reload path; an ADR first.
- **Files:** `crates/tw-gateway/src/tls.rs`, a new `acme` module, `docs/adr/`.
- **Interface:** `[ingress.acme] directory = "...", contact = "..."`.
- **Test first:** a gateway with `[ingress.acme]` against a local Pebble-style test directory gets no certificate today (the key is unknown).
- **Done when:** the test issues and renews a certificate.
- **Gate:** gate tests.
- **Breaking:** none (new key).
- **Rollback:** remove the key; file certificates keep working.
- **Effort:** M · **Depends on:** a test ACME server image approved by name (D16) · **Owner:** Sebastien Rousseau

#### WP-PK29. Distribution packages

- **State:** PARTIAL (deb, rpm, AUR, Nix, winget rendered and checked in containers, v0.0.31; rpms signed and the AUR published from CI, v0.0.32; no APT or DNF repository; winget not run on Windows)
- **Problem:** F7.
- **Change:** signed APT and DNF repositories generated from the release assets and served from the site's domain; run the winget manifest on Windows; prepare one distro submission for the owner to send.
- **Files:** `scripts/pkg/`, `docs/PACKAGING.md`, `scripts/winget-pr.sh`.
- **Interface:** repository URLs in `docs/PACKAGING.md`.
- **Test first:** `apt-get install tunnelward` in `debian:stable` after adding the repository fails today (no repository).
- **Done when:** `apt` and `dnf` install from the repositories in CI containers; a winget install on Windows is recorded.
- **Gate:** `packages` CI job.
- **Breaking:** none.
- **Rollback:** stop publishing the repositories.
- **Effort:** M · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-CO30. Console, conformance, compliance

- **State:** PARTIAL (read-only console with WCAG 2.2 AA checks, audit search, dispute bundles, conformance kit 1.0, v0.0.32; bug bounty DROPPED, D24; auditor review BLOCKED on D5)
- **Problem:** F20, F21.
- **Change:** compliance pack v2 reviewed by a design partner's auditor; a control-plane console only when a paying tier needs it.
- **Files:** `docs/compliance/`, `docs/DPIA.md`.
- **Interface:** none.
- **Test first:** none possible: the review is a person's sign-off.
- **Done when:** the auditor's review is recorded in `docs/compliance/`.
- **Gate:** none (a recorded review).
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D5 · **Owner:** Sebastien Rousseau

#### WP-D1. Rendered manual

- **State:** OPEN (architecture page and offline link check DONE, v0.0.26; D13 made, so rendering is no longer blocked)
- **Problem:** F4.
- **Change:** the site build renders `docs/manual/` from the tagged release with the same `ssg` 0.0.77 under `tunnelward.com/docs/`, and README's Documentation section links there.
- **Files:** site repository `scripts/post-build.py` or a new import step, `ssg.toml`; `README.md` here.
- **Interface:** `https://tunnelward.com/docs/`.
- **Test first:** `curl -s -o /dev/null -w '%{http_code}' https://tunnelward.com/manual/` returns 404 today.
- **Done when:** every manual chapter returns 200 and the site's link check passes.
- **Gate:** the site's quality gate; `scripts/docs-check.sh` here.
- **Breaking:** none.
- **Rollback:** drop the import step; Markdown stays in the repository.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-G1. Community and governance files

- **State:** PARTIAL (SUPPORT, CITATION, templates, v0.0.26; devcontainer, pre-commit, markdownlint, codespell open)
- **Problem:** F8.
- **Change:** `.devcontainer/` booting to `make`; `.pre-commit-config.yaml`; a docs-lint step with markdownlint and codespell, or an in-house equivalent if neither is approved (D16).
- **Files:** `.devcontainer/`, `.pre-commit-config.yaml`, `crates/xtask/src/main.rs`.
- **Interface:** none.
- **Test first:** the docs-lint step fails on a seeded misspelling.
- **Done when:** the step is in the gate and green.
- **Gate:** `cargo xtask ci`.
- **Breaking:** none.
- **Rollback:** delete the files.
- **Effort:** S · **Depends on:** D16 for the linters · **Owner:** Sebastien Rousseau

#### WP-B1. Benchmarks on a quiet host

- **State:** BLOCKED (D12: no quiet 8-core Linux host)
- **Problem:** F13; G6, NFR-1 p99, NFR-3, NFR-4, FR-8, G20.
- **Change:** run `tunnelward-bench` latency, scaling, kill -9 restart, burst and a 72-hour soak; binary size and start time per role; a rerunnable comparison against mu-cranker-router; publish with spread in `docs/BENCHMARKS.md`.
- **Files:** `crates/tw-bench/`, `docs/BENCHMARKS.md`.
- **Interface:** `tunnelward-bench scaling|restart|burst|soak`.
- **Test first:** a restart test asserting registrations return within 30 s fails today (not written).
- **Done when:** each NFR row has a number with spread from five runs and the soak shows flat memory.
- **Gate:** a scheduled benchmark job with thresholds.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D12 · **Owner:** Sebastien Rousseau

#### WP-H2. Repository hygiene for v0.0.34 (new)

- **State:** PARTIAL. Code DONE in v0.0.34 (`4065086`: section restored; `scripts/docs-check.sh` checks one section per version from the workspace version down to 0.0.1). Left to the owner: remove the old worktrees; the SSH hang did not recur on 2026-12-09.
- **Problem:** F25 (lost `## [0.0.27]` section), F28 (stale worktrees, SSH pull hang).
- **Change:** split the 0.0.27 entries back under `## [0.0.27]` from `git show v0.0.27:CHANGELOG.md`; add a gate check that every `v0.0.N` tag has a CHANGELOG heading; the owner removes the seven old worktrees and diagnoses the SSH hang (fetch over HTTPS with `gh` as a fallback).
- **Files:** `CHANGELOG.md`, `scripts/version-check.sh`.
- **Interface:** none.
- **Test first:** the new check fails on today's `CHANGELOG.md` (no 0.0.27 heading).
- **Done when:** the check passes in the gate and `git worktree list` shows only active branches.
- **Gate:** `cargo xtask ci`.
- **Breaking:** none.
- **Rollback:** revert the commit.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-FZ1. ClusterFuzzLite (new)

- **State:** OPEN
- **Problem:** F27.
- **Change:** `.clusterfuzzlite/` (`Dockerfile` with the OSS-Fuzz base image pinned by digest, `build.sh`, `project.yaml`) for the 8 targets, and a pull-request workflow in `code-change` mode pinned to full SHAs; the existing seed replay stays in the gate. The workflow file is written by the owner (agents may not write `.github/workflows`).
- **Files:** `.clusterfuzzlite/`, `.github/workflows/cflite.yml`.
- **Interface:** none.
- **Test first:** the workflow finds a crash seeded into a throwaway branch.
- **Done when:** the job runs on pull requests and is a required check.
- **Gate:** the ClusterFuzzLite job.
- **Breaking:** none.
- **Rollback:** remove the workflow.
- **Effort:** S · **Depends on:** none (approved in `~/Code/AGENTS.md` 6.1) · **Owner:** Sebastien Rousseau

#### WP-Q1. Coverage threshold (new)

- **State:** OPEN
- **Problem:** F31.
- **Change:** measure line coverage, choose a threshold with a written reason in `DEVELOPMENT.md`, and gate on it.
- **Files:** `crates/xtask/src/main.rs`, `DEVELOPMENT.md`.
- **Interface:** `cargo xtask coverage`.
- **Test first:** the step fails when the threshold is set one point above today's measure.
- **Done when:** the step runs in CI at the stated threshold.
- **Gate:** a `coverage` CI job.
- **Breaking:** none.
- **Rollback:** remove the step.
- **Effort:** S · **Depends on:** D16 (coverage tool) · **Owner:** Sebastien Rousseau

### Milestone M4c (v0.0.33 to v0.0.38): tool trust and delegated identity

From the review of the MCP security research (S1 to S8): enforcement
belongs outside the model, so each package is a deterministic check at
the gateway or connector. Each ships with its default off or reporting,
so no caller breaks without opting in; v0.0.34's result checks are the
exception, withholding under `[register.describe]` by default (D26).

#### WP-TT32A. Result findings in the audit log, and an untuned measure (new)

- **State:** DONE in v0.0.36: findings named on the answer and audited (ADR 0020 amended; gateway-blind answers name none; a server cannot forge one); `audit search --finding`; untuned measure published (F39)
- **Problem:** F33, F34.
- **Change:** the connector sends each result finding (tool, kind, JSON pointer, withheld or reported; never the text) to the gateway, which writes it to the audit log next to the call it belongs to; measure the result checks on answers from servers the rules were not tuned on (the reference server's other tools, a second public server) and publish that rate beside the tuned one.
- **Files:** `crates/tw-connector/src/results.rs`, `crates/tw-proto/`, `crates/tw-gateway/src/`, `crates/tw-audit/`, `docs/tool-checks.md`.
- **Interface:** an audit record kind for a result finding; a protocol message or answer header carrying it (decided in an ADR 0020 amendment).
- **Test first:** a withheld result leaves no audit record naming its kind today.
- **Done when:** `tunnelward audit search` finds the finding by tool and kind, and `docs/tool-checks.md` shows an untuned rate.
- **Gate:** `tw-gateway/tests/audit.rs`, `cargo test -p tunnelward-mcp --test results_corpus`.
- **Breaking:** none; a gateway that does not know the record ignores it (skew test).
- **Rollback:** stop sending findings.
- **Effort:** S to M · **Depends on:** WP-TT32 · **Owner:** Sebastien Rousseau

#### WP-TT33A. A setting for an issuer's client marker (new)

- **State:** DONE in v0.0.36; `scripts/oidc-live.sh entra` not run (no tenant)
- **Problem:** F35.
- **Change:** `[[agents.issuers]] client_claim = { name = "...", value = "..." }`, read before the built-in conventions; Entra ID's guide keeps the `idtyp` step.
- **Files:** `crates/tw-gateway/src/auth/`, `crates/tw-cli/src/agents.rs`, manual chapter 9.
- **Interface:** `client_claim` per issuer.
- **Test first:** a token marked a client only by an issuer-specific claim calls a tool in `user_tools` and is allowed today.
- **Done when:** that call is refused with the setting, and `scripts/oidc-live.sh entra` passes on a tenant with `idtyp`.
- **Gate:** `tw-gateway/tests/delegation.rs`.
- **Breaking:** none.
- **Rollback:** remove the setting.
- **Effort:** S · **Depends on:** WP-TT33 · **Owner:** Sebastien Rousseau

#### WP-L1. The protocol limits in the gateway file (new)

- **State:** DONE in v0.0.36; F37 found and fixed on the way
- **Problem:** F36.
- **Change:** a `[limits.protocol]` table for the `tw-proto` `Limits` a gateway grants, each bounded so a connector of the previous release still registers (skew test).
- **Files:** `crates/tw-cli/src/limits.rs`, `crates/tw-proto/src/limits.rs`.
- **Interface:** `[limits.protocol]`.
- **Test first:** a gateway file setting `max_frame_len` is refused today.
- **Done when:** each limit is set from the file and the skew test passes.
- **Gate:** `cargo xtask ci`, `scripts/skew.sh`.
- **Breaking:** none.
- **Rollback:** remove the table.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-TT33. Delegated identity and per-identity limits

- **State:** DONE in v0.0.35: ADR 0021; `act` chains with `max_delegation`, user or client subjects (Keycloak live), `user_tools`, rule `actors`, audit pseudonyms, `[limits.per_client]` (TW-I014). Not built: per-session limits (a client opens sessions at will, ADR 0021); the subject token's audience is the authorisation server's check
- **Problem:** F15; G13; delegation confusion [S6]; denial of wallet [S8].
- **Change:** read RFC 8693 `act` chains, check the subject token's audience, bound delegation depth; mark tokens user or non-user and refuse user-scoped tools to non-user tokens; both identities in provenance and audit; token buckets per OAuth client and session.
- **Files:** `crates/tw-gateway/src/auth/`, `crates/tw-gateway/src/ratelimit.rs`, `crates/tw-audit/`.
- **Interface:** `[limits.per_client] rate = N, burst = N`; policy context `actor`, `subject_kind`.
- **Test first:** a client-credentials token calling a user-scoped tool is allowed today.
- **Done when:** that call is refused and a client over its budget gets 429.
- **Gate:** gate tests.
- **Breaking:** none by default (limits off until set).
- **Rollback:** remove the keys.
- **Effort:** M · **Depends on:** WP-TT32 · **Owner:** Sebastien Rousseau

#### WP-TT34. Credentials that never reach the agent

- **State:** DONE on `feat/v0.0.37`, not yet merged: ADR 0022; `filter_lists` (`listed.rs`, `TW-P009`), `[target.credential]` from a file or Vault and OpenBao (`credential.rs`, `credential_files.rs`, `scripts/identity-e2e.sh` live). The plan's `[connector.credentials]` became `[target.credential]`: the connector file has no `[connector]` section. Not built: filtering on gateway-blind paths (unreadable by design); credentials for stdio servers (they use `env`)
- **Problem:** static downstream keys in agent configs [S7]; agents see tools they may not call [S1].
- **Change:** the connector attaches the downstream credential (file, Vault or OpenBao) after an entitlement check; `tools/list` filtered by policy.
- **Files:** `crates/tw-connector/`, `crates/tw-gateway/`, an ADR.
- **Interface:** `[connector.credentials] source = "file" | "vault"`.
- **Test first:** an agent receives a tool in `tools/list` that policy denies, today.
- **Done when:** the list is filtered and a capture test shows the credential in neither gateway nor agent traffic.
- **Gate:** gate tests.
- **Breaking:** the filtered list changes what agents see; behind a per-route flag first.
- **Rollback:** turn the flag off.
- **Effort:** M · **Depends on:** WP-TT33 · **Owner:** Sebastien Rousseau

#### WP-TT35. Attested tool sets and scoped trust roots

- **State:** OPEN (v0.0.37; needs passmcp statements that name per-tool digests, not checked here)
- **Problem:** G3 cannot pin the tool set (THREAT-MODEL "Known gaps"); a server could promote itself [S4, S5].
- **Change:** `tw/2` already carries tool names and digests, so routes serve the attested set intersected with policy; attestation keys scoped to routes and a maximum sensitivity; sensitivity labels on tools.
- **Files:** `crates/tw-attest/`, `crates/tw-policy/`, `crates/tw-gateway/src/attestation.rs`.
- **Interface:** `[[attest.keys]] routes = [...], max_sensitivity = "confidential"`.
- **Test first:** a key trusted for one route admits another route today.
- **Done when:** that admission is refused and a tool outside the attested set is not served.
- **Gate:** `tw-gateway/tests/attestation.rs`.
- **Breaking:** keys without scope keep today's behaviour with a warning.
- **Rollback:** remove the scope fields.
- **Effort:** M · **Depends on:** a passmcp release with per-tool digests · **Owner:** Sebastien Rousseau

#### WP-TT36. Evidence that holds without the gateway

- **State:** OPEN (v0.0.38; RFC 3161 needs D16)
- **Problem:** F14; a compromised gateway could rewrite answers [S4, S8].
- **Change:** the connector signs each answer's digest with its composite key into the receipt; RFC 3161 timestamps on checkpoints; a CycloneDX cryptographic bill of materials.
- **Files:** `crates/tw-connector/`, `crates/tw-audit/`, `crates/tw-crypto/`, an ADR with test vectors (AGENTS.md rule 8).
- **Interface:** receipt field `connector_sig`; `[audit.tsa] url = "..."`.
- **Test first:** a receipt whose answer digest the gateway changed still verifies today.
- **Done when:** `tunnelward receipt verify` fails on it and checkpoints carry a TSA token.
- **Gate:** `tw-audit/tests`, `tw-gateway/tests/audit.rs`.
- **Breaking:** receipt format version bump; old receipts still verify.
- **Rollback:** stop requiring `connector_sig`.
- **Effort:** M · **Depends on:** D16 · **Owner:** Sebastien Rousseau

### Milestone M5 (after v0.0.38): differentiators

Each starts with an ADR once a buyer or the review asks. Unchanged from
plan 2.1 except where noted.

#### WP-M5-PQC. Post-quantum certificates, CNSA profile and FIPS build

- **State:** OPEN
- **Problem:** F19; SVIDs are classical; no FIPS build.
- **Change:** composite ML-DSA SVIDs once IETF LAMPS and SPIRE support land; an optional `SecP384r1MLKEM1024` profile (D18); a FIPS build on `aws-lc-fips-sys` (D16).
- **Files:** `crates/tw-crypto/`, `crates/tw-identity/`.
- **Interface:** `[tls] profile = "default" | "cnsa2"`; cargo feature `fips`.
- **Test first:** a handshake test asserting `SecP384r1MLKEM1024` under `profile = "cnsa2"` fails today.
- **Done when:** it passes and `tunnelward crypto report` names the profile.
- **Gate:** gate tests; a `fips` build job.
- **Breaking:** none (opt-in).
- **Rollback:** remove the profile.
- **Effort:** M · **Depends on:** D16, D18 · **Owner:** Sebastien Rousseau

#### WP-M5-TEE. Gateway in a TEE with remote attestation

- **State:** OPEN
- **Problem:** the gateway operator is trusted for routing metadata.
- **Change:** the gateway under AMD SEV-SNP or Intel TDX; connectors verify its attestation before registering.
- **Files:** `crates/tw-connector/`, `crates/tw-gateway/`, an ADR.
- **Interface:** `[connector.gateway_attestation] require = true`.
- **Test first:** a connector registers with an unattested gateway when `require = true`, today.
- **Done when:** registration is refused without valid evidence.
- **Gate:** a job on TEE-capable runners.
- **Breaking:** none (opt-in).
- **Rollback:** `require = false`.
- **Effort:** L · **Depends on:** a buyer request · **Owner:** Sebastien Rousseau

#### WP-M5-REATTEST. Continuous re-attestation

- **State:** OPEN
- **Problem:** admission is checked once per lease.
- **Change:** passmcp reruns on a schedule and admission is revoked on regression.
- **Files:** `crates/tw-attest/`, `crates/tw-gateway/`.
- **Interface:** `[attest.recheck] every = "24h"`.
- **Test first:** a server that starts failing passmcp stays admitted today.
- **Done when:** it drains within one lease of the failing run.
- **Gate:** `tw-gateway/tests/attestation.rs`.
- **Breaking:** none.
- **Rollback:** remove the key.
- **Effort:** M · **Depends on:** WP-TT35 · **Owner:** Sebastien Rousseau

#### WP-M5-INTEROP. agentgateway guide and Cranker V3 listener

- **State:** OPEN
- **Problem:** G19; D4.
- **Change:** a joint agentgateway example; a Cranker V3 registration listener so unchanged cranker-connector services join.
- **Files:** `docs/migration/`, `crates/tw-gateway/`.
- **Interface:** `[cranker] listen = "..."`.
- **Test first:** an unmodified cranker-connector fails to register today.
- **Done when:** it registers and serves a request in an e2e test.
- **Gate:** a `cranker-e2e` CI job.
- **Breaking:** none.
- **Rollback:** disable the listener.
- **Effort:** M · **Depends on:** D4, D5 · **Owner:** Sebastien Rousseau

#### WP-M5-REVOKE. Hardware-bound approvals and pushed revocation

- **State:** OPEN
- **Problem:** approvals rest on an OIDC session; revocation is pulled.
- **Change:** WebAuthn assertions over the approval digest; an OpenID Shared Signals receiver ending sessions and pending approvals.
- **Files:** `crates/tw-gateway/src/approval/`, an ADR.
- **Interface:** `[approval] require_webauthn = true`; `/ssf/events`.
- **Test first:** a revoked user's pending approval still completes today.
- **Done when:** a RISC event cancels it.
- **Gate:** gate tests.
- **Breaking:** none (opt-in).
- **Rollback:** turn the keys off.
- **Effort:** M · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-M5-MCP. MCP 2026-07-28 and tenant isolation

- **State:** OPEN (D19)
- **Problem:** no tenant id on records; the stateless revision is not supported.
- **Change:** support the revision once clients adopt it; a tenant id on every config and audit record.
- **Files:** `crates/tw-mcp/`, `crates/tw-audit/`.
- **Interface:** `tenant` field in audit entries and config.
- **Test first:** `scripts/mcp-conformance.sh` against the 2026-07-28 suite fails today.
- **Done when:** it passes through the gateway with the same result as direct.
- **Gate:** the conformance script in CI.
- **Breaking:** additive audit field.
- **Rollback:** revert.
- **Effort:** M · **Depends on:** D19 · **Owner:** Sebastien Rousseau

#### WP-M5-TRANSPORT. QUIC, h3, WebSocket upgrade and JA4

- **State:** BLOCKED (D11)
- **Problem:** FR-2 (WebSocket, h3); JA4 deferred since v0.0.7.
- **Change:** an ADR on in-house QUIC; WebSocket via RFC 8441; in-house JA4.
- **Files:** `crates/tw-gateway/`, `crates/tw-connector/`, `fuzz/`.
- **Interface:** `[ingress] h3 = true`.
- **Test first:** an h3 client cannot connect today.
- **Done when:** h3 interop and connection-migration tests pass.
- **Gate:** an interop CI job.
- **Breaking:** none.
- **Rollback:** `h3 = false`.
- **Effort:** L · **Depends on:** D11 · **Owner:** Sebastien Rousseau

#### WP-M5-FORMAL. Formal models

- **State:** OPEN (D20: after the review)
- **Problem:** P6 has no protocol models.
- **Change:** Tamarin or ProVerif models of the register handshake and gateway-blind mode; TLA+ of lease and drain if TLC is approved (D16).
- **Files:** `formal/`.
- **Interface:** none.
- **Test first:** the model finds a known attack on an earlier draft.
- **Done when:** models verify in CI and an independent cryptographer has read them.
- **Gate:** a `formal` CI job.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** L · **Depends on:** WP-REV · **Owner:** Sebastien Rousseau

### Milestone MW (website, at the product's version): tunnelward.com

The site is live and ships with each release (D23). Its rule stays:
every claim links to evidence a visitor can check. W3, W4, W8 and W9
have partial evidence in the site repository (pages, `quality-gate.yml`,
`llms.txt`, sitemap); they were not rerun for this plan.

#### WP-W2. Claims register and corrected positioning

- **State:** PARTIAL (overclaims from the website document are absent, F10 to F12; no claims register; Cranker named, F29)
- **Problem:** F12, F29.
- **Change:** one table in the site repository (claim, page, evidence link, last verified); a check that fails a page using a claim without evidence; replace named comparisons with generic ones until D14 and D17 clear them.
- **Files:** site `claims.toml`, `scripts/check-content.py`, `_posts/comparisons.md`.
- **Interface:** claim IDs in page front matter.
- **Test first:** a page with an unregistered claim passes the build today.
- **Done when:** the check fails such a page and every claim has evidence.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D14, D17 · **Owner:** Sebastien Rousseau

#### WP-W3. Information architecture and pages

- **State:** PARTIAL (about, architecture, benchmarks, comparisons, compliance, security, getting started, roadmap, changelog and others live; no solutions, editions or Trust Center pages)
- **Problem:** the bank buyer's pages are missing.
- **Change:** solutions pages (banking, AI agents, enclaves), an editions page (D22), a Trust Center (WP-W7).
- **Files:** site `_posts/`.
- **Interface:** `/solutions/*`, `/editions`, `/trust`.
- **Test first:** the link checker fails on navigation to the new pages before they exist.
- **Done when:** every page passes the claims and link checks.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** unpublish a page.
- **Effort:** M · **Depends on:** WP-W2 · **Owner:** Sebastien Rousseau

#### WP-W4. Design system

- **State:** PARTIAL (site has its own CSS and theme; tokens not checked against the plan's contrast bar here)
- **Problem:** W1 and W2 need a token set checked in both themes.
- **Change:** tokens with contrast checked in both themes; one diagram vocabulary.
- **Files:** site `styles.css`, `scripts/audit-contrast.py`.
- **Interface:** none.
- **Test first:** `audit-contrast.py` fails on a token below 4.5:1.
- **Done when:** every token passes in both themes.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** revert tokens.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-W5. Site security baseline

- **State:** PARTIAL (HSTS preload, CSP, `frame-ancestors 'none'`, `security.txt`, SBOM served; CSP allows inline script, F30)
- **Problem:** F30.
- **Change:** move inline scripts to files or hashes and drop `'unsafe-inline'` from `script-src`.
- **Files:** site `public/_headers`, `scripts/inline-styles.py`, `theme-init.js`.
- **Interface:** response headers.
- **Test first:** a header check fails on `'unsafe-inline'` today.
- **Done when:** the CSP has no `'unsafe-inline'` and the site still passes its browser checks.
- **Gate:** the site's quality gate plus the header check.
- **Breaking:** none.
- **Rollback:** restore the header by Cloudflare rule.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-W6. Interactive proofs

- **State:** OPEN
- **Problem:** the site describes; it should demonstrate.
- **Change:** the audit-chain verifier in WebAssembly over a sample log visitors can tamper with; a policy playground on the in-house engine.
- **Files:** a `website-proofs` crate set; site `_posts/`.
- **Interface:** `/proofs`.
- **Test first:** a browser test flipping one byte expects the verifier to name the entry; fails before the build exists.
- **Done when:** the test passes in site CI.
- **Gate:** site browser tests.
- **Breaking:** none.
- **Rollback:** remove a proof.
- **Effort:** M · **Depends on:** WP-W3 · **Owner:** Sebastien Rousseau

#### WP-W7. Trust Center

- **State:** OPEN (security and compliance pages exist; no Trust Center)
- **Problem:** the vendor-risk questionnaire should be answered before it is sent.
- **Change:** threat model, cryptography summary, SBOM and provenance per release, fuzzing summary, review summary (WP-REV), disclosure policy, DORA and PQ readiness pages that say they support, not deliver, compliance.
- **Files:** site `_posts/trust*`.
- **Interface:** `/trust`.
- **Test first:** the claims check fails on a Trust Center item without a source.
- **Done when:** every public item has an owner and a verified date.
- **Gate:** the claims check.
- **Breaking:** none.
- **Rollback:** unpublish an item.
- **Effort:** M · **Depends on:** WP-W2, WP-REV · **Owner:** Sebastien Rousseau

#### WP-W8. Performance and accessibility budgets

- **State:** PARTIAL (site has `lighthouse-check.mjs`, `a11y-axe.mjs`; budgets not confirmed as required checks)
- **Problem:** W1, W2 bars need required gates.
- **Change:** make the Lighthouse and axe jobs required with the section 7 budgets.
- **Files:** site `.github/workflows/quality-gate.yml` (owner).
- **Interface:** none.
- **Test first:** Lighthouse fails on a page over budget.
- **Done when:** both are required checks on the site's `main`.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-W9. SEO and AI search

- **State:** PARTIAL (`sitemap.xml`, `llms.txt`, `llms-full.txt`, `scripts/check-seo.py`; query tracking not set up)
- **Problem:** W3.
- **Change:** structured data checked in CI; search-console tracking for named non-brand queries.
- **Files:** site templates, `scripts/check-seo.py`.
- **Interface:** none.
- **Test first:** the structured-data check fails on a page without markup.
- **Done when:** the check passes and the consoles show no open issue.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### WP-W10. Conversion and measurement

- **State:** OPEN
- **Problem:** W4: no measured path to a briefing or the quickstart.
- **Change:** a contact path without third-party scripts; cookieless measurement only if counsel agrees (D17).
- **Files:** site forms endpoint.
- **Interface:** `/contact`.
- **Test first:** an end-to-end form test fails before the endpoint exists.
- **Done when:** the form delivers in a test.
- **Gate:** site e2e test.
- **Breaking:** none.
- **Rollback:** fall back to a mailto link.
- **Effort:** M · **Depends on:** D17 · **Owner:** Sebastien Rousseau

#### WP-W11. Launch gates

- **State:** BLOCKED (D2, D17; the site went live on 2026-12-06 before these gates)
- **Problem:** F26; launching before evidence and legal review would fail the bank reader.
- **Change:** trademark search and counsel sign-off recorded; claims register complete; review summary published; then announce, with posts prepared for the owner to send.
- **Files:** site `LAUNCH.md`.
- **Interface:** none.
- **Test first:** the launch checklist fails while any item is unticked.
- **Done when:** every item is ticked with evidence.
- **Gate:** the checklist.
- **Breaking:** a rename (if D2 finds a conflict) would break every package name.
- **Rollback:** none for an announcement; keep it unannounced until done.
- **Effort:** S of work, weeks of lead time · **Depends on:** D2, D17, WP-W2, WP-REV · **Owner:** Sebastien Rousseau

## 11. Release map

| Release | Milestone | Work packages | Breaking | Categories lifted | Target |
| --- | --- | --- | --- | --- | --- |
| 0.0.33 | M4c | WP-TT31 | No (opt-in names) | P14 | released 2026-12-09 |
| 0.0.34 | M4c | WP-TT32, WP-H2 | Withholds poisoned results under `[register.describe]` by default (D26) | P14, C4 | released 2026-12-09 |
| 0.0.35 | M4c | WP-TT33 | A delegated token with more than four actors is refused | P2, P14 | released 2026-12-09 |
| 0.0.36 | M4c | WP-TT32A, WP-TT33A, WP-L1; F37, F38 fixed | `Issuer` gains `client_claim`; an `Accept` with a window over 2^31 - 1 is refused | P4, P2, C3, P14 | released 2026-12-09 |
| 0.0.37 | M4c | WP-TT34; F40 fixed | `Policy` and `TargetPart` gain fields; `filter_lists` off by default | P14, P2 | prepared on `feat/v0.0.37` |
| 0.0.37 or 0.0.38 | M4c | WP-TT35 | Warning for unscoped keys | P14, P1 | needs passmcp |
| 0.0.38 | M4c | WP-TT36 | Receipt format version | P4 | needs D16 |
| any | M4b | WP-D1, WP-G1, WP-FZ1, WP-Q1, WP-PK29, WP-OP28, WP-SDK25 | No | C2, C5, C6, C8, P8, P10 | ride with the next release that has room |
| any | M4 | WP-REV | Possible | P1 | after D10 |
| any | M4b | WP-B1 | No | P5, P13 | after D12 |
| site | MW | WP-W2 to WP-W11 | No | W1 to W4 | with each release; launch after D2, D17 |
| after 0.0.38 | M5 | WP-M5-* | Opt-in | P1, P6, P9 | on request |

**This week:**

1. Push and release v0.0.37 (owner merges and tags).
2. Owner: start the D2 trademark search and book counsel for D17; the
   name and a comparisons page are already public. Remove the old
   worktrees (F28).

## 12. Risks

| Risk | Likelihood | Impact | Mitigation | Trigger to act |
| --- | --- | --- | --- | --- |
| Name conflict found after five registries and a live site use it | Unknown | High | Search now (D2); Orbward fallback | Search result |
| Result checks withhold ordinary answers (pages that quote attacks, encoded payloads) | Medium | Medium | Measured: 1 of 40 ordinary results and 0 of 15 reference answers withheld; per-kind settings and `enabled = false`; TW-C011 names the kind and pointer; an untuned measure (WP-TT32A) | A user reports a false withhold |
| Release pace outruns review: eight releases in two days, one maintainer | Medium | High | The 20-step gate, skew tests, ClusterFuzzLite (WP-FZ1), the external review (D10) | A regression found after release |
| Solo-maintainer bus factor scares enterprise buyers | High | High | Design partner, external review, public roadmap, second maintainer before v0.1.0 | A buyer asks in due diligence |
| Cloudflare or agentgateway ships attestation-gated outbound MCP first | Medium | High | Lead on self-hosting, PQ, tool checks, offline audit; integrate with agentgateway (D4) | A competitor announcement |
| MCP changes transport or auth | Medium | Medium | Parse only the envelope; conformance suite each release (D19) | A new MCP revision |
| Public comparison draws a complaint | Low | Medium | Generic comparisons until counsel clears them (D14, D17) | A complaint or takedown request |
| Security review finds serious issues late | Medium | High | Engage now (D10) | No firm engaged by v0.0.36 |
| Local SSH pull hang leaves a worktree on stale `main` | Medium | Low | Branch from `gh`-reported SHAs; fix the agent (WP-H2) | A branch based on an old `main` |
| Dependency baseline grows through approvals | Medium | Low | Each addition approved by name (D9); in-house first (RFC 3161, coverage) | Any new line in `.dependency-baseline` |

## 13. Not in this plan

- LLM routing, prompt guardrails, token accounting (D4 boundary).
- A general L4 VPN or mesh; hosting MCP servers; a managed data plane
  that decrypts traffic.
- Offline ASN, country and VPN or Tor enrichment, impossible travel and
  first-seen ASN: DROPPED until a licensed IP data source is chosen.
- An OPA/Rego adapter (DROPPED under D9).
- Five-user quickstart timing and a bug bounty (DROPPED, D24).
- A Python gateway-blind helper: its standard library has no ML-KEM,
  X25519 or AEAD.
- Cranker features not adopted: gzip at the gateway, static files,
  JAX-RS, file uploads.
- The gateway as an OAuth authorisation server holding users' tokens.

## 14. Definition of done

The plan is complete when:

- every category in section 7 meets its 10/10 bar on the default branch;
- every bar's gate is a required status check;
- the last two releases kept every category (no waivers);
- every claim in the README, docs and tunnelward.com points to the test
  or benchmark that proves it;
- the section 8 ceilings are lifted or still recorded with their reason.

## 15. Sources and plan history

- Repository: https://github.com/sebastienrousseau/tunnelward at `fc328cc` (read 2026-12-09).
- Website repository: https://github.com/sebastienrousseau/tunnelward.github.io at `30b7c77` (read 2026-12-09).
- Previous plan (plan 2.1, artifact version `1796808091-2d87`): https://claude.ai/artifact/WWVaqCWXWztSwSCxqQk5Zw (read 2026-12-09).
- OpenSSF Scorecard: https://api.securityscorecards.dev/projects/github.com/sebastienrousseau/tunnelward (2026-12-09).
- Registries: https://crates.io/crates/tunnelward, https://www.nuget.org/packages/Tunnelward, https://repo1.maven.org/maven2/io/github/sebastienrousseau/, https://aur.archlinux.org/packages/tunnelward-bin (2026-12-09).
- Website positioning document (merged as MW in plan 2): https://claude.ai/artifact/WvEvf1ze59vfy4JM2iUYt8 (read 2026-11-29).
- Research behind M4c, as cited in plan 2: [S1] S. Rousseau, "Enforcement Outside the Model" (draft, 2026-11-28); [S2] Huang et al., arXiv 2603.22489; [S3] Shaikh and Montaruli, arXiv 2611.03555; [S4] Zou et al., arXiv 2608.13030; [S5] Metere, arXiv 2605.24248; [S6] Kumar, Wang and Manoharan, arXiv 2608.10760; [S7] Ganesan, arXiv 2611.19536; [S8] Budzyn et al., arXiv 2610.23078 (not reread for this version).

| Plan version | Date | Change |
| --- | --- | --- |
| 3.5 | 2026-12-09 | v0.0.37 prepared on `feat/v0.0.37`: WP-TT34 done (ADR 0022), lists filtered by policy and the downstream key held by the connector, Vault and OpenBao live |
| 3.4 | 2026-12-09 | v0.0.36 recorded; D27 made (the policy stays the control; WP-TT34 is the core of v0.0.37); F33 to F38 done in v0.0.36; F40 found and fixed on `feat/v0.0.37` |
| 3.3 | 2026-12-09 | v0.0.35 recorded; v0.0.36 prepared on `feat/v0.0.36`: WP-TT32A, WP-TT33A, WP-L1 done there; F33 to F36 done; F37 and F38 found and fixed; F39 and D27 added from the untuned measure; P2 7 to 8 (delegation shipped); WP-TT34 moved to 0.0.37 |
| 3.2 | 2026-12-09 | v0.0.35 prepared on `feat/v0.0.35`: WP-TT33 done there (ADR 0021); F15 done; F35 and F36 added with WP-TT33A and WP-L1; WP-TT32A moved to 0.0.36; scores unchanged until it merges |
| 3.1 | 2026-12-09 | v0.0.34 recorded at `fc328cc`: WP-TT32 done (in the connector, withholding by default), WP-H2 done in code; D26 opened and made (keep as shipped); F23 and F25 closed, F33 and F34 added with WP-TT32A; C4 to 10, P14 to 6 (7.9 and 5.9); WP-TT33 next |
| 3 | 2026-12-09 | First repository copy (`docs/IMPLEMENTATION-PLAN.md`, closing AGENTS.md 13.1); rewritten from evidence at `9d83fa3`: v0.0.26 to v0.0.33 recorded, decisions D13 and D23 to D25 made, findings F25 to F32 added, re-scored (7.6 and 5.8, P14 added), MW unblocked, open decisions reordered, earlier status compressed |
| 2.1 | 2026-12-07 | Status re-verified at `9a0f82e`; v0.0.25 and PR #42 recorded; dated status paragraphs appended through 2026-12-09 |
| 2 | 2026-11-29 | Rewritten to the implementation-plan template; website plan merged as milestone MW; first REPO-STANDARD scoring |
| 1.x | 2026-11-06 to 2026-11-28 | Specification and plan page, revised in place through v0.0.23 |

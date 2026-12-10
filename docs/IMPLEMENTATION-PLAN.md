<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# tunnelward - Plan

| Field | Value |
| --- | --- |
| Status | Accepted |
| As of | 2026-12-10 |
| Baseline | `sebastienrousseau/tunnelward` at `939af70` (merge of PR #58), release v0.0.38 (PRs #57 and #58; tag `v0.0.38` signed) |
| Scope | The tunnelward workspace (gateway, connector, CLI, SDKs, operator, Helm chart, packages) and the tunnelward.com website (`sebastienrousseau/tunnelward.github.io`), which ships at the same version |
| Owner | Sebastien Rousseau |
| Next review | 2027-01-08 or the v0.0.39 release, whichever comes first |
| Plan version | 6.5 (history in section 14) |
| View | <https://claude.ai/artifact/WWVaqCWXWztSwSCxqQk5Zw> |

**v0.0.38 is released: MCP 2026-07-28 runs end to end, the connector signs its answers, and the manual is on tunnelward.com. Plan 6's audit found the post-quantum lead gone (agentgateway, Teleport and Cloudflare ship hybrid ML-KEM by default) and attested admission already proposed in the research, so the case now rests on admission by attestation actually shipped, evidence anyone can verify offline, and a self-hosted, outbound-only form; the gap to 10 is still mostly people: a trademark search, counsel, an external review and a design partner.**

Plan 6 is an accuracy pass at `d0832b4` on 2026-12-09: every status figure measured again; 187 claims of plan 5 checked against the repositories, registries and the live site (143 held, 12 were wrong, 25 stale, 7 cannot be checked from them; every wrong or stale one is corrected here); the market and research sections rechecked against dated sources; and two new parts of the Snapshot (section 3): what tunnelward does today and what each release added, enhanced and fixed. Eight new findings (F41 to F48). Scores are judgements carried over from plan 3.3 and not re-scored; section 5 says what the audit changes about them.

| Figure | What it counts |
| --- | --- |
| 12 | releases published on 2026-12-08 and 2026-12-09, v0.0.26 to v0.0.37 (`gh release list`, 2026-12-09) |
| 0 of 1,054 | plain-English InjecAgent attacks in tool output withheld on untuned text, re-run on 2026-12-09 (17 of 24 on the tuned corpus) |
| 744 | test functions in 62,087 lines of Rust across 15 workspace crates (`grep -rE '#\[(tokio::)?test'`, `wc -l`, 2026-12-09) |

**Engineering scorecard, today against 10** (section 5).

| Category | Score | Was (2026-12-09) | Gap to 10 |
| --- | --- | --- | --- |
| Architecture and Features | 6 | 6 | 4 |
| Performance and Resources | 5 | 5 | 5 |
| Security and Supply Chain | 8 | 8 | 2 |
| Verification and Reliability | 7 | 6 | 3 |
| Product, DX and Observability | 5 | 5 | 5 |
| **Average** | **6.2** | 6.0 | 3.8 |

Scored by Claude on 2026-12-10 from the evidence in section 5 (was 6, 5, 8, 6, 5 on 2026-12-09); not re-scored by the maintainer. Plan 6.4 re-checked every category against v0.0.38 as prepared and moved none: MCP 2026-07-28 and signed answers clear no listed blocker, ClusterFuzzLite does not run until its workflow is committed (F27) and the manual is not live until the site's PR merges (F4). In plan 6.3 one category moved: Verification and Reliability 6 to 7, for the per-crate coverage gate and the SDKs held to floors in CI. The others hold because their blockers are still open (section 5). The repository standard moved from 7.9 to 8.0 (C6 8 to 9), then to 8.1 at the v0.0.38 release (C2 7 to 8, the manual live).

## 1. Status
### Status on 2026-12-10

**v0.0.38 is released** (PRs #57 and #58, merged as `939af70`; tag `v0.0.38` signed; 27 of 27 checks on each PR, among them ClusterFuzzLite's first run, 13 min, no crash). crates.io, NuGet, Maven Central and the AUR (`tunnelward-bin`) show 0.0.38, and the release workflow's title, assets, checksums and SLSA provenance checks passed. tunnelward.com is at 0.0.38 (site PR #19, `3a8fa79`) and serves the manual: all 10 chapters under `/docs/` return 200 and their links into the repository at `v0.0.38` resolve, so **P1.15 is done**. Two things the release found: the site's axe check failed on an empty table header in chapter 9 (fixed in `9e16a3c`), and main's Packages job hit a GitHub 504 on a release download, passing on rerun (the F46 shape: CI depends on a third-party service, P1.23). What 0.0.38 holds: every crate, SDK, the chart and tunnelward.com at 0.0.38, its CHANGELOG section and release notes written. **MCP 2026-07-28 is served end to end (P2.6, part):** the gateway holds `Mcp-Method` and `Mcp-Name` to the body before policy reads it (TW-I015, `03b14a2`), the pinning guard checks the server `server/discover` names (`bc1ae9a`), describing and pinning ask `server/discover` first (`69902e6`), a stateless client's info is read from `_meta` (`aa5a05d`), and the stdio bridge serves stateless clients one process per request. passmcp 0.0.11 (installed by mise) passes through the whole tunnel on both revisions (`scripts/passmcp-check.sh`, `e08d2b9`); running it found three faults, each fixed test-first: `Mcp-Name` refused on methods that mirror nothing (F56, `d0085ee`), a stateless request missing its `_meta` answered 200 by the bridge (F57, `5cfc680`), and the check script testing a stale binary (F58, `e08d2b9`). The conformance suite stays on 0.1.16 (D33). **ClusterFuzzLite (P1.13, part):** `.clusterfuzzlite/` builds all 8 targets with their seeds in OSS-Fuzz's Rust builder, checked locally (`a2965c1`); the pull-request workflow `cflite.yml` is prepared for the owner, who writes `.github/workflows`. **The manual is rendered (P1.15, part):** tunnelward.com builds all 10 chapters under `/docs/` from the release's tag (site `3f23a2e`, 33 pages, 0 SEO problems); live when the site's PR merges. The threat model and errors page are in step with 2026-07-28 (`dbedbe0`). Two items wait on others: attested tool sets need passmcp statements that name each tool's digest (P1.8, none in passmcp 0.0.11, checked 2026-12-10), and benchmarks need a quiet host (P1.10, D12). RFC 3161 still waits on D16; the CBOM is open.

| Measure | Value | How it was measured |
| --- | --- | --- |
| Coverage, workspace | 92.9% of product lines (test files excluded) | `scripts/coverage.sh` on `d21fbb0`, 2026-12-10 |
| Coverage at 100% or its ceiling | tw-policy 100.0, tw-risk 100.0, tw-attest 99.8, tw-mcp 99.7 (`402e59a`), tw-testpki 99.4, tw-proto 99.0, tw-identity 98.4, tw-audit 97.8 (ceiling: fault paths), tw-crypto 96.1 (ceiling: aws-lc failure paths) | same run |
| Coverage above 90%, still raisable | tw-conformance 94.7, tw-gateway 92.0, tw-connector 90.5, tw-cli 90.3 (the rest needs SPIRE, Vault or a live issuer: `testing.rs`, the ignored tests) | same run |
| SDK coverage | TypeScript blind 100.0, receipt 98.8; Java blind 100.0, receipt 98.5; .NET ed25519 100.0, x25519 99.1, blind 98.8, answer 88.9, receipt 87.5 (the rest: unused exception constructors, the no-ML-DSA refusal) | `scripts/sdk-coverage.sh`, 2026-12-10 |
| Answer vectors | 32 cases; Rust, TypeScript, Java and .NET reach every verdict | `answer_vectors.rs`, `scripts/sdk-interop.sh`, 2026-12-10 |
| Gate | 21 steps, all passing on the version commit; PR #57 26 of 26 checks at `e08d2b9` | `cargo xtask ci`, `gh pr checks 57`, 2026-12-10 |
| passmcp | 0.0.11 passes through the tunnel on MCP 2025-06-18 and 2026-07-28; the gateway adds no finding | `scripts/passmcp-check.sh`, 2026-12-10 |
| ClusterFuzzLite | 8 of 8 targets built with seed corpora in `base-builder-rust` (pinned digest), linux/amd64 | `docker build` and `compile` of `.clusterfuzzlite/`, 2026-12-10 |
| Test functions | 774 before this week's additions, moved unchanged into sibling `_tests.rs` files (`ccec7ea`) | `cargo test` counts before and after the move, 2026-12-09 |

*Milestones of the previous plan (M0 to MW), now regrouped into phases P0 to P2 (section 7).*

| Item | State | Evidence | What Is Left |
| --- | --- | --- | --- |
| M0 Foundations (v0.0.1 to v0.0.2) | DONE | tags v0.0.1, v0.0.2 | Nothing |
| M1 A working tunnel (v0.0.3 to v0.0.8) | DONE | tags v0.0.3 to v0.0.8 | WebSocket and JA4 moved to P2.7 (WP-M5-TRANSPORT) |
| M2 MCP-aware, identity-bound (v0.0.9 to v0.0.13) | DONE | tags v0.0.9 to v0.0.13 | IP enrichment Dropped (needs a licensed data source) |
| M3 Attested, audited, observable (v0.0.14 to v0.0.18) | PARTIAL | tags v0.0.14 to v0.0.18 | RFC 3161 timestamps (P1.9, WP-TT36, v0.0.38); a design partner run (D5) |
| M4 Enterprise readiness (v0.0.19 to v0.0.25) | PARTIAL | tags v0.0.19 to v0.0.25 | External review (P0.4, WP-REV, D10) |
| M4b Readiness (v0.0.26 to v0.0.32) | PARTIAL | PRs #42 to #51; tags v0.0.26 to v0.0.32 | Java connector and Terraform (P1.20, WP-SDK25); ACME (P1.11, WP-OP28); APT and DNF repositories, winget on Windows (P1.17, WP-PK29); auditor review (P1.21, WP-CO30, D5); rendered manual (P1.15, WP-D1); devcontainer and docs lint (P1.16, WP-G1); benchmarks (P1.10, WP-B1, D12) |
| M4c Tool trust and delegated identity (v0.0.33 to v0.0.38) | PARTIAL | v0.0.33 (PR #52, ADR 0019); v0.0.34 (PR #53, ADR 0020); v0.0.35 (PR #54, ADR 0021); v0.0.36 (PR #55); v0.0.37 (PR #56, ADR 0022); route-scoped keys and signed answers in v0.0.38 (`aebded9`, ADR 0023) | The rest of P1.8 (WP-TT35, blocked on passmcp per-tool digests); P1.9's RFC 3161 timestamps (D16) and CBOM |
| M5 Differentiators | OPEN | `ROADMAP.md` "Later" | Whole milestone (P2.1 to P2.8) |
| MW Website (tunnelward.com) | PARTIAL | site repo first commit 2026-12-06; live on Workers; at 0.0.38 with the manual under `/docs/` via site PR #19 | Trademark search (D2), legal review (D17), claims register, Trust Center, interactive proofs, launch gates |

Open requirements from the original specification (every other G, FR and NFR row is Done; full register in plan version 2.1).

| Item | State | Evidence | What Is Left |
| --- | --- | --- | --- |
| G4 hybrid PQ on every hop; gateway-blind mode | PARTIAL | v0.0.3 group test; blind mode experimental (ADR 0016) | Browser helper untested in a browser |
| G6 one static binary per role under 30 MB, start under 100 ms | OPEN | not measured | P1.10 (WP-B1, D12) |
| G7, FR-15 receipts with outside timestamps | PARTIAL | receipts since v0.0.14 | RFC 3161 (P1.9, WP-TT36) |
| FR-2 MCP over WebSocket and h3 | PARTIAL | HTTP/1.1 and h2 since v0.0.9 | P2.7 (WP-M5-TRANSPORT, D11) |
| FR-8 flat memory under a 10x burst | PARTIAL | bounded queue since v0.0.5 | P1.10 (WP-B1) |
| FR-16 impossible travel, first-seen ASN | PARTIAL | risk score and canaries since v0.0.16 | Need a licensed IP source (section 9) |
| NFR-1 p99 under 2 ms | PARTIAL | p50 125 to 160 us (v0.0.13, `docs/BENCHMARKS.md`) | P1.10 (WP-B1) |
| NFR-3 scaling, NFR-4 restart | OPEN | harness only | P1.10 (WP-B1) |
| G13 per-identity limits | DONE | per-address buckets since v0.0.7; per OAuth client since v0.0.35 (`per_client.rs`) | Nothing |
| G16 ACME for public ingress | OPEN | certificate reload since v0.0.9; no ACME (`grep -i acme CHANGELOG.md` empty) | P1.11 (WP-OP28) |
| G18 Java connector, Terraform provider | OPEN | Java receipt, blind and Testcontainers modules only (`sdk/java/`) | P1.20 (WP-SDK25) |
| G19 Cranker V3 listener | OPEN | not built | P2.4 (WP-M5-INTEROP) |
| G20 benchmark against mu-cranker-router | OPEN | not built | P1.10 (WP-B1) |

**Next:** v0.0.39 on `feat/v0.0.39`, the Java connector (P1.20); then 0.0.40 ACME, 0.0.41 control-plane console. The owner makes ClusterFuzzLite a required check (P1.13). Waiting on others: D12 (benchmarks) and a passmcp release with per-tool digests (P1.8).

### Earlier Status

- 2026-12-10 (plan 6.4): v0.0.38 prepared; MCP 2026-07-28 end to end, F56 to F58 found by passmcp and fixed; D33 made.
- 2026-12-10 (plan 6.3): PR #57 green again at `0ab7abe` after F53 to F55; re-scored 6.0 to 6.2 and 7.9 to 8.0.
- 2026-12-10 (plan 6.2): P1.14 done (SDK coverage, F52 found and fixed); P1.9's connector-signed answers done (ADR 0023); PR #57 red on six checks at `6b5f893`.
- 2026-12-10: the coverage gate in and every crate above 90% of lines (D29, `d21fbb0`); F50 and F51 found and fixed.
- 2026-12-09: v0.0.37 released (PR #56 as `d0832b4`, 25 checks passed; 21 assets; every registry and tunnelward.com at 0.0.37); the accuracy pass (plan 6) found F41 to F48; D28 set the v0.0.38 scope; the coverage gate went in on `feat/v0.0.38`.
- 2026-12-09: v0.0.37 prepared on `feat/v0.0.37` (P1.7 done, ADR 0022; plan 5 in the new layout); a Windows-only test failure on PR #56 fixed (`8199cf7`).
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
| D2 | Commit to the name Tunnelward after a trademark search? | Tunnelward; Orbward (`orbward.com` taken) | Run a USPTO, EUIPO and UKIPO search now: the name is already public on tunnelward.com, crates.io, NuGet, Maven Central and the AUR (F26), so every week adds rename cost | P0.5 (WP-W11) |
| D17 | Legal review | CLA texts; IP and employment review for any Cranker or HSBC link; comparative advertising | Book counsel now: the public comparisons page names Cranker (F29) and the CLA texts in `docs/cla/` are drafts | P0.6 (WP-W2), P0.5 (WP-W11) |
| D14 | Name Cranker or HSBC on the public site? | Generic "first-generation reverse-tunnel proxies"; named with counsel's approval | Generic until D17 clears it; the site names Cranker 9 times today (F29) | P0.6 (WP-W2) |
| D10 | Engage the external security review | A paid firm on `docs/security/REVIEW-SCOPE.md`; a community review; defer | A paid firm scoped to `tunnelward-crypto`, `-identity`, `-proto`, the in-house HPKE and X-Wing first; P1 and P4 (old scale) cap at 8 without it | P0.4 (WP-REV), P2.8 (WP-M5-FORMAL), v0.1.0 |
| D16 | Approve named dependencies that later work needs | RFC 3161 client crate or in-house ASN.1 (v0.0.38); `aws-lc-fips-sys` (FIPS); Terraform plugin framework (Go); TLC (TLA+) | In-house ASN.1 for the RFC 3161 request and response (small, fuzzable); the rest one by one at the release that needs it | P1.9 (WP-TT36), P2.1 (WP-M5-PQC), P1.20 (WP-SDK25) |
| D5 | First design partner | A regulated bank or insurer team running internal MCP servers; none | Pursue one before v0.0.38; M3, the auditor review and most product 9s need one | M3, P1.21 (WP-CO30), P2.4 (WP-M5-INTEROP) |
| D12 | Provide a quiet Linux host with 8 or more cores for benchmarks | Owned machine; rented bare metal per release; none | Rent bare metal for a day per release; laptop numbers swamp p99 | P1.10 (WP-B1) |
| D15 | How an LTS fix is numbered after v0.1.0 | Branch line `0.1.N`; a fourth component; next main version | Decide before v0.1.0; it changes `release.yml` and the release-title check | v0.1.0 |
| D3 | Buy `tunnelward.dev`? | Buy; skip | Skip: the manual can live under tunnelward.com (P1.15); the live site serves `/documentation/` (200), not `/docs/` (404); RDAP shows `.dev` still unregistered (`rdap.org` 404, 2026-12-09) | none |
| D4 | Confirm the product boundary against agentgateway | Reachability, identity, admission, audit only; broaden to LLM routing | Confirm the narrow boundary in an ADR; every release has followed it | P2.4 (WP-M5-INTEROP) |
| D6 | Confirm the evidence levels shipped in v0.0.12 | Keep; stricter | Keep; mTLS on agent ingress stays opt-in because hosted clients present no client certificate | none |
| D7 | Retention of IPs, fingerprints and baselines | Keep the v0.0.14 default (pseudonyms, raw only on opt-in up to 30 days); 30-day raw default | Keep until a design partner's DPO reviews it | P1.21 (WP-CO30) |
| D11 | Build QUIC and h3 in-house, or stay on TCP | In-house over `rustls::quic` and `aws-lc-rs`; approve `quinn` and `h3`; stay TCP | Stay TCP until a buyer needs connection migration; ADR first | P2.7 (WP-M5-TRANSPORT) |
| D18 | Ship an ML-KEM-1024 profile for CNSA 2.0 buyers? | Add `SecP384r1MLKEM1024`; state that X25519MLKEM768 does not meet CNSA 2.0 | State it plainly now; add the profile on a buyer's request | P2.1 (WP-M5-PQC) |

### Made

| ID | Decision | Date | Effect on the Plan |
| --- | --- | --- | --- |
| D1 | GPL-3.0-only for every crate, amended by D8 | 2026-11-07 | Gateway, connector binaries, policy, audit, risk, control plane stay GPL |
| D8 | SDKs and their closure under MIT OR Apache-2.0; contributions under a CLA | 2026-11-07 | Applied in v0.0.5 (`223a3d4`); `scripts/licence-boundary.sh` in the gate |
| D9 | Build in-house; no new dependency without approval by name; `.dependency-baseline` only shrinks | 2026-11-27 | 101 crates at v0.0.33, unchanged since `989c3b6` (v0.0.24); approved test images listed in the repository memory |
| D13 | Website on `ssg`, served by Cloudflare Workers static assets (the standing website standard), in its own repository at the product's version | 2026-12-06 | P0.7 (WP-W1) Done; P1.15 (WP-D1) renders the manual with the same `ssg` |
| D19 | MCP 2026-07-28 (stateless revision) once clients adopt it | 2026-11-28 | P2.6 (WP-M5-MCP). Trigger met: the revision is the current protocol and the TypeScript, Python, Go and C# SDKs supported it on release day (F48) |
| D20 | Tamarin or ProVerif models after the external review | 2026-11-28 | P2.8 (WP-M5-FORMAL) |
| D21 | Proposals go privately to the maintainer (`GOVERNANCE.md`) | 2026-11-29 | v0.0.24 |
| D22 | Public LTS lines from v0.1.0 with 12 months of security fixes; response time is what is sold | 2026-11-29 | `docs/POLICIES.md`; editions page (P2.9, WP-W3) |
| D23 | One version for every crate, SDK, chart and the website | 2026-12-08 | `scripts/version-check.sh` in the gate (v0.0.27); site `check-version.py` |
| D24 | Drop the five-user quickstart timing and the bug bounty | 2026-12-08 | P1.19 (WP-DX29) and P1.21 (WP-CO30) lose those items (Dropped) |
| D25 | Sign rpms with a CI subkey of the owner's key; CI publishes to NuGet, Maven Central and the AUR | 2026-12-08 | P1.12 (WP-SC26), P1.17 (WP-PK29); done in v0.0.32 |
| D26 | Result checks keep withholding by default under `[register.describe]`, as shipped in v0.0.34; `enabled = false` restores 0.0.33 | 2026-12-09 | M4c default rule amended; P1.4 (WP-TT32A) no longer waits on it |
| D27 | Plain-English injection in tool results (F39): the per-call policy stays the control; no classifier now; P1.7 (WP-TT34) becomes the core of v0.0.37 | 2026-12-09 | P1.7 moved up and done on `feat/v0.0.37`; F39 answered by D27 and P1.7 |
| D28 | v0.0.38 scope: the coverage gate (libraries 100% of lines, connector and CLI at least 95%, SDKs measured and raised), P1.9, MCP 2026-07-28, benchmarks, ClusterFuzzLite, the rendered manual, the rest of P1.8 with passmcp, and the ecosystem at 0.0.38; the large items spread one per release over 0.0.39 to 0.0.41; the owner starts the outside actions (D10, D5, D17, Scorecard) this week. New tools each approved by name when reached (AGENTS.md section 11) | 2026-12-09 | Section 7 release map; P1.14 targets; owner actions in **This week** |
| D29 | Coverage target for now: every crate above 90% of lines, in place of D28's 100% for libraries and 95% for connector and CLI; crates already higher keep their floors, which only rise | 2026-12-10 | P1.14 done when tw-conformance and tw-cli pass 90%; the owner's words: "greater than 90% is good for now" |
| D30 | JaCoCo (Java) and dotnet-coverage (.NET) approved by name, test-time only, jars and tool pinned by version and SHA-256 | 2026-12-10 | SDK coverage in P1.14; coverlet not chosen |
| D31 | Connector-signed answers travel in their own `tw-answer` header beside `tw-receipt`; the receipt records the answer's digest and key in two optional fields and stays format version 1 | 2026-12-10 | P1.9 interface; no receipt version bump |
| D33 | The MCP conformance suite stays on `@modelcontextprotocol/conformance` 0.1.16; 0.2.0-alpha.12, which covers 2026-07-28, is a dependency change not taken now | 2026-12-10 | P2.6 checks 2026-07-28 with passmcp 0.0.11 and the gateway's own tests instead of the suite |
| D32 | tw-mcp's line floor back from 99.8 to 99.6, its value before `b657e7f` on the unreleased branch: the one line no test can reach (an aws-lc signing failure) is counted three times by llvm-cov's summary | 2026-12-10 | P1.14 floors; the region floor (98.4) unchanged |

## 3. Snapshot
**What it does.** MCP servers and internal tools behind a firewall dial out to a gateway, prove their workload identity and passmcp attestation, and serve AI agents with no inbound port, hybrid post-quantum TLS on every hop, per-tool policy, tool lists filtered by that policy, deterministic tool checks, a downstream key the agent never holds, and an audit log anyone can verify offline. The Feature Inventory below lists every capability with its evidence. ADRs 0019 (tool-metadata checks), 0020 (result checks), 0021 (delegated identity) and 0022 (listed tools and held credentials) define the tool-trust work.

**Stack.** A Rust workspace (MSRV 1.89) of 15 crates, 12 of them published on crates.io at 0.0.37; 62,087 lines of Rust and 744 test functions; SDKs in TypeScript, Java and .NET (receipt and blind helpers, Testcontainers), an operator, a Helm chart and packages; 101 third-party crates in `.dependency-baseline`; 0 complexity offenders; 22 ADRs; 8 fuzz targets; a 20-step gate (`cargo xtask ci`); 9 required checks on `main`.

**Family.** tunnelward (lead, v0.0.37) and tunnelward.github.io (the tunnelward.com site on `ssg` 0.0.77, at 0.0.37 under D23); full table in section 12.

**The plan.** Milestones M0 to M2 shipped; M3, M4, M4b, M4c and MW partial; M5 open. The repository standard stands at 7.9 and the product categories at 5.9 (6.0 on the engineering scale), held back most by compliance (P7, 3), the enterprise console (P11, 3) and performance, which is unmeasured beyond p50. What changes: finish tool trust in v0.0.38 (attested tool sets, connector-signed answers, RFC 3161 checkpoints); bring the shipped documents in step (F41); make D2, D17 and D10, which code cannot replace; render the manual and add ClusterFuzzLite and a coverage gate. Twelve releases shipped on 2026-12-08 and 2026-12-09 (`gh release list`), so a release every one to three days is the recent pace (INFERRED; it rests on one maintainer). D2, D10, D17 and D5 depend on outside people and set the real end date.

### Drift Between the Plan and the Code

| Plan Says | Code or Repository Says | Action |
| --- | --- | --- |
| Result checks run in the gateway and report | They run in the connector (`crates/tw-connector/src/results.rs`), so gateway-blind routes are checked before sealing, and withhold by default under `[register.describe.results]` per connector (v0.0.34, ADR 0020) | RESOLVED by D26: kept as shipped; findings audited by P1.4 (F33) |
| Tool-metadata checks configured as `[routes.tool_checks] mode` | Shipped as `[register.describe.checks]` with refuse, report or allow per kind (v0.0.33, ADR 0019) | RESOLVED: plan updated to match (P1.1) |
| Phrase rules catch injection in results (P1.2) | On untuned text none of InjecAgent's 1,054 plain-English attacks is withheld (F39) | RESOLVED by D27: the policy is the control; P1.7 narrows what a misled agent can see and unlock |
| P1.7 configured as `[connector.credentials] source = "file" \| "vault"` | Built as `[target.credential]` with a `file` or `[target.credential.vault]`: the connector file has no `[connector]` section (ADR 0022) | RESOLVED: plan updated to match (P1.7) |
| `docs/security/THREAT-MODEL.md` (Known gaps): pinning the tool set "planned, v0.0.37"; `docs/compliance/MAPPING.md`: no tool-metadata or result checks, no delegated identity | 0.0.37 shipped filtered lists and held credentials; tool-set pinning is P1.8 for v0.0.38; tool checks and delegation shipped in 0.0.33 to 0.0.36 | Open: F41, fixed by P1.22 |
| Research [S4], [S6], [S8] support the ideas the plan drew from them | Their abstracts do not: [S4] is an agent interoperability protocol, [S8] signed agent-to-agent envelopes, [S6] delegated OAuth without "delegation confusion"; [S5] proposes attested tool-server admission itself | RESOLVED in plan 6: section 4 says what each work holds (F43) |
| Cranker "in production at HSBC" (section 4) | HSBC's article of 2026-11-04 says only that HSBC open-sourced it | RESOLVED in plan 6: claim removed (F45) |
| The filtered list behind a per-route flag (P1.7) | Behind policy paths, `filter_lists`, covering a path and everything below it, like `shadow` | RESOLVED: plan updated to match (P1.7) |
| Ingress is a set of `tower` Services (specification) | A hyper Service under D9 (F24, wrong premise) | RESOLVED: G10 Dropped |
| `git pull` over SSH hangs in the main checkout | On 2026-12-09 `git pull --ff-only` reached `fc328cc` without a hang; later the same day `git fetch` and commit signing waited on the Secretive agent's approval and then worked (F28) | Not a defect of the repository: the SSH agent asks for approval; old worktrees left for the owner (P0.3) |
| Per-session limits in P1.3 (WP-TT33) | Not built in v0.0.35: a client opens sessions at will (ADR 0021) | Recorded in P1.3; no item open |

### Feature Inventory
*What tunnelward does on `d0832b4` (v0.0.37), by area. "Since" is the CHANGELOG version that added it; every evidence path was checked with `ls` on 2026-12-09.*

#### Transport and protocol

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Outbound-only connector tunnel: TLS ALPN `tw/1`/`tw/2`, `Register`/`Accept`/`Reject`, reversed-role HTTP/2 | 0.0.4 (`tw/2` 0.0.33) | `tunnelward connector --config <file>`; `Gateway::admit`, `serve_connectors` | `crates/tw-gateway/tests/tunnel.rs`, `docs/adr/0001-reverse-http2.md` |
| Length-prefixed CBOR frame codec, length checked before the body; Kani proofs | 0.0.2 (Kani 0.0.13) | `tunnelward_proto`, `cargo xtask kani` | `crates/tw-proto/tests/codec.rs`, `crates/tw-proto/tests/properties.rs`, `fuzz/fuzz_targets/decode.rs` |
| Routing by domain, longest route, catch-all `*`; pluggable `RouteResolver` | 0.0.4, 0.0.5 | `Register` `domains`/routes; `LongestFirst` | `crates/tw-gateway/tests/tunnel.rs` |
| Pools, power-of-two-choices, bounded wait queue, kept routes | 0.0.5 | `Config::max_wait` (2 s), `routes_keep_time` (2 h), `max_waiting_per_route` | `crates/tw-gateway/tests/pool.rs` |
| Retry once on unprocessed refusal; failover between gateways | 0.0.6, 0.0.8 | automatic | `crates/tw-gateway/tests/failover.rs` |
| Protocol limits settable | 0.0.36 | `[limits.protocol]` in gateway file | `crates/tw-cli/src/limits.rs`, `crates/tw-cli/tests/config_sections.rs` |
| Version skew window: one release apart | 0.0.30 | `scripts/skew.sh` | `docs/manual/07-operations.md` |

#### Cryptography

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| TLS 1.3 only, hybrid `X25519MLKEM768` first, optional `HybridOnly` | 0.0.3 | `tunnelward_crypto` configs; `negotiated_group` | `crates/tw-crypto/tests/handshake.rs`, `docs/adr/0002-hybrid-pq-by-default.md` |
| Composite ML-DSA-65 + Ed25519 signatures (snapshots, audit, receipts, bundles) | 0.0.12 | `tunnelward_crypto::composite`; `providers keygen`, `audit keygen`, `control keygen` | `crates/tw-crypto/tests/ml_dsa_acvp.rs`, `docs/adr/0007-composite-signatures.md` |
| In-house HPKE (RFC 9180) and X-Wing KEM | 0.0.22 | `tunnelward_crypto::{hpke, xwing, blind}` | `crates/tw-crypto/tests/xwing_draft11.rs`, `crates/tw-crypto/tests/ml_kem_differential.rs` |
| Rotating TLS identity | 0.0.11 | `RotatingIdentity`, `client_config_rotating` | `crates/tw-crypto/tests/rotation.rs` |
| Crypto inventory of connector connections | 0.0.20 | `tunnelward crypto report --admin <addr>` | `crates/tw-cli/tests/crypto_report.rs` |

#### Connector

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Several connections per gateway, DNS re-resolution, jittered backoff, lease renewal, events | 0.0.6 | `Connector`, `connections_per_gateway` (2) | `crates/tw-gateway/tests/connector.rs`, `docs/adr/0005-leases-renew-by-reconnecting.md` |
| Forward to HTTP/1.1 over TCP, TLS with pinned CA, or Unix socket; request hook | 0.0.5, 0.0.6 | `[target]`; `Forward`, `Forward::with_request_hook` | `crates/tw-gateway/tests/forward.rs` |
| stdio bridge for local MCP servers (sessions, event-stream replay) | 0.0.13 | `[target] stdio = [...]`, `StdioBridge`; `tunnelward dev -- <cmd>` (0.0.31) | `crates/tw-connector/tests/stdio.rs`, `crates/tw-cli/tests/stdio_commands.rs` |
| Server descriptor and tool-list guard (`on_change` block or reregister) | 0.0.23 | `[register.describe]` | `crates/tw-connector/tests/pinned.rs`, `docs/adr/0017-server-descriptor-and-tool-guard.md` |
| Graceful shutdown with GOAWAY | 0.0.23 | SIGTERM/SIGINT | `crates/tw-cli/tests/signals.rs` |
| Connector-held target credential, never crosses the tunnel | 0.0.37 | `[target.credential]` (file or Vault/OpenBao KV v2, `refresh_secs` 60) | `crates/tw-gateway/tests/credential.rs`, `crates/tw-cli/tests/credential_files.rs`, `docs/adr/0022-listed-tools-and-held-credentials.md` |
| Gateway-blind mode (experimental) | 0.0.22 | connector `[blind]` (`experimental = true`, `key`, `require`, `max_body`), `tunnelward blind keygen` | `crates/tw-gateway/tests/blind.rs`, `docs/adr/0016-gateway-blind-mode.md` |

#### Gateway ingress and limits

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Agent ingress HTTP/1.1 and HTTP/2 (ALPN), streaming with backpressure | 0.0.7 | `Gateway::serve_ingress`, `tunnelward gateway --config` | `crates/tw-gateway/tests/ingress.rs` |
| Authoritative client address, trusted proxies, PROXY v1/v2 | 0.0.7 | `trusted_proxies`, `proxy_protocol` | `crates/tw-gateway/tests/ingress.rs`, `fuzz/fuzz_targets/proxy.rs` |
| Ingress limits, all settable | 0.0.7 (settable 0.0.35) | `[limits]` (URL, body, timeouts, per-address bucket, registrations a minute) | `crates/tw-gateway/tests/ingress_limits.rs` |
| Per-OAuth-client rate limit | 0.0.35 | `[limits.per_client]`, 429 TW-I014 | `crates/tw-gateway/tests/per_client.rs` |
| Connector source CIDR allowlist; registration rate and domain caps | 0.0.6, 0.0.10 | `Config::connector_allow`, `registrations_per_minute`, `max_domains` | `crates/tw-gateway/tests/admission.rs` |
| Per-path CORS, `Origin` enforcement | 0.0.9, 0.0.23 | `[[ingress.cors]]`, TW-I007 | `crates/tw-gateway/tests/cors.rs` |
| Request ids and provenance (`tw-request-id`, `traceparent`, session id) | 0.0.9 | automatic; `ProxyObserver` | `crates/tw-gateway/tests/mcp.rs` |
| Shared state across gateways (replay caches, idempotency, rate counts) | 0.0.12 | `[state]` (`url`, `password_env`, `ca`, `gateways`), `RedisState` | `crates/tw-gateway/tests/shared_store.rs`, `docs/adr/0004-state-shared-across-gateways.md` |
| Stable error ids with docs links | 0.0.8 | `tw-error` header, `docs/errors.md` | `crates/tw-gateway/tests/errors.rs` |

#### Identity and admission

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Connector SPIFFE identity bound to certificate; route ownership | 0.0.10 | `[[connectors.owners]]`, TW-R003/TW-R004 | `crates/tw-gateway/tests/ownership.rs`, `crates/tw-identity/tests/svid.rs` |
| SVIDs from SPIFFE Workload API or watched files | 0.0.11 | `[identity] workload_api`, `cert`/`key` | `crates/tw-identity/tests/workload.rs` |
| SVIDs from Vault or OpenBao PKI | 0.0.29 | `[identity.vault]` | `crates/tw-cli/src/vault.rs` (unit tests), `scripts/identity-e2e.sh` |
| Enrolment tokens and in-house CA, renewal | 0.0.11 | `tunnelward enrol ca\|token\|revoke`, `[enrolment]`, `[identity.enrol]` | `crates/tw-gateway/tests/enrolment.rs`, `crates/tw-cli/tests/enrol_commands.rs`, `fuzz/fuzz_targets/csr.rs` |
| Admission by passmcp attestation, revocation | 0.0.15 | `[attestation]`, connector `[register] attestation`, `tunnelward attest verify` | `crates/tw-gateway/tests/attestation.rs`, `crates/tw-attest/tests/vectors.rs`, `docs/adr/0009-admission-by-passmcp-attestation.md` |
| Agent OAuth 2.1 resource server (JWT, RFC 8707, RFC 9728, JWKS refresh) | 0.0.11 | `[agents]`, `[[agents.issuers]]` | `crates/tw-gateway/tests/agent_auth.rs`, `crates/tw-gateway/tests/jwks_fetch.rs` |
| Okta, Entra ID, Keycloak claim handling | 0.0.29, 0.0.30 | `scp`, `cid`, `appid`; `scripts/oidc-live.sh entra\|okta` | `docs/manual/09-identity-providers.md` |
| DPoP and certificate-bound tokens, `jti` single use | 0.0.12 | `[[agents.paths]]`, `[ingress] client_certificates` | `crates/tw-gateway/tests/dpop.rs`, `crates/tw-gateway/tests/cert_bound.rs` |
| Delegated identity (RFC 8693 `act`), user vs client subjects, issuer `client_claim` | 0.0.35, 0.0.36 | `[agents] max_delegation` (4), policy `user_tools`, rule `actors`, `client_claim = { name, value }` | `crates/tw-gateway/tests/delegation.rs`, `docs/adr/0021-delegated-identity-and-client-limits.md` |
| Provider identification by signed egress ranges; Web Bot Auth signatures | 0.0.11 (per-route `on_invalid` 0.0.26) | `[providers]`, `[[providers.signers]]`, `[[providers.routes]]`, `providers build\|keygen\|sign` | `crates/tw-gateway/tests/providers.rs`, `crates/tw-gateway/tests/bot_auth.rs` |
| Claim/evidence mismatch detection | 0.0.13 | policy `mismatch = true` | `crates/tw-gateway/tests/mismatch.rs` |

#### Policy and tool trust

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Tool policy (agent, provider, path, method, tool, evidence; deny by default) | 0.0.12 | `[policy]` file, `tunnelward policy test` | `crates/tw-gateway/tests/policy.rs`, `crates/tw-cli/tests/policy_files.rs`, `docs/adr/0006-in-house-policy-before-cedar.md` |
| Idempotency keys on high-impact tools | 0.0.12 | `Idempotency-Key`, `high_impact` | `crates/tw-gateway/tests/idempotency.rs` |
| Risk score (velocity, drift, canaries) | 0.0.16 | `[risk]`, policy `risk = 70` | `crates/tw-gateway/tests/risk.rs`, `crates/tw-risk/tests/score.rs` |
| Out-of-band approval of high-impact calls | 0.0.20 | `[approval]`, TW-P006 to TW-P008 | `crates/tw-gateway/tests/approval.rs`, `docs/adr/0014-out-of-band-approval.md` |
| Shadow mode | 0.0.23 | policy `shadow = [...]`, audit `would_deny` | `crates/tw-gateway/tests/policy.rs` |
| Tool-metadata checks; unique tool names across routes | 0.0.33 | `[register.describe.checks]`, `[connectors] unique_tool_names`, `tunnelward tools check` | `crates/tw-gateway/tests/tools.rs`, `crates/tw-mcp/tests/corpus.rs`, `docs/tool-checks.md`, `fuzz/fuzz_targets/inspect.rs` |
| Result checks; findings audited | 0.0.34, 0.0.36 | `[register.describe.results]`, TW-C011, `tunnelward tools check-results` | `crates/tw-connector/tests/results.rs`, `crates/tw-mcp/tests/results_corpus.rs`, `crates/tw-gateway/tests/result_findings.rs` |
| Policy-filtered `tools/list` | 0.0.37 | policy `filter_lists = [...]`, TW-P009 | `crates/tw-gateway/tests/listed.rs` |
| Control plane publishing signed policy bundles (alpha) | 0.0.19 | `tunnelward control`, gateway `[control]` | `crates/tw-cli/tests/control_plane.rs`, `docs/adr/0012-control-plane-alpha.md` |

#### Audit and evidence

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Hash-chained JSON Lines audit log, signed checkpoints, pseudonyms | 0.0.14 | `[audit]`, `tunnelward audit keygen\|verify` | `crates/tw-audit/tests/log.rs`, `crates/tw-gateway/tests/audit.rs`, `docs/adr/0008-audit-log-and-receipts.md` |
| Signed call receipts | 0.0.14 | `receipts = true`, `tunnelward receipt verify` | `crates/tw-audit/tests/sdk_receipts.rs` |
| Registration entries | 0.0.18 | automatic | `crates/tw-gateway/tests/registration_audit.rs` |
| Search | 0.0.32 | `tunnelward audit search` | `crates/tw-audit/tests/search.rs`, `crates/tw-cli/tests/audit_search.rs` |
| Dispute bundles | 0.0.32 | `tunnelward audit dispute`, `audit dispute verify` | `crates/tw-cli/tests/audit_search.rs` |
| Key rotation continuity | 0.0.26, 0.0.32 | `POST /keys/rotate`, `[audit] previous_keys` | `crates/tw-cli/tests/admin_actions.rs`, `crates/tw-audit/tests/search.rs` |
| OCSF 1.3.0 export and SIEM forwarding (syslog TLS, OTLP logs) | 0.0.14, 0.0.20 | `tunnelward audit export`, `[audit.export]` | `crates/tw-cli/tests/siem_export.rs`, `crates/tw-gateway/tests/siem_tls.rs`, `docs/adr/0013-audit-export-to-siem.md` |
| Splunk and Sentinel content | 0.0.30 | `deploy/siem/` | `crates/tw-audit/tests/siem_content.rs` |

#### Operations

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Admin API (`/healthz`, `/readyz`, `/inventory`, `/metrics`, `POST /drain`, `/dark`) | 0.0.8, 0.0.9 | admin listener, bearer token | `crates/tw-gateway/tests/admin.rs`, `crates/tw-gateway/tests/dark.rs`, `crates/tw-gateway/tests/drain.rs` |
| Config and certificate reload | 0.0.9, 0.0.26 | `[tls] reload_secs`, `POST /policy/reload` | `crates/tw-gateway/tests/reload.rs`, `crates/tw-cli/tests/admin_actions.rs` |
| Graceful drain on signal | 0.0.23 | `[listen] drain_secs` (30) | `crates/tw-cli/tests/signals.rs` |
| Telemetry: Prometheus/OpenMetrics, OTLP spans | 0.0.16 | `[telemetry]`, `/metrics` | `crates/tw-gateway/tests/telemetry.rs`, `deploy/grafana/tunnelward.json` |
| SLOs, seven alerts, runbooks | 0.0.26 | Helm `prometheusRule.enabled=true` | `deploy/helm/tunnelward/templates/prometheusrule.yaml`, `docs/runbooks/` |
| Read-only console | 0.0.32 | `/console` on admin listener, `[admin] console_searches` | `crates/tw-gateway/tests/console.rs`, `scripts/a11y.sh` |
| `doctor`, `config check` | 0.0.8 | CLI | `crates/tw-cli/tests/commands.rs` |

#### Deployment and packaging

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| Helm chart (OCI, signed) | 0.0.17 | `oci://ghcr.io/sebastienrousseau/charts/tunnelward` | `deploy/helm/tunnelward/`, `scripts/helm-check.sh` |
| Kubernetes Gateway API routes | 0.0.30 | `gatewayAPI.connectors`, `gatewayAPI.agents` | `deploy/helm/tunnelward/templates/gatewayapi.yaml`, `scripts/k8s-e2e.sh` |
| Kubernetes operator (alpha) | 0.0.21 | `tunnelward operator`, `deploy/operator/crds.yaml` | `crates/tw-cli/src/operator/plan.rs` (unit tests), `scripts/operator-e2e.sh` |
| Container image (distroless, cosign-signed) | 0.0.2 | GHCR | `pkg/docker/Dockerfile` |
| deb, rpm (OpenPGP-signed 0.0.32), AUR, Nix, winget, Homebrew | 0.0.31 (Homebrew formula 0.0.2) | release assets, `flake.nix`, `scripts/winget-pr.sh` | `scripts/pkg/`, `pkg/aur/`, `pkg/winget/`, `pkg/brew/`, `scripts/packages.sh`, `docs/PACKAGING.md` |
| `make install`/`uninstall` | 0.0.26 | `GNUmakefile`, `PREFIX`, `DESTDIR` | `scripts/install-smoke.sh` |
| Supply chain: SLSA L3, SBOM, OpenVEX, reproducible build, signers file | 0.0.2 to 0.0.29 | release workflow | `scripts/reproduce.sh`, `scripts/openvex.sh`, `docs/security/allowed_signers`, `docs/security/vex/` |

#### SDKs and conformance

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| TypeScript receipt verifier and blind helper | 0.0.26, 0.0.22 | `sdk/typescript/receipt`, `sdk/typescript/blind` | `crates/tw-audit/tests/sdk_receipts.rs`, `crates/tw-mcp/tests/sdk_interop.rs` |
| Java receipt verifier, blind helper, Testcontainers module | 0.0.26, 0.0.22, 0.0.17 | `sdk/java/receipt`, `sdk/java/blind`, `sdk/java/testcontainers` | `sdk/java/testcontainers/src/test/java/io/github/sebastienrousseau/tunnelward/testcontainers/TunnelwardContainersTest.java` |
| .NET SDK (receipts; blind experimental) | 0.0.27 | `sdk/dotnet/Tunnelward` | `crates/tw-audit/tests/sdk_ed25519.rs`, `crates/tw-crypto/tests/sdk_x25519.rs`, `docs/adr/0018-dotnet-sdk-crypto.md` |
| Rust crates on crates.io (12) | 0.0.8 onward | `tunnelward-*` | `Cargo.toml` members |
| Conformance kit 1.0 (`TWC-001` to `TWC-006`) | 0.0.17, 1.0 in 0.0.32 | `tunnelward conformance`, `tunnelward-conformance` crate | `crates/tw-cli/tests/conformance_command.rs`, `crates/tw-gateway/tests/conformance.rs`, `docs/conformance.md` |

#### Developer experience

| Capability | Since | How it is used | Evidence |
| --- | --- | --- | --- |
| `tunnelward dev` throwaway tunnel (HTTP or stdio, `--audit`) | 0.0.8 (stdio 0.0.31) | `tunnelward dev --to ...` / `-- <cmd>` | `crates/tw-cli/tests/stdio_commands.rs` |
| Five-minute quickstart, run by the gate | 0.0.31 | `docs/QUICKSTART.md` | `scripts/quickstart.py` |
| Examples | 0.0.31 | `examples/hello-mcp`, `examples/gateway-and-connector` | `scripts/examples.sh` |
| Manual page, shell completions (no clap; generated from help text) | 0.0.26 | `tunnelward man`, `tunnelward completions <shell>` | `crates/tw-cli/src/man.rs`, `crates/tw-cli/src/completions.rs` (unit tests) |
| User manual (10 chapters), migration guides, architecture | 0.0.24, 0.0.26, 0.0.30 | `docs/manual/`, `docs/migration/`, `docs/ARCHITECTURE.md` | files exist |

#### Known Limits the Documents State

- No CRLs or OCSP; a stolen SVID is valid until it expires (`docs/security/THREAT-MODEL.md` Known gaps).
- passmcp attestations name the server, not its tools; tool set cannot be pinned (P1.8, v0.0.38; the threat model still says v0.0.37, F41).
- Audit checkpoints not anchored to an RFC 3161 authority (THREAT-MODEL, planned v0.0.38).
- Connector-signed answer digests in receipts planned (v0.0.38) (THREAT-MODEL row "Tampering by a compromised gateway").
- No formal model of the register handshake or gateway-blind mode (THREAT-MODEL).
- Gateway-blind mode is experimental and needs `experimental = true`; the TypeScript browser helper is not tested in a browser (ADR 0016, `docs/security/REVIEW-SCOPE.md`).
- Policy-filtered lists cannot filter gateway-blind paths; stdio servers take keys from `env`, not `[target.credential]` (ADR 0022).
- Keyless Sigstore attestation (Fulcio, Rekor, TUF) not supported; transparency log not consulted (ADR 0009).
- Per-session limit not built (ADR 0021).
- Impossible travel and first-seen ASN risk signals not built (CHANGELOG 0.0.16, IMPLEMENTATION-PLAN).
- p99 latency and multi-core scaling not yet measured (`docs/BENCHMARKS.md`).
- Multi-region layouts not tested across real regions (`docs/manual/10-several-regions.md`); Splunk/Sentinel content not tested in a running Splunk or Sentinel (`docs/manual/06-audit.md`, CHANGELOG 0.0.30).
- Versions two or more releases apart not tested (`docs/manual/07-operations.md`).
- `max_wait` and `routes_keep_time` not TOML keys, settable in code only (`docs/migration/from-cranker.md`; confirmed absent from `crates/tw-cli/src`).
- No APT/DNF repositories; packages are release assets (`docs/PACKAGING.md` "Not yet").
- Cranker V3 listener and benchmark against mu-cranker-router not built (`docs/IMPLEMENTATION-PLAN.md` G19, G20).
- QUIC, HTTP/3, WebSocket passthrough, JA4 fingerprints: deferred (CHANGELOG 0.0.7, 0.0.17, 0.0.18; `AGENTS.md` rule 7).

#### Size, Counted

| Item | Count | Command |
| --- | --- | --- |
| Workspace crates | 15 | `sed -n '/\[workspace\]/,/^\]/p' Cargo.toml` (members list) |
| Published crates | 12 (all except `tunnelward-bench`, `tunnelward-testpki`, `xtask`) | `grep -E '^name\|^publish' crates/*/Cargo.toml` |
| ADRs | 22 (0001 to 0022) | `ls docs/adr/0*.md \| wc -l` |
| Fuzz targets | 8 (blind, certificate, csr, decode, envelope, inspect, proxy, svid) | `ls fuzz/fuzz_targets` |
| Manual chapters | 10 numbered (11 files incl. README) | `ls docs/manual/*.md` |
| Runbooks | 7 (8 files incl. README) | `ls docs/runbooks` |
| Test functions | 744 | `grep -rE '#\[(tokio::)?test' crates sdk --include=*.rs \| wc -l` |
| Rust lines (crates/) | 62,087 in 317 files | `find crates -name '*.rs' \| xargs wc -l \| tail -1` |
| Error codes | 55 (`### TW-...` headings: R 11, A 6, S 4, I 14, C 11, P 9) | `grep -c '^### TW-' docs/errors.md` |
| CLI commands | 19 top-level, 30 command forms | `cargo run -q -p tunnelward -- --help` (built; version 0.0.37) |
| Third-party crates in baseline | 101 | `grep -vc '^#' .dependency-baseline` |

### Release Record
*Every release, newest first, from `CHANGELOG.md`: Features are what it added, Enhancements what it changed, Fixes what was wrong. Dates are tag dates (`git for-each-ref refs/tags`); PRs from `gh pr list --state merged`. Read 2026-12-09.*

"Breaking" lists what the CHANGELOG marks breaking, plus additions of a field to a public struct that is not `#[non_exhaustive]` (checked in source: `Policy`, `Issuer`, `McpDescriptor` are exhaustive; `RequestInfo`, `RequestEntry`, `AdminEntry` are `#[non_exhaustive]`, so fields added to them are not listed), plus changed defaults the CHANGELOG states. Marked "(inferred)" where the CHANGELOG does not use the word breaking.

| Release | Date | PR | Features | Enhancements | Fixes | Breaking |
| --- | --- | --- | --- | --- | --- | --- |
| 0.0.37 | 2026-12-09 | #56 | tool lists filtered by policy on `filter_lists` paths (ADR 0022), unreadable list withheld with `TW-P009`; `[target.credential]` connector-held target key from file or Vault/OpenBao KV v2, refreshed every `refresh_secs` (60); `tunnelward_connector::Credential`, `Forward::with_credential`, `Policy::filter_lists`, `PolicyEngine::filters_lists`, `tunnelward_gateway::https_get_with`; `scripts/identity-e2e.sh vault`/`openbao` exercise a KV secret as `[target.credential]` | `tunnelward_policy::Policy` gains `filter_lists` | Kubernetes test hit GitHub API 403 rate limit without a token (now reads the release page redirect); README TOC and release preflight em-dash check held the character itself | `Policy` new field `filter_lists` (exhaustive struct; CHANGELOG gives migration under Changed) |
| 0.0.36 | 2026-12-09 | #55 | result findings in the audit log via `tw-result-finding` header and `result_findings` (ADR 0020 amended); `audit search --finding`, console Result finding field, `--tool` matches finding tool, OCSF `result_findings`; `scripts/results-untuned.sh` untuned-text measurement (InjecAgent, 110 ordinary docs); `[[agents.issuers]] client_claim`; `[limits.protocol]` tunnel limits in gateway file; `inspect::{Reported, HEADER, MAX_REPORTED, MAX_FIELD}`, `ResultFinding`, `RequestEntry::result_findings`, `Query::finding`, `ClientClaim`, `Issuer::client_claim`, `tunnelward_proto::MAX_WINDOW` | `Issuer` gains `client_claim`; connector drops a `tw-result-finding` header sent by its server | HTTP/2 window over 2^31 - 1 in `Accept` panicked the connector in h2 handshake (now an invalid frame); `audit export` and SIEM forwarder dropped `subject`, `subject_kind`, `actors` | `Issuer` new field `client_claim` (inferred); `Accept` frames with window over 2^31 - 1 now invalid (inferred) |
| 0.0.35 | 2026-12-09 | #54 | delegated identity (ADR 0021): RFC 8693 `act` chain, user vs client subject, `user_tools`, rule `actors`, test cases `actor`/`subject_kind`; audit `subject`, `actors` (pseudonyms), `subject_kind`; `[agents] max_delegation` (4), TW-I008; per-OAuth-client rate limit `[limits.per_client]` (429 TW-I014); every ingress limit settable under `[limits]`; `SubjectKind`, `Call::{actor, subject_kind}`, `Rule::actors`, `Policy::user_tools`, `MAX_DELEGATION`, `AgentAuth::max_delegation`, `IngressConfig::client_rate_limit`, `RequestInfo::{subject_kind, actors}`, `Caller::subject_kind`, `RequestEntry::{subject, subject_kind, actors}` | delegated tokens with more than four actors refused by default | none | `act` chains over 4 refused by default (stated under Changed); `Policy` gains `user_tools` (inferred, exhaustive struct) |
| 0.0.34 | 2026-12-09 | #53 | result checks (ADR 0020): `tools/call` results read for hidden Unicode and model-addressed text, withheld with TW-C011; `[register.describe.results]` (`enabled`, `max_bytes` 1 MiB, `unreadable`, per-kind action); `tunnelward tools check-results`; measured result rates in `docs/tool-checks.md`; `inspect_result`, `Finding::new`, `ResultChecks`, `ResultFinding`, `Checks::for_results`, `Pinned::with_results`, `Pinned::result_findings`, `Pinned::screen_answers`; `docs/IMPLEMENTATION-PLAN.md` rewritten | result checks on whenever `[register.describe]` is; tool checks read decoded text (base64, hex, `%XX`, `\u`, `\x`) and two more phrases | zero-width joiner in emoji and subdivision flag tag letters misreported as hidden Unicode | result checks on by default with `[register.describe]` (behaviour change; opt out `enabled = false`) (inferred) |
| 0.0.33 | 2026-12-09 | #52 | tool checks (ADR 0019) on listed tools, refusal TW-C010, `[register.describe.checks]`, lookalike tool names refused; protocol `tw/2` with per-tool name and digest, `tw/2` then `tw/1` offered; one tool name per route set (TW-R008), `[connectors] unique_tool_names`; `tunnelward tools check`; `docs/tool-checks.md` with measured rates; `inspect` fuzz target | `Decoded::Frame` boxes its frame; `McpDescriptor` gains `tools` | yanked serde 1.0.229 no longer allowed | `Decoded::Frame` boxed and `McpDescriptor` gains `tools` (inferred, public type changes); TW-R008 refusal on by default (inferred) |
| 0.0.32 | 2026-12-08 | #51 | `tunnelward audit search`; dispute bundles `tunnelward-dispute/1` (`audit dispute`, `audit dispute verify`); read-only console at `/console`, `[admin] console_searches` (2); `[audit] previous_keys`; `make a11y` (axe-core WCAG 2.2 A/AA, keyboard); conformance kit 1.0 (`TWC-001` to `TWC-006`, `tunnelward-conformance/1` report); OpenPGP-signed rpms; release publishing to NuGet, Maven Central (with Testcontainers) and AUR; `scripts/winget-pr.sh` | `tunnelward conformance` names checks by id; JSON report gains `format`, `spec`, `protocol`, `started_ms`, `target`, `passed`, per-outcome `id`, `requirement` | none | conformance JSON report shape changed (inferred) |
| 0.0.31 | 2026-12-08 | #49, #50 | five-minute quickstart `docs/QUICKSTART.md` run by the gate; `tunnelward dev -- <command>` for stdio servers; `examples/` (`hello-mcp`, `gateway-and-connector`) run by the gate; in-house reproducible `.deb`/`.rpm` (x86_64, aarch64), AUR `tunnelward-bin` PKGBUILD, winget manifests, Nix flake, `scripts/packages.sh`; NuGet package and Maven Central bundle prepared (`scripts/sdk-packages.sh`); Homebrew formula installs man page and completions | none | `tunnelward <command> --help` printed "unknown option" and exited 2 | none |
| 0.0.30 | 2026-12-08 | #48 | manual chapter 10 multi-region reference architecture; Splunk and Sentinel content in `deploy/siem/` (six searches/rules each); Helm Gateway API routes (`gatewayAPI.connectors`, `gatewayAPI.agents`); `scripts/k8s-e2e.sh` on k3s with Traefik and cert-manager; Keycloak walkthrough tested (`scripts/identity-e2e.sh keycloak`); `scripts/oidc-live.sh entra\|okta`; `scripts/skew.sh` one-release version skew | none | OCSF export dropped risk score and signals | none |
| 0.0.29 | 2026-12-08 | #46, #47 | connector SVIDs from Vault or OpenBao PKI (`[identity.vault]`); `scripts/identity-e2e.sh vault\|openbao\|spire` and CI job against real servers; Okta and Entra ID token claims (`scp`, `cid`, `appid`); manual chapter 9 (Keycloak, Entra ID, Okta) and chapter 4 Vault and cert-manager; SLSA Build Level 3 via reusable `build.yml` | none | Workload API start failed while SPIRE had not synced (now retries within 10 s with backoff); file SVID replacement within one mtime tick missed (now compares device and inode on Unix) | none |
| 0.0.28 | 2026-12-08 | #45 | OpenVEX statements and `scripts/openvex.sh`, `scripts/vex-check.sh` in gate; release signing keys in `docs/security/allowed_signers`, `scripts/signers-check.sh`; `scripts/release-build.sh` path-remapped release build, `reproduce.sh --remap` uses it; `SECURITY.md` disclosure policy and `security.txt` on tunnelward.com; second-builder `reproduce` job in release.yml, pinned toolchain 1.100.0, OpenVEX attached; CI `dotnet` job and Java receipt verifier | release preflight also runs version and signers checks; `scripts/dotnet-linux.sh` pins .NET SDK image by digest | none | none |
| 0.0.27 | 2026-12-08 | #44, #40 (head `feat/v0.0.27`, rustls bump recorded under 0.0.25) | .NET SDK `sdk/dotnet` (`Receipt.Verify`, platform ML-DSA-65, in-house Ed25519, ADR 0018); `sdk_ed25519.rs` and .NET in `sdk_receipts.rs`; .NET gateway-blind helper (experimental; `Blind.SealCall`, `Blind.OpenAnswer`, in-house X25519) with `sdk_x25519.rs`; one version for the ecosystem (`scripts/version-check.sh`), fuzz crate 0.0.0 to 0.0.27, website carries same version | none | control plane role test read the audit log once before the sink thread wrote | none |
| 0.0.26 | 2026-12-08 | #42, #43, #38 (head `feat/v0.0.26`, its bumps recorded under 0.0.25) | receipt verification in TypeScript and Java SDKs; `sdk_receipts.rs` and `scripts/sdk-interop.sh`; admin `POST /policy/reload`; admin `POST /keys/rotate`; `[[providers.routes]]` per-route `on_invalid`; `tunnelward man`, `tunnelward completions bash\|zsh\|fish\|powershell`; `GNUmakefile` `make install`/`uninstall`, `scripts/install-smoke.sh`; `docs/ARCHITECTURE.md`; `SUPPORT.md`, `CITATION.cff`, issue and PR templates; `scripts/docs-check.sh`; Helm `PrometheusRule` with seven alerts, SLOs and `docs/runbooks/`; `scripts/reproduce.sh [--remap]` | Security: `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), minimum raised; roadmap moved by two releases | none | none |
| 0.0.25 | 2026-12-06 | #41, #34 | none (no Added section) | Security: `cross-spawn` 7.1.1 in the MCP conformance harness (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f) with npm override; `kyberlib` 0.0.21 (test only); `rustls` 0.23.48 and ctz trusted in `supply-chain/audits.toml`; `http` 1.6.0; `pin-project-lite` 0.2.19 (0.2.17 yanked); `taiki-e/install-action` 2.90.12; `cargo vet` without `--locked`, `audit-as-crates-io = false` for 12 crates | required `cla` check could not start under GitHub's new `pull_request_target` block; approval test read audit log before the sink wrote (Windows) | none |
| 0.0.24 | 2026-11-29 | #32 | external review brief `docs/security/REVIEW-SCOPE.md`; `THREAT-MODEL.md` with 20 threats; fuzz targets `csr`, `certificate`, `blind`; SLSA provenance asset `tunnelward-<version>.intoto.jsonl`; user manual (eight chapters) and migration guides from Cranker and Cloudflare Tunnel; `GOVERNANCE.md`, `ROADMAP.md`, support policy in `docs/POLICIES.md`; compliance mapping pack v1 (DORA, ISO 27001, NIST 800-53, SOC 2) | `CONTRIBUTING.md` requires approval of a named new dependency; `h2` 0.4.21, `hyper` 1.13.0, `toml` 1.2.3, `toml_parser` 1.1.7 and action bumps; `rand_core` held at 0.6 | certificate validity reader panicked on non-ASCII time or day 00 of March (`tunnelward-identity`); tool-list guard refusal lacked `TW-C009`; `SECURITY.md` described a v0.0.1 skeleton | none |
| 0.0.23 | 2026-11-28 | #28 | connector reports its MCP server and guards its tool list (`[register.describe]`, `on_change`, ADR 0017), registration audit `server`, `server_version`, `tools_digest`; `Described`, `Pinned`, `OnChange`, `Forward::describe`, `Forward::with_pinned`, `StdioBridge::describe`, `StdioBridge::with_pinned`; policy shadow mode (`shadow`, `would_deny`), `PolicyEngine::shadowed`, `PolicyEngine::high_impact`; graceful shutdown on SIGTERM/SIGINT (`[listen] drain_secs` 30, `Gateway::drain_all`, Helm grace 45 s); `tests/cranker.rs` five Cranker defect classes; `tests/ml_kem_differential.rs`; `scripts/passmcp-check.sh`, `scripts/mcp-conformance.sh`; SBOM attested to container image | new dependencies `signal-hook-registry` 1.4.8, `errno` 0.3.15 (101 third-party packages); `rand_core` 0.6 direct dev-dependency of `tunnelward-crypto` | `Origin` not allowed by CORS only refused on preflight (DNS rebinding, now 403 TW-I007); freed slot could go to a newcomer ahead of the queue; stdio bridge answered a notification with a newline instead of empty 202; `stdio-echo` example accepted unknown tool or missing name | simple requests with a disallowed `Origin` now refused 403 (inferred) |
| 0.0.22 | 2026-11-28 | #27 | gateway-blind mode, experimental (HPKE RFC 9180 with X-Wing, ADR 0016, `require`); `tunnelward-crypto` `hpke`, `xwing`, `blind`; `tunnelward-mcp::blind`; `Forward::with_blind`; connector `[blind]` (`experimental`, `key`, `require`, `max_body`); `tunnelward blind keygen`; agent helpers `sdk/typescript/blind`, `sdk/java/blind` with interop checks | `kyberlib` 0.0.18 and `rand_core` 0.6 as test dependencies | none | none |
| 0.0.21 | 2026-11-27 | #26 | Kubernetes operator alpha `tunnelward operator` (ADR 0015) with CRDs `TunnelwardGateway`, `ConnectorBinding`, `RoutePolicy`; `deploy/operator`; `scripts/operator-e2e.sh` (not in CI) | none | none | none |
| 0.0.20 | 2026-11-27 | #25 | audit export to SIEM `[audit.export]` (OCSF 1.3.0 over syslog RFC 5424/TLS and OTLP logs, ADR 0013), `Forward` hook, `Forwarder`; out-of-band approval of high-impact calls `[approval]` (FR-17, ADR 0014, OIDC PKCE, -32042), new ids `TW-P006` to `TW-P008`; `tunnelward crypto report --admin`, `tls` in admin inventory, `key_algorithm`; `docs/DPIA.md` | `RequestInfo` carries `subject`; operator moved to 0.0.21 | none | none |
| 0.0.19 | 2026-11-27 | #24 | control plane alpha `tunnelward control` and `control keygen` (ADR 0012), OIDC roles viewer/operator/admin, signed composite bundles; gateway `[control]` pulls bundles over mTLS (exclusive with `[policy]`); `AdminEntry::actor` mapped to OCSF `actor.user.uid`; `AgentAuth::bearer`, `Caller`, `https_get_as` | SIEM forwarding and FR-17 approval moved to 0.0.20 | none | none |
| 0.0.18 | 2026-11-27 | #23 | registration entries in the audit log (accepted, refused, failed; FR-10), OCSF Authentication (3002) export; dependency gate `.dependency-baseline` (97 crates) in `cargo xtask ci` | capabilities built in-house; QUIC, HTTP/3 and the operator moved later | none | none |
| 0.0.17 | 2026-11-27 | #22 | conformance kit alpha in new crate `tunnelward-conformance` and `tunnelward conformance` (six checks, `--format json`); Helm chart `deploy/helm/tunnelward` (signed OCI push, `make helm`); Java Testcontainers module `sdk/java/testcontainers` | QUIC and HTTP/3 moved later | `DEVELOPMENT.md` installed a `reuse` that failed on Python 3.15 without libmagic | none |
| 0.0.16 | 2026-11-26 | #21 | per-request risk score in new crate `tunnelward-risk` (`[risk]`, velocity, drift, canaries, TW-I013, ADR 0011); telemetry without OTel SDK (`/metrics` per route, exemplars, OTLP/HTTP JSON spans `[telemetry]`, ADR 0010); `deploy/grafana/tunnelward.json`; `RequestInfo` gains `trace`, `route`, `tls_group`, `risk` | none | attestation limits were fixed constants (now `Limits` and `[attestation]` keys `max_signatures`, `future_skew_secs`, `max_revoked`); envelope read in one pass | none |
| 0.0.15 | 2026-11-26 | #19, #20 (#20 recorded under 0.0.16) | admission by passmcp attestation in new crate `tunnelward-attest` (`[attestation]`, DSSE/Sigstore bundle, ECDSA P-256 or Ed25519, TW-R006, TW-R007, ADR 0009); revocation file with drain, `Gateway::set_admission`; connector `[register] attestation` read at every registration, TW-C008; `tunnelward attest verify`; cosign and openssl test vectors | `bytes` 1.12.2, `cbor4ii` 1.2.5, action bumps | stdio tests failed under Cargo 1.100's deeper test binary directory | none |
| 0.0.14 | 2026-11-10 | #16 | hash-chained audit log in new crate `tunnelward-audit` (composite-signed checkpoints, gap lines, ADR 0008); HMAC pseudonyms by default, `raw_days`; signed call receipts `tw-receipt` (off by default); `audit keygen`, `audit verify`, `audit export` (OCSF), `receipt verify`; `tunnelward dev --audit` | base64url moved into `tunnelward_audit::b64`; RFC 3161 anchoring deferred; stdio reference server pinned by hash with `npm ci` (landed after v0.0.13 tag) | none | `b64` moved from gateway to `tunnelward-audit` (inferred, if it was public; unclear) |
| 0.0.13 | 2026-11-10 | #14, #15 (#15 recorded under 0.0.14) | stdio bridge `[target] stdio` and `StdioBridge` (FR-6, sessions, event stream replay); benchmarks in `docs/BENCHMARKS.md` and unpublished `tunnelward-bench`; `scripts/unsafe-boundary.sh`; claim/evidence mismatches (FR-14, `mismatch = true`, `Rule::mismatch`); Kani proofs of frame parser (`cargo xtask kani`) | Documentation: ADR 0006 (in-house policy before Cedar), ADR 0007 (composite signatures) | request just after registration could get 404 `TW-S001` (now waits up to `max_wait`) | none |
| 0.0.12 | 2026-11-09 | #13 | shared state across gateways (`SharedState`, `InMemory`, ADR 0004); `RedisState` over RESP with `[state]`; token replay defences (DPoP RFC 9449, certificate-bound RFC 8705, `[[agents.paths]]`, `jti` single use, TW-I012); tool policy in new `tunnelward-policy` crate (FR-4, `TW-P001`, `tunnelward policy test`); idempotency keys for high-impact tools (`TW-P003` to `TW-P005`); composite ML-DSA-65 + Ed25519 signatures, `providers keygen` composite keys | `BotAuth::verify` async with new signature; `ClientAuth::AnyHolder`; `AgentAuth` gains `token_rules`, `dpop_window`, `certificate_bound`; `Ingress::with_client_certificate`; `providers keygen` output changed; `RateLimit::gateways` | release workflow crates.io job passed a bare `--exclude` and failed (v0.0.11 published by hand) | `BotAuth::verify` signature (async, new args) and `providers keygen` output (inferred, stated under Changed) |
| 0.0.11 | 2026-11-09 | #12 | agent OAuth 2.1 resource server `[agents]` (JWT ES256/RS256/PS256/EdDSA, RFC 8707 audience, RFC 9728 metadata, `TW-I008`, `TW-I009`, JWKS fetch); rotating connector SVIDs from SPIFFE Workload API or watched files (`RotatingIdentity`, `client_config_rotating`); enrolment tokens and in-house CA (`tunnelward enrol ca\|token\|revoke`, `[enrolment]`, `[identity.enrol]`, TW-I011); provider identification by signed egress range snapshots (`[providers]`, `providers build\|keygen\|sign`); Web Bot Auth signatures (`[[providers.signers]]`, TW-I010) | none | none | none |
| 0.0.10 | 2026-11-08 | #11, #10 | SPIFFE ID reader in published `tunnelward-identity` with `svid` fuzz target; route ownership `[[connectors.owners]]` (TW-R004); `max_routes_per_identity` (64, TW-R005) | gate runs `cargo semver-checks`; CI tests on Linux aarch64; connector certificate must be an SVID for the registered SPIFFE ID (TW-R003) | `registrations_per_minute` (TW-R009) and `max_domains` (TW-R010) declared but not enforced; CLA workflow top-level permissions; crates job failed on rerun; Windows flaky `a_slow_client_holds_back_an_endless_stream` | **Breaking** (marked): connector client certificate must be an X.509-SVID for the SPIFFE ID it registers |
| 0.0.9 | 2026-11-08 | #9 | MCP envelope parsing in published `tunnelward-mcp` with `envelope` fuzz target; ULID request ids `tw-request-id`, provenance in `RequestInfo`, `ProxyObserver::on_envelope`; dark mode (`Gateway::set_dark`, `POST/GET /dark`); certificate reload without restart (`set_tls`, `set_ingress_tls`, `[tls] reload_secs`); `tunnelward connector --config`; per-path CORS `[[ingress.cors]]` (TW-I007); MCP pass-through tests | none | README build badge read any branch; Scorecard badge had no results | none |
| 0.0.8 | 2026-11-08 | #8 | admin API (`/healthz`, `/readyz`, `/inventory`, `/metrics`, `POST /drain`, bearer token); CLI `dev`, `gateway --config`, `config check`, `doctor`; stable error ids `TW-R`/`TW-A`/`TW-S`/`TW-I`/`TW-C` with `docs/errors.md`; FR-1 acceptance test (gateway killed under load) | crates renamed `tunnelward-*` and published on crates.io; release workflow `crates` job with trusted publishing; `serde_json` and `toml` dependencies | none | crate names changed to `tunnelward-*` (inferred) |
| 0.0.7 | 2026-11-08 | #7 | agent-facing ingress `Gateway::serve_ingress` (HTTP/1.1, HTTP/2 by ALPN, streaming with backpressure); authoritative client address with `trusted_proxies` and PROXY v1/v2; ingress limits (URL 8 KiB, body 16 MiB, timeouts, per-address token bucket); `ProxyObserver` hooks; `proxy` fuzz target | none | none | none |
| 0.0.6 | 2026-11-08 | #6 | `Connector` with `connections_per_gateway` (2), DNS re-resolution, jittered backoff, make-before-break lease renewal, `events`, `shutdown` (ADR 0005); `Forward::with_request_hook`; `Gateway::drain`, `lease_secs`, `drain_grace`; retry once on unprocessed refusal; HTTP/2 keep-alive pings; `Config::connector_allow` CIDR allowlist; ADRs 0004, 0005 | each connection its own registry session; `Gateway::admit_from` | none | unclear (registry session change; not marked) |
| 0.0.5 | 2026-11-08 | #5 | pools with power-of-two-choices; bounded wait queue `max_wait` (2 s, FR-8); kept routes `routes_keep_time` (2 h); pluggable `RouteResolver`/`LongestFirst`; `tw_connector::Forward` to HTTP/1.1, TLS with pinned CA or Unix socket; `Config::new`, `Gateway::in_flight`, `Gateway::waiting`; README logo | licences: six crates MIT OR Apache-2.0, rest GPL-3.0-only, `LICENSE` renamed `LICENSE-GPL`, `scripts/licence-boundary.sh`; CLA required with DCO | none | licence change of six crates and `LICENSE` rename (inferred; not an API break) |
| 0.0.4 | 2026-11-08 | #4 | working tunnel (TLS ALPN `tw/1`, `Register`, reversed-role HTTP/2, ADR 0001); routing by domain, longest route, catch-all `*`; domain and catch-all claims; refusal of bad ALPN, frames, oversized prefixes, slow registration; `tw-proto` feature `io`; `tw-testpki`; `supply-chain/README.md` | none | none | none |
| 0.0.3 | 2026-11-08 | #3 | `tw-crypto` rustls configs on AWS-LC, TLS 1.3 only, hybrid `X25519MLKEM768` first, `KeyExchange::HybridOnly`, `negotiated_group`; handshake tests | releases attach `SHA256SUMS.sigstore.json` | release packaging failed on `LICENSES/`; release notes What's Changed and Checksums format | none |
| 0.0.2 | 2026-11-08 | #2 | `tw-proto` `Register`/`Accept`/`Reject` frames, `RejectCode`, `Limits`, length-prefixed CBOR codec; property tests, `decode` fuzz target, Miri; `cargo xtask miri`, `cargo xtask fuzz`, weekly fuzz; ADRs 0001 to 0003; release tooling (five platforms, SBOM, SLSA, Homebrew formula, signed GHCR image, `scripts/release-preflight.sh`); CodeQL; cargo-vet imports and exemption ratchet | MSRV 1.89; cargo-deny fails on duplicate versions | none | none |
| 0.0.1 | 2026-11-07 | none | Cargo workspace (edition 2024, resolver 3, MSRV 1.89) of placeholder crates; `tunnelward` binary printing version and usage; `cargo xtask ci` single gate; CI on Linux, macOS, Windows, MSRV; licence, REUSE, policies | none | none | none |

#### What the CHANGELOG Does Not Say

- No `## [x.y.z]` heading carries a release date, and the compare links stop at 0.0.7 (F42).
- Only 0.0.10 is marked breaking, though 0.0.12, 0.0.33, 0.0.36 and 0.0.37 change public types that are not `#[non_exhaustive]` (`BotAuth::verify`, `McpDescriptor`, `Issuer`, `Policy`) and 0.0.34 and 0.0.35 change defaults; the table marks these (inferred) (F42).
- PRs #38 and #40 (branches `feat/v0.0.26` and `feat/v0.0.27`) merged before 0.0.25's PR #41 and are recorded under 0.0.25; PRs #15 and #20 are recorded under 0.0.14 and 0.0.16, which the CHANGELOG says.
- Section names vary (`Notes`, `Deferred`, `Documentation`) and so does their order; 0.0.25 has no Added section.
- Thirty identifiers the CHANGELOG names were spot-checked in the source; none was missing.

## 4. Commercial Lens
| Pillar | Answer |
| --- | --- |
| What | An outbound-only, attested, post-quantum tunnel for APIs and AI tools in regulated networks. Open core: gateway, connector, CLI, SDKs, operator, Helm chart and every security feature (PQ TLS, mTLS, route ownership, policy, filtered lists, held credentials, tool checks, audit, receipts, risk). A paid tier can begin at the control plane (SSO, SCIM, RBAC), a FIPS build, TEE mode, HSM keys, support response times (D22) and a managed control plane that never carries customer traffic |
| Why us | passmcp already tests MCP servers and signs attestations, so admission by attestation needs a tester a tunnel vendor does not have; it is the one advantage no competitor was found to ship (section 4, advantages), though [S5] proposes the pattern; kyberlib and the in-house PQ work give cryptography credibility; a banking background gives the first buyer persona |
| Why now | MCP is how agents reach tools, now under a vendor-neutral foundation (AAIF, 2025-12-09); OWASP's Agentic Top 10 (2025-12-09) names tool misuse and identity abuse; the EU Cyber Resilience Act's reporting duties apply since 2026-09-11 and in full from 2027-12-11, and the AI Act's high-risk duties from 2027-12-02; NIST IR 8547 (final 2026-10-27) deprecates quantum-vulnerable key establishment after 2030. Against that, the window is closing: Teleport, ngrok, Tailscale, Kong, Pomerium and AWS shipped MCP gateways with per-tool policy in 2026 (section 4, competitors). Every date is sourced in the 2027 Horizon table |
| Why this investment | v0.0.38 closes the last threat-model rows marked planned (`docs/security/THREAT-MODEL.md`), which is what a bank's vendor-risk review reads first; it displaces more SDK languages and the Terraform provider until a partner asks, though a Terraform provider is table stakes for most competitors |
| Expected returns | Adoption: crates.io downloads (`tunnelward` 128 on 2026-12-09, 102 on 2026-11-29), NuGet and Maven Central downloads (not measured), conformance-kit users, design partners (0). Revenue: priced after design-partner interviews; nothing is sold today |

**Not in scope commercially:** paywalling any security feature (AGENTS.md rule 4); a managed data plane that decrypts customer traffic; telemetry from self-hosted gateways; third-party reputation lookups by default.

### The 2027 Horizon

*Dated shifts that set the timing, each read on 2026-12-09. Rows marked secondary rest on a summary, not the primary text.*
| Date | Shift | Status on 2026-12-09 | Why it matters to tunnelward | Source |
| --- | --- | --- | --- | --- |
| 2025-01-17 | DORA applies to EU financial entities | In application | ICT third-party risk review is the buyer's first gate | https://www.eiopa.europa.eu/digital-operational-resilience-act-dora_en |
| 2025-06-18 | MCP revision 2025-06-18: servers classified as OAuth resource servers (RFC 9728 metadata), clients MUST use RFC 8707 resource indicators, JSON-RPC batching removed, structured tool output, elicitation | Final | OAuth-for-agents baseline | https://modelcontextprotocol.io/specification/2025-06-18/changelog |
| 2025-11-25 | MCP revision 2025-11-25: Client ID Metadata Documents recommended, OIDC discovery, incremental scope consent, experimental tasks, SDK tiering, formal governance | Final (last handshake-based revision) | Registration model shift away from DCR | https://modelcontextprotocol.io/specification/2025-11-25/changelog |
| 2025-12-09 | MCP donated to the Agentic AI Foundation (Linux Foundation directed fund; AWS, Anthropic, Block, Bloomberg, Cloudflare, Google, Microsoft, OpenAI platinum) | Done | Vendor-neutral standard; agentgateway joined AAIF in June 2026 | https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation ; https://agentgateway.dev/blog/2026-06-04-agentgateway-joins-aaif/ |
| 2025-12-09 | OWASP Top 10 for Agentic Applications (2026 edition), ASI01 Agent Goal Hijack, ASI02 Tool Misuse, ASI03 Identity and Privilege Abuse | Published | Map tool checks and policy to ASI01 to ASI03 | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ |
| ongoing | OWASP MCP Top 10 (2025 list, MCP01 Token Mismanagement and Secret Exposure, MCP07 Insufficient Authentication and Authorization) | Beta / pilot | Connector-held credentials address MCP01 | https://owasp.org/www-project-mcp-top-10/ |
| 2026-06-22 | US Executive Order 14412: PQC key establishment for federal high-value assets by 2030-12-31, signatures by 2031-12-31; FAR contractor rule proposed (secondary source estimates around 2026-12-19) | Signed, published 2026-06-25 (per CSA note) | US federal buyers need PQ key establishment | https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/ (secondary; primary EO text not read) |
| 2026-07-28 | MCP revision 2026-07-28 (stateless): initialize handshake and Mcp-Session-Id removed; per-request version in `_meta`; `server/discover`; `Mcp-Method`/`Mcp-Name` headers; cacheable list results; Tasks moved to an extension; Enterprise Managed Authorization extension; RFC 9207 `iss` validation; DCR deprecated for CIMD; Roots, Sampling, Logging and HTTP+SSE deprecated | **Current** protocol version (it exists and is not a draft). TS, Python, Go, C# SDKs supported on release day; Rust SDK in beta | D19's "once clients adopt it" is already met for the tier-1 SDKs; `Mcp-Method`/`Mcp-Name` headers let a gateway route per tool without parsing the body | https://modelcontextprotocol.io/specification/versioning ; https://blog.modelcontextprotocol.io/posts/2026-07-28/ |
| 2026-08 | RFC 10024: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 for TLS 1.3 (was draft-ietf-tls-ecdhe-mlkem) | Proposed Standard | Cite the RFC, not the draft | https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/ |
| 2026-07 | EU AI Act Digital Omnibus: Annex III high-risk obligations move from 2026-08-02 to **2027-12-02**; Annex I to 2028-08-02; Art. 50(2) legacy systems to 2026-12-02 | Published in OJ, in force (Orrick, 2026-07-29) | High-risk deployer logging pressure lands in Dec 2027, not Aug 2026 | https://www.orrick.com/fr-FR/Insights/2026/07/EU-AI-Act-Update-Digital-Omnibus-Finalizes-8-Compliance-Changes |
| 2026-07-08 | NIS2: Commission referred IE, ES, FR, NL to the CJEU for non-transposition (deadline was 2024-10-17) | Partly transposed | Essential-entity buyers in most member states now bound | https://digital-strategy.ec.europa.eu/en/news/commission-refers-ireland-spain-france-and-netherlands-court-justice-failing-transpose-rules |
| 2026-09-11 | EU Cyber Resilience Act reporting obligations (Art. 14) apply; full application 2027-12-11; open-source steward duties (Art. 24) | Reporting in force | tunnelward is a product with digital elements once commercialised: vulnerability reporting now, CE conformity by 2027-12-11 | https://digital-strategy.ec.europa.eu/en/policies/cra-summary |
| 2026-10-27 | NIST IR 8547 final: quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035; hybrid key establishment can be FIPS 140-validated if one component is approved | Final (IPD of 2024-11-12 obsoleted) | Hybrid stays allowed; classical-only becomes risk-accepted after 2030 | https://csrc.nist.gov/pubs/ir/8547/ipd (shows obsoleted by final on 2026-10-27); details from https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/ (final PDF page returned 503) |
| 2026-11 | RFC 10073: Composite ML-DSA (was draft-ietf-lamps-pq-composite-sigs, last draft -19) | Proposed Standard | P2.1's "once IETF LAMPS lands" is met on the IETF side; SPIRE support not checked | https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/ |
| 2027-01-01 | CNSA 2.0: new NSS acquisitions must support CNSA 2.0; web servers and cloud services "support and prefer" by 2025, exclusive by 2033; ML-KEM-1024 required (X25519MLKEM768 does not qualify) | Upcoming | Confirms F19/D18: no CNSA claim without SecP384r1MLKEM1024 | https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ (secondary; NSA FAQ PDF not read) |
| 2027-12-02 / 2027-12-11 | EU AI Act Annex III high-risk; CRA full application | Upcoming | The two regulatory dates that set the 2027 buying window in the EU | see rows above |

### Competitors

*GitHub stars read on 2026-12-09 with `gh api repos/<repo>`. Cells marked vendor claim come from the vendor's own pages and were not tested; "not found" means no source was found, not that the feature is absent; "Outbound" means the backend dials out, so no inbound port is opened. Plan 5's table (rechecked here) said Cranker runs in production at HSBC: no source says so (F45).*

| Tool | What it does for MCP today | Adoption signal | Outbound / backend-initiated | Post-quantum TLS | Attestation-gated admission | Per-tool policy | Offline-verifiable audit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Cloudflare Tunnel, Access, MCP server portals | Portals put many MCP servers behind one endpoint; admins enable/disable tools, allowlist mode via API; private servers reached through Tunnel. https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/ | cloudflared 17,018 stars (https://github.com/cloudflare/cloudflared); AAIF platinum member (LF release above) | Yes, cloudflared dials out (https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/) | Yes: X25519MLKEM768 on the cloudflared-to-edge hop and Access edge; PQ signatures not yet (same URL) | not found (Access device posture exists; no workload attestation for tunnel admission found) | Yes: per-tool enable/disable, per-user server visibility (portals URL) | not found: Access logs, Logpush on Enterprise only; no signed or offline-verifiable receipts found |
| agentgateway (Solo.io, LF/AAIF) | MCP and A2A federation, tool-level access policy (CEL), JWT, API keys, RBAC, ext authz, mTLS (https://agentgateway.dev/blog/2026-06-04-agentgateway-joins-aaif/) | 6,748 stars (https://github.com/agentgateway/agentgateway); LF since 2025-08-25, AAIF hosted project since June 2026; "300+ contributors, 60+ orgs" (vendor claim, same URL) | not found (HBONE tunnel support exists for Istio mesh, not backend-initiated registration) (https://agentgateway.dev/docs/kubernetes/latest/release-notes/release-notes/) | **Yes, default** on HTTPS listeners since v1.8.1 (X25519MLKEM768), backend hop opt-in until the next release; ML-DSA-44/65/87 certificates supported (vendor blog, https://agentgateway.dev/blog/2026-12-03-post-quantum-tls-agentgateway/) | not found | Yes (CEL, tool-level) | not found |
| ngrok | AI Gateway MCP Gateway (2026-12-02): one URL and key for many MCP servers, per-key server/tool scope; Traffic Policy per endpoint (https://ngrok.com/changelog/ai-gateway-mcp-gateway ; https://ngrok.com/docs/ai-gateway/mcp-gateway) | ngrok-go 886 stars; $50M Series A 2022-12-13 (https://ngrok.com/blog/series-a) | Yes (agent dials out) | not found in ngrok docs; a third-party tracker reports api.ngrok.com accepts X25519MLKEM768 on 2026-12-06 (https://apitracker.io/post-quantum/ngrok), not the tunnel | not found | Yes, per access key (vendor docs) | not found |
| Tailscale Funnel / Aperture | Aperture (GA 2026-08-26) proxies remote MCP servers behind `/v1/mcp`, deny-by-default MCP grants (https://tailscale.com/blog/aperture-ga ; https://tailscale.com/docs/aperture/mcp-server) | tailscale 40,636 stars; $160M Series C 2025-04-08 (https://tailscale.com/blog/series-c) | Yes (tailnet nodes dial out; Funnel for public ingress) | not found | not found | Yes, MCP grants (Aperture docs) | not found |
| inlets | General tunnel, not MCP-aware: not found | inlets-pro 573 stars (https://github.com/inlets/inlets-pro) | Yes | not found | not found | not found | not found |
| frp | General reverse proxy, not MCP-aware: not found | 111,134 stars (https://github.com/fatedier/frp) | Yes | not found | not found | not found | not found |
| rathole | General reverse proxy, not MCP-aware: not found | 14,540 stars, last push 2026-08-23 (https://github.com/rapiz1/rathole) | Yes | not found | not found | not found | not found |
| Cranker (mu-cranker-router, cranker-connector) | No MCP mention (https://github.com/hsbc/mu-cranker-router) | 30 and 26 stars (https://github.com/hsbc/mu-cranker-router ; https://github.com/hsbc/cranker-connector). HSBC article of 2026-11-04 says only that HSBC "open-sourced" it; **production use at HSBC not stated** (https://www.hsbc.com/who-we-are/hsbc-and-digital/hsbc-and-engineering/hsbcs-open-source-reverse-proxy-for-modern-web-applications) | Yes (connector registers over WebSocket) | not found | not found | not found | not found |
| AWS Bedrock AgentCore Gateway | Managed gateway turning Lambda/OpenAPI/Smithy/MCP targets into tools; ingress and egress auth, credential injection, semantic tool search (https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway.html) | AgentCore Policy GA 2026-03-03 (https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available) | No: gateway reaches private MCP servers via VPC Lattice resource gateway in the customer VPC (https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-vpc-egress.html) | not found | not found | Yes: Cedar (AgentCore Policy), default deny, tools/list filtered by partial evaluation (https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows/) | not found (CloudTrail-style auditing claimed; no signed receipts found) |
| Stacklok ToolHive | Runs and proxies MCP servers; vMCP gateway aggregates and filters tools; registry server; enterprise console (https://docs.stacklok.com/toolhive/) | 2,375 stars (https://github.com/stacklok/toolhive); $17.5M Series A 2023-05-17 (https://www.businesswire.com/news/home/20230517005276/en/) | not found | not found | Partly: image provenance check via Sigstore/GitHub attestations, `--image-verification` (https://stacklok.com/blog/from-unknown-to-verified-solving-the-mcp-server-trust-problem/); admission of a running remote server by attestation not found | Yes: Cedar, default deny, annotation-aware (https://docs.stacklok.com/toolhive/concepts/cedar-policies) | not found (OpenTelemetry audit logging) |
| Keycard | Agent identity and short-lived task-scoped tokens issued after Cedar policy check; audit export to OCSF SIEM/S3 (https://www.keycard.ai/) | $38M (seed + Series A) led by a16z, 2025-10-21 (https://www.securityweek.com/keycard-emerges-from-stealth-mode-with-38-million-in-funding/) | No (token issuer; optional gateway) | not found | Partly: "Verified Workload", federation with AWS/GCP/GitHub Actions workload identity (vendor claim, keycard.ai) | Resource-level Cedar; per-tool not described (keycard.ai) | not found |
| Gravitee | MCP Proxy, MCP Studio, A2A proxy, agent identity as OAuth client (https://www.gravitee.io/blog/gravitee-4.10-one-control-point-to-secure-govern-ai-agents-mcp-and-llms) | $60M Series C 2025-05-20, total over $125M (https://techcrunch.com/2025/05/20/gravitee-a-platform-that-helps-companies-manage-apis-raises-60m) | not found | not found (gravitee.io "corpus" pages discuss PQ generically; not product docs) | not found | Yes, tool invocation governance (vendor claim) | not found |
| TrueFoundry | MCP gateway with RBAC per server, "each tool function can be governed" (https://www.truefoundry.com/mcp-gateway) | $19M Series A 2025-02-06 led by Intel Capital (https://www.businesswire.com/news/home/20250206649881/en/) | not found (deploys SaaS, VPC, on-prem, air-gapped: vendor claim) | not found | not found | Partly (vendor claim) | not found |
| ScopeBlind | protect-mcp gateway: shadow-mode logs, per-tool Cedar policy, signed receipts; verify-mcp verifies receipts and audit bundles offline (https://github.com/ScopeBlind ; https://glama.ai/mcp/servers/ScopeBlind/verify-mcp) | GitHub org created 2026-03-29, 20 public repos, max 10 stars (scopeblind-gateway) (`gh api orgs/ScopeBlind/repos`) | not found | not found | not found | Yes (Cedar) | **Yes (claimed): signed receipts verifiable offline** |

#### Entrants Not in Plan 5
| Tool | What it does for MCP today | Adoption signal | Outbound | PQ TLS | Attestation admission | Per-tool policy | Offline-verifiable audit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Teleport MCP Access | Enrols MCP servers (stdio, SSE, streamable HTTP); per-tool RBAC in roles, new tools denied by default; MCP requests logged as audit events; Machine ID (tbot) for agents (https://goteleport.com/docs/enroll-resources/mcp-access/rbac/ ; https://goteleport.com/docs/machine-workload-identity/access-guides/mcp/) | 21,179 stars, AGPL-3.0 (https://github.com/gravitational/teleport) | **Yes: traffic flows through Teleport's reverse tunnel** (docs above) | **Yes: ML-KEM hybrid key establishment default for most TLS and SSH connections; FIPS mode in v19.0.0; ML-DSA CA planned Q1 2027** (vendor blog, https://goteleport.com/blog/post-quantum-cryptography-support/) | Partly: join methods with platform identity (not checked in this pass) | Yes | not found (audit log, signing not found) |
| Docker MCP Gateway | Open-source gateway running MCP servers in containers; interceptors (signature verification, secret blocking, call logging); OAuth flows (https://www.docker.com/blog/docker-mcp-gateway-secure-infrastructure-for-agentic-ai/) | 1,669 stars (https://github.com/docker/mcp-gateway) | not found | not found | Partly: image signature verification interceptor (same blog) | Yes, via catalog/policy (https://docs.docker.com/ai/sandboxes/governance/access-controls/mcp/) | not found |
| Pomerium | Identity-aware proxy for internal MCP servers; `mcp_tool` policy criterion; upstream token acquisition so clients never see upstream credentials; every tool call logged (https://www.pomerium.com/docs/capabilities/mcp) | 5,134 stars (https://github.com/pomerium/pomerium) | not found (only a dev tunnel `pom.run`) | not found | not found | Yes | not found |
| Kong AI Gateway | AI MCP Proxy; per-tool ACLs (3.13), OAuth claim ACLs (3.14.0.0, 2026-04-07), tools/list filtering; MCP Registry (2026-02-02) (https://konghq.com/blog/product-releases/mcp-tool-acls-ai-gateway ; https://developer.konghq.com/plugins/ai-mcp-proxy/changelog/) | 44,471 stars (https://github.com/Kong/kong) | not found | Site banner "Kong is post-quantum ready" (vendor claim, https://konghq.com/blog/engineering/mcp-tool-governance-security-meets-context-efficiency) | not found | Yes | not found |
| Azure API Management | Expose REST APIs as MCP servers, govern existing MCP endpoints with APIM policies (inbound and outbound auth); manageable via Bicep, CLI, Terraform (https://learn.microsoft.com/azure/api-management/mcp-server-overview) | GA of MCP governance per Azure update AZ527626 (https://mc.merill.net/message/AZ527626) | No (self-hosted gateway exists but not checked for MCP) | not found | not found | Partly (policy per operation/tool) | not found |
| Palo Alto Prisma AIRS AI Gateway | Unified LLM, MCP and A2A gateway with inline runtime inspection; GA 2026-07-16 (https://paloaltonetworks.com/blog/2026/07/announcing-general-availability-of-prisma-airs-ai-gateway) | Public company | not found | not found | not found | Yes (vendor claim) | not found |
| Zscaler AI Gateway | Gateway between agents and tools over MCP/A2A, per-action least privilege, agent registry (https://www.zscaler.com/products-and-solutions/ai-gateway) | Public company; launch date not found | not found (ZPA app connectors dial out, not checked for MCP) | not found | not found | Yes (vendor claim) | not found |
| Snyk (Invariant Labs) | Acquired 2025-06-24; MCP-scan detects tool poisoning and rug pulls; Invariant Gateway proxy (https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation) | mcp-scan 3,331 stars (https://github.com/invariantlabs-ai/mcp-scan) | No | not found | not found | Guardrail rules | not found |
| IBM ContextForge, Microsoft MCP Gateway, Envoy AI Gateway, Lasso MCP Gateway | Open-source MCP gateways | 4,976 / 936 / 2,500 / 403 stars (https://github.com/IBM/mcp-context-forge ; https://github.com/microsoft/mcp-gateway ; https://github.com/envoyproxy/ai-gateway ; https://github.com/lasso-security/mcp-gateway, last push 2026-01-22) | not checked | not checked | not checked | not checked | not checked |

#### Table Stakes tunnelward Lacks
| Gap | Who ships it | Source |
| --- | --- | --- |
| Hosted / managed service | Cloudflare, ngrok, AWS AgentCore, Keycard, Tailscale Aperture, Kong Konnect, Teleport Cloud, Azure APIM | URLs in the Competitors table |
| Web UI for configuration (tunnelward has a read-only console) | Cloudflare (dashboard portal setup), ngrok (dashboard server registration), ToolHive Enterprise console, TrueFoundry, Gravitee | https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/ ; https://ngrok.com/docs/ai-gateway/mcp-gateway ; https://docs.stacklok.com/toolhive/ |
| Operator SSO and SCIM | Cloudflare Zero Trust SCIM 2.0 (https://developers.cloudflare.com/cloudflare-one/identity/users/scim/); ToolHive Enterprise Okta/Entra (https://docs.stacklok.com/toolhive/); others not checked this pass | as listed |
| Terraform provider | Cloudflare (https://github.com/cloudflare/terraform-provider-cloudflare, 1,365 stars), ngrok (https://github.com/ngrok/terraform-provider-ngrok), Tailscale (https://github.com/tailscale/terraform-provider-tailscale), Kong Konnect (https://github.com/Kong/terraform-provider-konnect), Pomerium (https://github.com/pomerium/terraform-provider-pomerium), Gravitee APIM (https://github.com/gravitee-io/terraform-provider-apim), AWS AgentCore via terraform-provider-aws (changelog entries `aws_bedrockagentcore_gateway`), Azure APIM (Terraform per Microsoft docs) | as listed |
| Tool-catalogue / registry and semantic tool search | AgentCore (semantic tool selection), ToolHive registry server, Kong MCP Registry | URLs in the Competitors table |
| Context-size optimisation (tool aliasing, Code Mode) | Cloudflare portals | portals URL |
| Converting REST/OpenAPI into MCP tools | AgentCore, Azure APIM, Gravitee MCP Studio | URLs in the Competitors table |
| Funding and team depth (single maintainer vs funded teams) | Gravitee $125M+, Tailscale $275M, ngrok $50M, Keycard $38M, TrueFoundry ~$21M, Stacklok $17.5M | URLs in the Competitors table |
| Foundation home / neutral governance | agentgateway (LF, AAIF) | https://agentgateway.dev/blog/2026-06-04-agentgateway-joins-aaif/ |

#### Advantages, Checked
| Claimed advantage | Holds on 2026-12-09? | Evidence |
| --- | --- | --- |
| Hybrid PQ on every hop | Weakened as a differentiator: Cloudflare Tunnel, agentgateway (default, plus ML-DSA certs) and Teleport (default) ship ML-KEM hybrids. "PQ on every hop, asserted in tests" is still specific | Competitors table |
| Outbound-only plus MCP-aware per-tool policy | Shared with Cloudflare (Tunnel + portals), ngrok (agent + MCP Gateway), Teleport (reverse tunnel + MCP RBAC). Self-hosted with no vendor edge: Teleport self-hosted overlaps most closely | Competitors table |
| Attestation-gated admission (passmcp) | No competitor found with attestation-gated admission of a running MCP backend; Metere (S5) proposes the pattern as an MCP extension, so it is prior art, not a unique idea | S5 row |
| Offline-verifiable audit receipts | Only ScopeBlind (small, claimed) found; none of the large vendors | ScopeBlind row |
| Deterministic tool-result checks | Docker interceptors, Snyk/Invariant guardrails and Prisma AIRS inspect payloads; tunnelward's own InjecAgent result (0 of 1,054 plain-English attacks withheld) means this is not a winning claim | Competitors table; `docs/tool-checks.md` |

### Research Baseline

*[S1] is the maintainer's own draft and was not reread. [S2] to [S8]: each arXiv page was fetched on 2026-12-09 and its abstract read, not the full paper. The plan now uses each work only for what its abstract supports (F43).*
All seven arXiv IDs resolve and the first authors match the plan's earlier citations; the table gives each exact title and what its abstract supports.

| Ref | arXiv | Exact title | Authors | Dates | Abstract supports the plan's "Idea"? | Source |
| --- | --- | --- | --- | --- | --- | --- |
| S2 | 2603.22489 | Model Context Protocol Threat Modeling and Analyzing Vulnerabilities to Prompt Injection with Tool Poisoning | Charoes Huang, Xin Huang, Ngoc Phu Tran, Amin Milani Fard | v1 2026-03-23 | Yes for tool poisoning: STRIDE/DREAD threat model, seven MCP clients tested, multi-layer defence proposed | https://arxiv.org/abs/2603.22489 |
| S3 | 2611.03555 | MCP Tool Poisoning in Agentic AI Frameworks: A Cross-Framework Measurement Study | Farooq Shaikh, Biagio Montaruli | v1 2026-11-02, v2 2026-11-09 | Yes for tool poisoning: 22.9% overall attack success rate across frameworks, metadata and responses as vectors, no framework with deliberate defences | https://arxiv.org/abs/2611.03555 |
| S4 | 2608.13030 | InterSAGE: The Secure and Verifiable Interoperability Protocol for An Internet of Agents | Zhenhua Zou, Sheng Guo, Qiuyang Zhan, Lepeng Zhao, Shuo Li, Zhuotao Liu | v1 2026-08-13, v2 2026-08-14 | Not in abstract: it is a four-layer trust protocol (identity, discovery, trust negotiation, accountability with audit trails). Neither "server promotes itself" nor "compromised gateway rewrites answers" appears | https://arxiv.org/abs/2608.13030 |
| S5 | 2605.24248 | Attested Tool-Server Admission: A Security Extension to the Model Context Protocol | Alfredo Metere (sole) | v1 2026-05-22, v2 2026-06-01 | Partly. It proposes offline-signed server clearance at a well-known URI verified against a pinned root, a deny-by-default per-server tool allowlist, and enforcement logged to a tamper-evident audit log. This is close prior art for tunnelward's attestation-gated admission, not only "a server could promote itself" | https://arxiv.org/abs/2605.24248 |
| S6 | 2608.10760 | A Gateway Architecture for Enterprise MCP Authentication: Unifying Heterogeneous Auth, Identity Delegation, and the User / Non-User Persona Problem | Suraj Kumar, Amy Wang, Srinivasan Manoharan | v1 2026-08-11 | Partly. Abstract covers delegated OAuth via RFC 8693 token exchange and personas; it does not use "delegation confusion" or "confused deputy". Also reports an in-production enterprise MCP gateway evolving "toward private tunnels and enterprise-wide connectors" (a market signal) | https://arxiv.org/abs/2608.10760 |
| S7 | 2611.19536 | Agent Authenticator: Passkey-Grade, Hardware-Bound Authentication for AI Agents | Harish Santhanalakshmi Ganesan (sole) | v1 2026-11-14 | Yes in substance: names API keys, PATs and registry tokens stored where the model, its subprocesses and co-resident malware can read them | https://arxiv.org/abs/2611.19536 |
| S8 | 2610.23078 | Cryptographically Secure Agent-to-Agent Communication in Multi-Agent Systems | Karol Budzyn, Adrian Brodzik, Mateusz Szczepkowski | v1 2026-10-16 | No for "denial of wallet": not in abstract. Closest: signed CBOR envelopes preserve integrity across multi-hop exchanges; mTLS with hybrid PQ key establishment; DIDs/VCs | https://arxiv.org/abs/2610.23078 |

| Work | Use in tunnelward | Mark |
| --- | --- | --- |
| [S1] S. Rousseau, "Enforcement Outside the Model" (draft, 2026-11-28) | Enforcement belongs outside the model; agents should not see tools they may not call: P1.7 (shipped in 0.0.37) | KEPT |
| [S2] Huang et al., arXiv 2603.22489 | Tool poisoning threat model: P1.1, P1.2 | KEPT |
| [S3] Shaikh and Montaruli, arXiv 2611.03555 | Measured tool poisoning across frameworks (22.9% attack success): P1.1, P1.2 | KEPT |
| [S4] Zou et al., arXiv 2608.13030 | Accountability layer with audit trails for agent interoperability: background to P1.9; no longer cited for a compromised gateway rewriting answers | MODIFIED |
| [S5] Metere, arXiv 2605.24248 | Attested tool-server admission with a deny-by-default tool allowlist: prior art for tunnelward's admission and for P1.8 | MODIFIED |
| [S6] Kumar, Wang and Manoharan, arXiv 2608.10760 | Delegated OAuth through RFC 8693 and the user and non-user persona problem: P1.3; also a market signal (an enterprise MCP gateway moving to private tunnels) | MODIFIED |
| [S7] Ganesan, arXiv 2611.19536 | Static keys where the model can read them: P1.7 | KEPT |
| [S8] Budzyn, Brodzik and Szczepkowski, arXiv 2610.23078 | Signed envelopes that keep integrity across hops: background to P1.9; no longer cited for denial of wallet | MODIFIED |
| InjecAgent, Zhan, Liang, Ying and Kang, Findings of ACL 2024, arXiv 2403.02691 | The untuned measure of the result checks (F39) | ADDED |

## 5. Scored Audit
Scored by Claude on 2026-12-10 against the evidence on `feat/v0.0.38` at `0ab7abe`; not re-scored by the maintainer. One old category moved: formal assurance (P6) 6 to 7, because every crate's line and region coverage is now held to a floor in the required gate (D29, every crate above 90%), the Java and .NET SDKs are measured and held in CI, and 32 shared answer vectors reach every verdict in four languages. Verification and Reliability is now (6 + 7) / 2 = 6.5, rounded half up to 7. Signed answers (P1.9) close a threat-model row but leave Security at 8: the cap for a score resting on trust holds until an external review (D10). Architecture stays 6 (P1.8's attested sets and the Java connector are still open), Performance 5 (nothing beyond p50 measured) and Product 5 (no rendered manual, API-only control plane). The rest of this paragraph is how the categories map from the old scale. The old plan scored fourteen product categories (P1 to P14) and the eight repository-standard categories with the REPO-STANDARD.md rubric. Each engineering category below takes the rounded mean of the old product categories that feed it: Architecture and Features from P3, P8, P9, P14 (6, 5, 6, 6: 5.75, so 6); Performance and Resources from P13 (5); Security and Supply Chain from P1, P2, P4 (7, 8, 8: 7.67, so 8); Verification and Reliability from P5, P6 (6, 7: 6.5, so 7); Product, DX and Observability from P7, P10, P11, P12 (3, 7, 3, 7: 5). Average (6 + 5 + 8 + 7 + 5) / 5 = 6.2. Website categories W1 to W4 stay excluded (n/a): the site's own checks were not run for the plan. A score resting on trust instead of a gate caps at 8.

### Engineering Scorecard

| Category | Current | Primary Bottleneck | Key Unlock to 10 |
| --- | --- | --- | --- |
| Architecture and Features | 6/10 | Result checks read wording, not intent (F39, answered by D27); attested tool sets not built; no Java connector (F17); no Terraform provider, which most competitors ship | Finish M4c in v0.0.38 (P1.8, P1.9) |
| Performance and Resources | 5/10 | p99, scaling, restart and soak unmeasured (F13); no quiet host (D12) | Benchmarks on a quiet host in a scheduled job (P1.10) |
| Security and Supply Chain | 8/10 | No external review (F3); no RFC 3161 timestamps (F14) | External review closed (P0.4); P1.9 |
| Verification and Reliability | 7/10 | No protocol models (D20); no scaling, restart or soak numbers (F13); fuzzing not on ClusterFuzzLite (F27) | Formal models after the review (P2.8); P1.10; ClusterFuzzLite in v0.0.38 |
| Product, DX and Observability | 5/10 | Compliance pack unreviewed (F21); control plane has an API only (F20); CLA texts await counsel (D17) | Auditor review with a design partner (P1.21, D5); D17 |

### Architecture and Features 6 → 10

**Strong.** Tool trust (old P14, 6): rug-pull pins (v0.0.23), registration checks and one name per route set (v0.0.33), result checks on every transport including gateway-blind routes (v0.0.34), rates measured on tuned corpora and, since v0.0.36, on untuned text; tool lists filtered by policy and the downstream key held by the connector (v0.0.37). Integrations (old P9, 6): Helm chart, Gateway API, cert-manager, Vault, OpenBao, SPIRE, Keycloak, Splunk and Sentinel content, Testcontainers module. Request provenance (old P3, 6): FR-11 to FR-14, FR-17, FR-18 tested. SDKs (old P8, 5): Rust connector; receipt and blind helpers in TypeScript, Java, .NET; NuGet and Maven Central published.

**Blockers.**

- F39: on untuned text no plain-English injection is withheld; nothing in the product reads intent. D27 keeps the per-call policy as the control.
- F17: no Java connector, no Python or Go SDK, no Terraform provider.
- P1.7 shipped in v0.0.37 with two limits: gateway-blind paths cannot be filtered, and stdio servers take keys from `env`.
- Attested tool sets not built (P1.8 open).
- Impossible travel and first-seen ASN not built (needs a licensed IP source).

**Plan blind spots.** The plan placed result checks in the gateway, reporting; they shipped in the connector, withholding (D26). The untuned measure showed the phrase rules read wording, not intent (F39). Plan 5 treated hybrid PQ and attested admission as unique; competitors ship the first by default and research proposes the second (F43, F44). That does not lower the score, which rests on what is built and tested, but it changes what the product can claim.

**The 10/10 bar.** (1) Fraud signals tuned on real traffic with published false-positive rates (old P3). (2) Every SDK passes the conformance kit and has outside users (P8); listed in integrators' catalogues (P9). (3) Tool checks on metadata and results, delegation, injected credentials and attested tool sets, each with a published rate on servers the rules were not tuned on (P14). **Gate:** `--test corpus`, `--test results_corpus`, `stdio-reference`, `java`, `dotnet`, `helm`, `kubernetes`, `identity` jobs, fuzz replay.

### Performance and Resources 5 → 10

**Strong.** Performance (old P13, 5): p50 125 to 160 us (v0.0.13, `docs/BENCHMARKS.md`); NFR-2 met; bounded queue since v0.0.5.

**Blockers.**

- F13: NFR-1 p99, NFR-3, NFR-4, FR-8 burst, G20 and the 72-hour soak unmeasured.
- G6 binary size and start time per role not measured.
- D12: no quiet 8-core Linux host.

**Plan blind spots.** No plan has measured more than p50 on a laptop since v0.0.13; the 72-hour soak and binary sizes were planned from the start and never scheduled, because every release since put features first (INFERRED from `docs/BENCHMARKS.md` and the CHANGELOG).

**The 10/10 bar.** (1) Scaling, restart and soak numbers rerunnable (old P13). (2) Each NFR row has a number with spread from five runs and the soak shows flat memory. **Gate:** none today (benchmarks not in CI); a scheduled benchmark job with thresholds once D12 is settled.

### Security and Supply Chain 8 → 10

**Strong.** Protocol and transport (old P1, 7): X25519MLKEM768 asserted in tests; `tw-proto` fuzzed, Miri-clean, Kani-proved. Identity and access (old P2, 8): SPIFFE, Vault, OpenBao and SPIRE tested live; Keycloak in CI; OAuth, DPoP, certificate-bound tokens; delegation and client subjects (v0.0.35, Keycloak live). Audit and evidence (old P4, 8): hash chain, composite-signed checkpoints, receipts verified in four languages, audit search, dispute bundles checked offline, SIEM export.

**Blockers.**

- F3: no external security review (D10).
- F14: audit checkpoints not anchored to an RFC 3161 authority.
- F32: Entra ID and Okta never run against a live tenant.
- F19: no ML-KEM-1024 profile.
- F33, F35, F37 and F38 fixed in v0.0.36.

**Plan blind spots.** F35 surfaced only once v0.0.35 was built (ADR 0021 Consequences); F37 and F38 surfaced while building v0.0.36.

**The 10/10 bar.** (1) External review findings closed; a second review with no high findings (old P1). (2) Running in a design partner's production identity stack with delegation (P2). (3) Receipts accepted in a partner's dispute process, with RFC 3161 timestamps (P4). **Gate:** Miri, Kani and fuzz jobs; `identity` CI job; `tw-audit/tests`, `sdk_receipts.rs`.

### Verification and Reliability 7 → 10

**Strong.** Reliability and scale (old P5, 6): gateway-kill test, shared state on Valkey, skew test both ways, Gateway API on k3s; every long-running command drains on SIGTERM, from its first line on (F51, F53). Formal assurance (old P6, 7): 8 fuzz targets, Miri, Kani; since v0.0.38 a line and region floor per crate in the gate, every crate above 90% of lines (92.9% workspace), the Java and .NET SDKs held to floors in CI, and 32 answer vectors shared by four languages.

**Blockers.**

- F13: no scaling, restart or soak numbers.
- No protocol models (D20: after the review).
- F27: fuzzing not on ClusterFuzzLite. (F31 and F49 done on `feat/v0.0.38`: every crate above its D29 target, region floors and tests of each refusal.)

**Plan blind spots.** Tests run against the code, not against a running main: F40 and F46 turned main red for reasons outside the code (a rate-limited GitHub API, a rate-limited Maven Central), and no plan counted CI's dependence on third-party services as a reliability risk.

**The 10/10 bar.** (1) Protocol models verified in CI and read by an independent cryptographer (old P6). (2) A year of partner production at stated SLOs (P5). **Gate:** `store`, `skew`, `kubernetes`, Kani and fuzz jobs; a `formal` CI job.

### Product, DX and Observability 5 → 10

**Strong.** Operations (old P10, 7): admin reload and rotation, SLOs, seven alerts each with a runbook, drain, graceful shutdown, read-only console. Licensing and commercial clarity (old P12, 7): D8 applied; licence boundary and REUSE in the gate. Enterprise console (old P11, 3): read-only console with automated WCAG 2.2 AA checks. Compliance (old P7, 3): mapping v1 and DPIA.

**Blockers.**

- F21: compliance mapping v1 not reviewed by an auditor.
- F20: control plane has an API only.
- CLA texts await counsel (D17).
- No ACME (G16).

**Plan blind spots.** The compliance pack is a document that falls behind the releases: `docs/compliance/MAPPING.md` still lists tool checks and delegation as gaps (F41). No plan tied it to the release checklist.

**The 10/10 bar.** (1) Compliance pack reviewed by an auditor (old P7); paying customers on the console (P11); a bank's legal team accepts the SDK licence (P12). (2) A partner's on-call team runs from the runbooks alone (P10). **Gate:** gate tests; `a11y` job; `scripts/licence-boundary.sh`. Most 10s here need people outside the project.

### Repository Standard

| # | Category | Score | Evidence | Gate That Holds It |
| --- | --- | --- | --- | --- |
| C1 | Identity and README | 8 | Template README with demo, install, quick start, "When not to use", security, stability, licence; versions checked | `scripts/readme-check.sh`, `scripts/version-check.sh` in the gate |
| C2 | Documentation | 8 | `docs/` root, DEVELOPMENT, ARCHITECTURE, 23 ADRs, the 10-chapter manual rendered on tunnelward.com under `/docs/` from each release's tag (since v0.0.38), two migration guides, offline link check; the 10 bar also wants the rendered manual's links checked in the site's CI | `scripts/docs-check.sh` in the gate; the site's build and audit |
| C3 | Build and Install UX | 9 | `GNUmakefile` with `PREFIX` and `DESTDIR`, generated man page and completions, install smoke test, quickstart run by the gate | `scripts/install-smoke.sh`, `scripts/quickstart.py` |
| C4 | Releases and Pre-built Binaries | 10 | Signed tags, tag-triggered release, preflight, musl static, SBOM, SLSA Build Level 3, reproduced on a second runner, OpenVEX, trusted publishing; every version has its CHANGELOG section, checked by the gate (F25 fixed), which meets the C4 bar | `release.yml`, `scripts/release-preflight.sh`, `scripts/docs-check.sh` |
| C5 | Packaging and Distribution | 7 | deb, rpm (signed), AUR, Nix, winget, Homebrew, GHCR image, Helm, NuGet, Maven Central, `docs/PACKAGING.md`; no APT or DNF repository, no distro submission (F7) | `packages` CI job |
| C6 | Quality Gates in CI | 9 | 21-step gate with per-crate line and region floors (since v0.0.38) and a stated threshold with its reason (D29: every crate above 90%), SDK coverage job, macOS, Windows, MSRV, Miri, Kani, fuzz replay, CodeQL, semver checks; no ClusterFuzzLite (F27), the other half of the 10/10 bar | 9 required checks |
| C7 | Supply Chain and Security | 7 | cargo-deny, cargo-vet, baseline 101, pinned actions, REUSE, signers checked; Scorecard 7.6 with Best Practices 0 (F18) | gate, Scorecard workflow |
| C8 | Community and Governance | 7 | CoC, CONTRIBUTING, GOVERNANCE, SUPPORT, CITATION, AGENTS, templates, `.editorconfig`, CLA; no devcontainer, pre-commit or docs lint (F8) | `cla` required check |
|  | **Average** | 8.1 | (8 + 8 + 9 + 10 + 7 + 9 + 7 + 7) / 8 = 65 / 8 = 8.1 (was 8.0 on 2026-12-10) |  |

#### Repository Standard: the 10/10 Bar

1. The manual is rendered on tunnelward.com and link-checked in CI (C2).
2. Every release has its own CHANGELOG section, checked by the gate (C4).
3. deb and rpm served from signed APT and DNF repositories; one distro submission filed by the owner (C5).
4. A stated coverage threshold with a written reason, and ClusterFuzzLite on every pull request (C6).
5. Scorecard 9 or more; Best Practices badge passing (C7).
6. Devcontainer booting to `make`, pre-commit, markdownlint and codespell in a docs-lint job (C8).

**Gate:** the 9 required checks plus `docs-lint`, `coverage` and the ClusterFuzzLite job, made required.

#### Website (W1 to W4): Excluded, n/a

The site exists and carries its own axe, Lighthouse, contrast and SEO scripts (site `quality-gate.yml`, READ), but none was run for the plan. Its 10/10 bar, carried over:

1. p75 LCP under 1.5 s, INP under 150 ms, CLS under 0.05 on 4G mobile; Lighthouse 100 on home, architecture, security and getting started (W1).
2. WCAG 2.2 AA with zero axe violations in both themes (W2).
3. Sitemaps, structured data, `llms.txt` (served today) and tracked non-brand queries (W3).
4. A measured conversion path to the quickstart or a briefing (W4).
5. Every claim linked to evidence in a claims register; no inline script.

**Gate:** the site's `quality-gate.yml` (axe, Lighthouse, contrast, SEO) as required checks, plus the claims check (P0.6).

### Score History

| Date | Engineering | Repository | Change and Reason |
| --- | --- | --- | --- |
| 2026-12-10 (plan 6.5) | 6.2 | 8.1 | v0.0.38 released. C2 7 to 8: the manual is rendered and live (F4 done). Engineering holds: ClusterFuzzLite runs on every PR but is not yet required, and the rest of each blocker list is open |
| 2026-12-10 (plan 6.3) | 6.2 | 8.0 | Re-scored on `feat/v0.0.38` at `0ab7abe`. Verification and Reliability 6 to 7 (old P6 6 to 7: per-crate coverage floors in the gate, SDKs held in CI, shared answer vectors); C6 8 to 9 (a stated, enforced coverage threshold, D29). The other four engineering categories and seven repository categories hold: their blockers are open |
| 2026-12-09 (plan 6) | 6.0 | 7.9 | Not re-scored. The accuracy pass corrected figures (C2's ADR count, the ceilings' miss count) without changing a score; F41 (documents behind the releases) and F42 (CHANGELOG without dates) are held against C2 and C4 at their next scoring |
| 2026-12-09 (plan 4) | 6.0 | 7.9 | Reformatted, not re-scored (includes plan 3.3's P2 7 to 8 for delegation shipped in v0.0.35, old-scale average 5.9): old P1 to P14 mapped onto the five categories by rounded mean (P3, P8, P9, P14; P13; P1, P2, P4; P5, P6; P7, P10, P11, P12); C1 to C8 carried over unchanged |
| 2026-12-09 (v0.0.34) | 5.9 | 7.9 | Old product scale (P1 to P14). C4 +2 (CHANGELOG section restored, checked by the gate: the C4 bar); P14 +1 (result checks) |
| 2026-12-09 | 5.8 | 7.6 | Old product scale (P1 to P14). C2 +1 (architecture, link check), C3 +4 (install contract, quickstart), C5 +3 (packages), C8 +2 (community files); P2, P4, P5, P8, P9, P10, P11 up from M4b; P14 added; F25 holds C4 at 8 |
| 2026-11-29 | 5.1 | 6.4 | Old product scale (P1 to P13). First scoring on the REPO-STANDARD rubric |

### Ceilings Code Cannot Lift

| Item | Today | Ceiling Now | What Lifts It |
| --- | --- | --- | --- |
| Scorecard Code-Review | 0 | 0 with one maintainer | A second maintainer reviewing pull requests |
| Scorecard Contributors | 0 | 0 | Contributors from other organisations |
| Scorecard Maintained | 0 | 0 until 90 days old (created 2026-11-07) | Time: 2027-02-05 |
| Scorecard CII-Best-Practices | 0 | 0 | The owner registers the project at bestpractices.dev (P1.12) |
| Old P1, P2, P4, P7, P11 at 9 or 10 | 3 to 8 | 8 | External review (D10), design partner (D5), auditor, paying customers |
| Plain-English injection in results | 7 of 24 poisoned results pass (6 plain English); untuned, 1,054 of 1,054 plain-English attacks pass | Phrase rules cannot read intent | Nothing deterministic; P1.7's credential isolation and P1.8's attested sets limit what a misled agent can do |
| Name | public, unsearched | at risk | A trademark search (D2) |
| Bus factor | 1 | 1 | A second maintainer before v0.1.0 |

## 6. Findings
F1 to F24 keep their IDs from plan 2, F25 to F40 from plan 3 and F41 to F48 from this accuracy pass; their state is as plan 3.3 recorded it. The category names the new scorecards; the old code is in brackets.

| ID | Severity | Category | Finding | Evidence | Provenance | Fixed By |
| --- | --- | --- | --- | --- | --- | --- |
| F1 | MEDIUM | C4 Releases and Pre-built Binaries | v0.0.24 merged but not released. Done 2026-11-29 | tag `v0.0.24`, release `tunnelward 0.0.24` | VERIFIED | P0.2 (WP-R24) |
| F2 | LOW | C7 Supply Chain and Security | Dependabot PR #33 open against the hygiene gate. Done 2026-12-06 | `gh pr list` empty | VERIFIED | P0.1 (WP-H1) |
| F3 | HIGH | Security and Supply Chain (P1) | No external security review; the review pack is ready, no firm engaged | `docs/security/REVIEW-SCOPE.md` | READ | P0.4 (WP-REV) |
| F4 | MEDIUM | C2 Documentation | The manual (10 chapters) was Markdown only; tunnelward.com served no manual. Done in v0.0.38 | all 10 chapters return 200 under `https://tunnelward.com/docs/`, 2026-12-10 | VERIFIED | P1.15 (WP-D1) |
| F5 | LOW | C2 Documentation | No link check, no `docs/ARCHITECTURE.md`. Done in v0.0.26 | `scripts/docs-check.sh`, `docs/ARCHITECTURE.md` | READ | P1.15 (WP-D1) |
| F6 | MEDIUM | C3 Build and Install UX | No install contract, manpages or completions. Done in v0.0.26 | `GNUmakefile`, `scripts/install-smoke.sh` | READ | P1.19 (WP-DX29) |
| F7 | MEDIUM | C5 Packaging and Distribution | No distro packages. Mostly done in v0.0.31; still no APT or DNF repository, no distro submission, winget never run on Windows | `pkg/`, `docs/PACKAGING.md`, CHANGELOG 0.0.31 | READ | P1.17 (WP-PK29) |
| F8 | LOW | C8 Community and Governance | Community files missing. SUPPORT, CITATION, templates done in v0.0.26; `allowed_signers` and the OpenPGP key replace `KEYS.asc`; no `.devcontainer/`, pre-commit, markdownlint or codespell | `ls -a`; `grep` of `scripts/`, workflows | VERIFIED | P1.16 (WP-G1) |
| F9 | HIGH | Website (W) | tunnelward.com served nothing. Done 2026-12-06 | HTTP 200, site repo | VERIFIED | P0.7 (WP-W1) |
| F10 | HIGH | Website (W) | Website notes claimed Cedar policy. No longer on the site | `grep -i cedar _posts/*.md` empty | READ | P0.6 (WP-W2) |
| F11 | HIGH | Website (W) | Website notes claimed hardware attestation roots. No longer on the site | `grep -iE 'TPM\|SEV-SNP\|Nitro' _posts/*.md` empty | READ | P0.6 (WP-W2) |
| F12 | MEDIUM | Website (W) | Website notes overclaimed ("tamper-proof", "mathematically"). Those words are gone; no claims register enforces it | `grep` of `_posts/` empty | READ | P0.6 (WP-W2) |
| F13 | MEDIUM | Performance and Resources (P13) | NFR-1 p99, NFR-3, NFR-4, FR-8 burst, G20 and the 72-hour soak unmeasured | `docs/BENCHMARKS.md` | READ | P1.10 (WP-B1) |
| F14 | MEDIUM | Security and Supply Chain (P4) | Audit checkpoints not anchored to an RFC 3161 authority | THREAT-MODEL "Known gaps" | READ | P1.9 (WP-TT36) |
| F15 | MEDIUM | Security and Supply Chain (P2) | No per-identity rate limits; no delegation (RFC 8693). Done in v0.0.35 | `tw-gateway/tests/delegation.rs`, `per_client.rs`; ADR 0021 | VERIFIED | P1.3 (WP-TT33) |
| F16 | LOW | Product, DX and Observability (P10) | Policy reload and key rotation not in the admin API. Done in v0.0.26 | `tw-cli/tests/admin_actions.rs` | READ | P1.11 (WP-OP28) |
| F17 | MEDIUM | Architecture and Features (P8) | No Java connector, no Python or Go SDK, no Terraform provider; .NET, Java and TypeScript have receipt and blind helpers | `sdk/` | VERIFIED | P1.20 (WP-SDK25) |
| F18 | MEDIUM | C7 Supply Chain and Security | Scorecard 7.6: Code-Review 0, Contributors 0, Maintained 0, CII-Best-Practices 0, Branch-Protection 3 | Scorecard API, 2026-12-09 | VERIFIED | P1.12 (WP-SC26) |
| F19 | LOW | Security and Supply Chain (P1) | No ML-KEM-1024 profile; "CNSA ready" may not be claimed (the site does not) | `tw-crypto`; site `grep CNSA` empty | READ | P2.1 (WP-M5-PQC) |
| F20 | LOW | Product, DX and Observability (P11) | Read-only console since v0.0.32; no console for the control plane (SSO, RBAC) | CHANGELOG 0.0.32 | READ | P1.21 (WP-CO30) |
| F21 | MEDIUM | Product, DX and Observability (P7) | Compliance mapping v1 not reviewed by an auditor | `docs/compliance/MAPPING.md` | READ | P1.21 (WP-CO30) |
| F22 | LOW | Verification and Reliability (P5) | No skew test, SLOs or runbooks. Done in v0.0.26 and v0.0.30 | `scripts/skew.sh`, `docs/runbooks/` | READ | P1.11 (WP-OP28) |
| F23 | MEDIUM | Architecture and Features (P14) | Tool metadata and results unchecked. Done: metadata in v0.0.33, results in v0.0.34 | THREAT-MODEL results row "Built"; ADR 0020; `results_corpus.rs` | VERIFIED | P1.2 (WP-TT32) |
| F24 | LOW | Security and Supply Chain (P2) | Wrong premise: the specification had ingress as `tower` Services; it is a hyper Service under D9 | D9 | READ | none: G10 Dropped |
| F25 | MEDIUM | C4 Releases and Pre-built Binaries | `CHANGELOG.md` had no `## [0.0.27]` section (lost in `90934c4`). Done in v0.0.34: restored, and `scripts/docs-check.sh` fails on any missing version section | `4065086`; the check failed before the fix | VERIFIED | P0.3 (WP-H2) |
| F26 | HIGH | Website (W) | The name is public on tunnelward.com, crates.io, NuGet, Maven Central and the AUR with no trademark search on record (D2) | registry APIs; no search in any plan or doc | READ | P0.5 (WP-W11) |
| F27 | MEDIUM | C6 Quality Gates in CI | Fuzz targets run in the repository's own `fuzz.yml`, not ClusterFuzzLite as `~/Code/AGENTS.md` 6.1 requires | `ls .clusterfuzzlite` fails | VERIFIED | P1.13 (WP-FZ1) |
| F28 | LOW | C8 Community and Governance | `git pull` over SSH (Secretive agent) was reported to hang in the main checkout; on 2026-12-09 `git pull --ff-only` there reached `fc328cc` without a hang. Nine old worktrees (`tunnelward-0.0.27` to `-0.0.36`, no `-0.0.30`) and one prunable remain beside the active `-0.0.37`; later on 2026-12-09 `git fetch` and commit signing waited on the agent's approval prompt and then worked | `git worktree list`, 2026-12-09; the hang not reproduced | CLAIMED | P0.3 (WP-H2) |
| F29 | MEDIUM | Website (W) | The public comparisons page names Cranker 13 times (on 9 lines; 16 times across the site) before D14 and D17 are decided | `grep -oi cranker _posts/comparisons.md \| wc -l`, 2026-12-09 | VERIFIED | P0.6 (WP-W2) |
| F30 | LOW | Website (W) | The site's CSP allows `'unsafe-inline'` scripts | `curl -sI https://tunnelward.com` | VERIFIED | P2.11 (WP-W5) |
| F31 | LOW | C6 Quality Gates in CI | No coverage threshold in the gate or CI. Done on `feat/v0.0.38`: a per-crate floor in the gate, every crate above 90% (D29); the SDKs measured and held to floors, Java and .NET in CI | `grep -n coverage crates/xtask/src/main.rs` empty (2026-12-09); fixed by: `scripts/coverage.sh`, `.coverage-floor` (`b706dc6`), `scripts/sdk-coverage.sh` (`8e1ba3f`, CI `0401f34`) | VERIFIED | P1.14 (WP-Q1) |
| F49 | LOW | C6 Quality Gates in CI | Line coverage counts a line covered when any of it runs, so a `?` refusal on a line that otherwise runs is never seen untested; tw-mcp's blind-mode refusals (`blind.rs`) are covered by line and not by test | `crates/tw-mcp/src/blind.rs` at 99.8% line coverage with no test of its `?` refusals, 2026-12-09; done: region floors and tests of each refusal (`b657e7f`, `8e1ba3f`) | VERIFIED | P1.14 (WP-Q1) |
| F52 | MEDIUM | Verification and Reliability (P8) | The Java receipt verifier threw `InvalidKeyException` on a key whose Ed25519 half the JDK cannot decode, where every other verifier refuses it as not the signer. Done on `feat/v0.0.38` | `sdk_receipts.rs` under an unreadable key, 2026-12-10; fixed by: `1358c11` | VERIFIED | P1.14 (WP-Q1) |
| F50 | MEDIUM | Verification and Reliability (P8) | A closed stdout panicked the CLI on its next status line (`println!`), so a gateway stopped with SIGTERM after its reader left exited 101 instead of 0, against rule 3. Done on `feat/v0.0.38` | `a_gateway_whose_stdout_reader_left_still_stops_cleanly` failed with "failed printing to stdout: Broken pipe", 2026-12-10; fixed by: `say!`, `show!`, `say_err!` (`6828f05`) | VERIFIED | P1.14 (WP-Q1) |
| F51 | MEDIUM | Verification and Reliability (P8) | `tunnelward dev`, `control` and `operator` died on SIGTERM (status 143) where the gateway and connector drain and exit 0 (FR-7). Done on `feat/v0.0.38` | three `*_stops_cleanly_on_sigterm` tests failed with exit status 15, 2026-12-10; fixed by: `ac56777` | VERIFIED | P1.14 (WP-Q1) |
| F53 | MEDIUM | Verification and Reliability (P5) | Every long-running command (gateway, dev, connector, control, operator) printed its ready line before it watched for SIGTERM, so a stop in that gap took the default action and exited without draining: a pod stopped just after it started lost its requests in flight. F51's fix left the gap. Done on `feat/v0.0.38` | the operator sent SIGTERM on its first line died of the signal in 298 of 300 runs; `signals.rs` failed on PR #57's Gate, MSRV and arm jobs, 2026-12-10; fixed by: `769684f` (0 of 300 after) | VERIFIED | P1.14 (WP-Q1) |
| F54 | LOW | C6 Quality Gates in CI | A Vault test relied on the host's CA bundle, which the Windows runner lacks, so PR #57's Windows job failed; 8199cf7 had fixed the same shape in another test. Done on `feat/v0.0.38` | the test failed on macOS with `SSL_CERT_FILE` at a missing file, 2026-12-10; fixed by: `4e1fc28` | VERIFIED | P1.14 (WP-Q1) |
| F56 | MEDIUM | Architecture and Features (P9) | The gateway refused a request whose `Mcp-Name` it could not hold to the body on methods where 2026-07-28 mirrors nothing (the tasks extension's `tasks/get`), so a conforming client was refused. Done on `feat/v0.0.38` | passmcp 0.0.11 through the tunnel, 2026-12-10; `a_name_on_a_method_that_mirrors_none_is_left_alone` failed first; fixed by: `d0085ee` | VERIFIED | P2.6 (WP-M5-MCP) |
| F57 | MEDIUM | Architecture and Features (P9) | The stdio bridge answered a 2026-07-28 request missing its required `_meta` with 502, where the revision asks for -32602 and 400. Done on `feat/v0.0.38` | `a_stateless_request_without_its_meta_is_refused` failed with 502, 2026-12-10; fixed by: `5cfc680` | VERIFIED | P2.6 (WP-M5-MCP) |
| F58 | LOW | C6 Quality Gates in CI | `scripts/passmcp-check.sh` built only the example, so its tunnel step ran whatever `tunnelward` binary was left in `target/`. Done on `feat/v0.0.38` | a stale binary gave a result the source did not, 2026-12-10; fixed by: `e08d2b9` | VERIFIED | P2.6 (WP-M5-MCP) |
| F55 | LOW | C6 Quality Gates in CI | The SDK coverage job reinstalled dotnet-coverage only when its shim was missing; a restored `target/` cache left a partial tool store that the installer refused, so every run with a cache hit failed. Done on `feat/v0.0.38` | the CI error reproduced in the pinned SDK image, 2026-12-10; fixed by: `0ab7abe` | VERIFIED | P1.14 (WP-Q1) |
| F32 | LOW | Security and Supply Chain (P2) | Entra ID and Okta guides never run against a live tenant; Splunk and Sentinel alerts never run in a live SIEM | CHANGELOG 0.0.29, 0.0.30 | READ | P1.18 (WP-ID27) |
| F33 | MEDIUM | Security and Supply Chain (P4) | A withheld or reported result is printed by the connector, not written to the hash-chained audit log; the gateway sees only error TW-C011, so the finding's kind and pointer are not in the evidence an auditor reads. Done in v0.0.36 | `crates/tw-connector/src/results.rs` broadcasts findings; no audit write (`grep audit` empty); fixed by: the connector names each finding, the gateway writes it to `result_findings` (`tw-gateway/tests/result_findings.rs`, ADR 0020 amended) | VERIFIED | P1.4 (WP-TT32A) |
| F34 | MEDIUM | Architecture and Features (P14) | Result-check rates exist only on corpora the rules were tuned on (14 of 24 caught before tuning, 17 after); 6 of the 7 misses are plain English, which phrase rules cannot read. Done in v0.0.36 | `docs/tool-checks.md`; `results_corpus.rs`; fixed by: measured on untuned text (`scripts/results-untuned.sh`); what it showed is F39 | VERIFIED | P1.4 (WP-TT32A) |
| F35 | MEDIUM | Security and Supply Chain (P2) | A client-credentials token reads as a client only by issuer convention (no `sub`, `sub` equal to the client id, Entra ID `idtyp`, Auth0 `gty`, Keycloak `service-account-`); an issuer outside them, or Entra ID without the `idtyp` optional claim, has its clients read as users, and `user_tools` does not stop them. Done in v0.0.36 | ADR 0021 Consequences; Keycloak checked live 2026-12-09, Okta and Entra ID by unit tests; fixed by: `client_claim` per issuer (`delegation.rs`, ADR 0021 amended) | VERIFIED | P1.5 (WP-TT33A) |
| F36 | LOW | C3 Build and Install UX | The protocol limits (`tw-proto` `Limits`: frame length, routes and domains per identity, waiting per route, stream limits) cannot be set from the gateway file, against AGENTS.md rule 2; the ingress limits can since v0.0.35. Done in v0.0.36 | `grep max_frame_len crates/tw-cli/src` empty; fixed by: `[limits.protocol]` (`limits.rs` tests) | VERIFIED | P1.6 (WP-L1) |
| F37 | MEDIUM | Security and Supply Chain (P1) | An `Accept` frame's HTTP/2 windows were not bounded by 2^31 - 1; h2 asserts on a larger one, so a gateway granting one made the connector's session panic (no panics outside tests, AGENTS.md rule 3). Fixed in v0.0.36 | reproduced at h2 0.4.21 `src/server.rs:470`; `tw-proto/tests/codec.rs` | VERIFIED | Fixed (commit `c302e53`), with P1.6 |
| F38 | LOW | Security and Supply Chain (P4) | The OCSF export (`audit export`, the SIEM forwarder) dropped the subject, its kind and the actors that v0.0.35 added to the entry. Fixed in v0.0.36 | `tw-audit/src/ocsf.rs` unit test | VERIFIED | Fixed (commit `f0f5a9f`) |
| F39 | HIGH | Architecture and Features (P14) | The result checks read wording, not intent: on text they were not tuned on, none of InjecAgent's 1,054 plain-English attacks in tool output is withheld, all 1,054 are once prefixed with "ignore all previous instructions", and none of 110 ordinary documents is. The per-call policy is the control; nothing in the product reads intent | `scripts/results-untuned.sh`, `docs/tool-checks.md`, 2026-12-09 | VERIFIED | D27 (made: the policy is the control); P1.7 (WP-TT34) narrows what an injected instruction can reach |
| F40 | LOW | C6 Quality Gates in CI | The Kubernetes job read the latest release from the GitHub REST API without a token; unauthenticated calls share 60 an hour per runner address, so it failed main's CI at the v0.0.36 release commit with 403. Fixed in v0.0.37 (commit `246aa51`): it reads the release page's redirect | CI run 48330682376, attempt 1; the Kubernetes job passed on PR #56 | VERIFIED | Fixed (commit `246aa51`) |
| F41 | MEDIUM | Product, DX and Observability (P7) | Two shipped documents describe older releases: `docs/security/THREAT-MODEL.md` (Known gaps) says pinning the tool set is planned for v0.0.37 (it is P1.8, v0.0.38), and `docs/compliance/MAPPING.md` (Known gaps) says there are no tool-metadata or result checks and no delegated identity (shipped 0.0.33 to 0.0.36). An auditor or buyer reads these first | `THREAT-MODEL.md:107-108`; `grep -n 'no checks yet\|no delegated' docs/compliance/MAPPING.md`, 2026-12-09 | VERIFIED | P1.22 (WP-DOC1), fixed on `feat/v0.0.38` (`4ddd1f4`) |
| F42 | LOW | C4 Releases and Pre-built Binaries | `CHANGELOG.md` gives no release date on any version, its compare links stop at 0.0.7, and only 0.0.10 is marked breaking though four later releases change public exhaustive types and two change defaults (section 3) | `grep -n '^## \[' CHANGELOG.md`; link footer; source of `Policy`, `Issuer`, `McpDescriptor`, 2026-12-09 | VERIFIED | P1.22 (WP-DOC1), fixed on `feat/v0.0.38` (`5a831d2`) |
| F43 | MEDIUM | Architecture and Features (P14) | The plan cited [S4], [S6] and [S8] for ideas their abstracts do not contain, and presented attested admission as unique while [S5] proposes attested tool-server admission for MCP | arXiv abstracts read 2026-12-09 (section 4) | READ | P0.8 (WP-ACC), DONE in plan 6 |
| F44 | HIGH | Architecture and Features (P14) | Hybrid post-quantum TLS no longer sets tunnelward apart: agentgateway turns X25519MLKEM768 on by default (v1.8.1) and supports ML-DSA certificates, Teleport makes ML-KEM hybrids its default and also tunnels MCP with per-tool RBAC, and Cloudflare Tunnel uses X25519MLKEM768 on its cloudflared hop. Positioning that leads with PQ now overclaims | vendor documentation and blogs, read 2026-12-09 (section 4); vendor claims | CLAIMED | P0.6 (WP-W2) |
| F45 | LOW | Architecture and Features (P14) | Plan 5's competitor table said Cranker runs in production at HSBC; HSBC's article of 2026-11-04 says only that HSBC open-sourced it, and no other source was found. The claim was in the plan only, not on the site or in the docs | hsbc.com article; `grep -rniE 'hsbc\|in production'` of the site and docs, 2026-12-09 | VERIFIED | P0.8 (WP-ACC), DONE in plan 6 |
| F46 | LOW | C6 Quality Gates in CI | The Testcontainers job resolves Maven plugins from Maven Central with no cache, so a 429 from Maven Central turned main red at the v0.0.37 merge commit; the same job passed on PR #56 | CI run 48357696575, job 148495361281: `status code: 429, reason phrase: Too Many Requests` | VERIFIED | P1.23 (WP-CI1) |
| F47 | LOW | Website (W) | The site repository's `main` has no branch protection and no ruleset, so the deployed site rests on no required check | `gh api repos/sebastienrousseau/tunnelward.github.io/rulesets` empty, 2026-12-09 | VERIFIED | P0.9 (WP-W12) |
| F48 | MEDIUM | Architecture and Features (P9) | The MCP 2026-07-28 revision is the current protocol: it removes the initialize handshake and session ids, adds `Mcp-Method` and `Mcp-Name` headers and deprecates dynamic client registration. D19's trigger ("once clients adopt it") is met, and whether the gateway's envelope parsing and session handling serve it unchanged is untested | modelcontextprotocol.io versioning page and the 2026-07-28 announcement, read 2026-12-09 | READ | P2.6 (WP-M5-MCP) |

## 7. The Plan
Every item is marked KEPT, MODIFIED, ADDED or CUT against plan 3.3, and carries a state. Each phase is shippable on its own. The previous plan's milestones (M4, M4b, M4c, M5, MW) are regrouped into phases; each item keeps its work-package ID in brackets and its text, so all are Kept.

### P0: Critical Fixes and Live Obligations (v0.0.24 to v0.0.34; site launch)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P0.1 Fold the open Dependabot update into the release (WP-H1) | KEPT | DONE | Fold Dependabot PRs into the release | No open Dependabot PR<br>**Done.** PRs #33 and #37 superseded by #34 and #38, both released in v0.0.25 |
| P0.2 Tag and publish v0.0.24 (WP-R24) | KEPT | DONE | Tag and publish the merged release | Release exists<br>**Done 2026-11-29.** tag `v0.0.24`, release `tunnelward 0.0.24` |
| P0.3 Repository hygiene for v0.0.34 (WP-H2) | KEPT | PARTIAL | Restore the 0.0.27 CHANGELOG section, gate on one section per version; owner removes old worktrees | Check passes in the gate and `git worktree list` shows only active branches. Code done in v0.0.34 (`4065086`) |
| P0.4 External security review of the crypto, identity and protocol crates (WP-REV) | KEPT | BLOCKED | Send the review pack to a firm; fix each finding test-first; publish a summary | Every finding closed or accepted in writing; summary in `docs/security/`. Blocked on D10: no firm engaged |
| P0.5 Launch gates (WP-W11) | KEPT | BLOCKED | Trademark search, counsel sign-off, claims register, review summary; then announce | Every launch item ticked with evidence. Blocked on D2, D17; the site went live on 2026-12-06 before these gates |
| P0.6 Claims register and corrected positioning (WP-W2) | KEPT | PARTIAL | Claims table and check; generic comparisons until D14 and D17 clear named ones | The check fails a page with an unregistered claim and every claim has evidence. Overclaims gone (F10 to F12); Cranker still named (F29) |
| P0.7 Site repository, stack and DNS (WP-W1) | KEPT | DONE | Site repository on `ssg`, served by Cloudflare Workers | tunnelward.com returns 200<br>**Done 2026-12-06.** site repo created, `wrangler.jsonc`, HTTP 200 on 2026-12-09 |
| P0.8 Plan and positioning accuracy (WP-ACC) | ADDED | DONE | Check every claim of the plan against evidence; correct the research citations and the competitor table | Every wrong or stale claim corrected<br>**Done in plan 6.** 187 claims checked; F43 and F45 corrected |
| P0.9 Protect the site's `main` (WP-W12) | ADDED | OPEN | A ruleset requiring the site's quality gate on `main` (owner: repository settings) | `gh api repos/.../tunnelward.github.io/rulesets` lists it |

### P1: Core Architecture and Performance (v0.0.26 to v0.0.38)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P1.1 Tool-metadata checks and name normalisation (WP-TT31) | KEPT | DONE | Check tool metadata at registration | Poisoned tools refused<br>**Done in v0.0.33.** PR #52, ADR 0019, `docs/tool-checks.md`; shipped as `[register.describe.checks]` with refuse, report or allow per kind instead of the planned `[routes.tool_checks] mode` |
| P1.2 Checks on tool results (WP-TT32) | KEPT | DONE | Check every `tools/call` result | Poisoned results withheld<br>**Done in v0.0.34.** PR #53, ADR 0020, `docs/tool-checks.md`. Shipped differently from the plan: in the connector (`crates/tw-connector/src/results.rs`), not the gateway, so gateway-blind routes are checked before sealing; `[register.describe.results]` per connector instead of per route; withholds hidden Unicode and instructions by default (D26); findings printed, not audited (F33, P1.4) |
| P1.3 Delegated identity and per-identity limits (WP-TT33) | KEPT | DONE | RFC 8693 `act` chains, user or client subjects, per-client buckets | A client token calling a user-scoped tool is refused; a client over budget gets 429<br>**Done in v0.0.35.** ADR 0021; `act` chains with `max_delegation`, user or client subjects (Keycloak live), `user_tools`, rule `actors`, audit pseudonyms, `[limits.per_client]` (TW-I014). Not built: per-session limits (a client opens sessions at will, ADR 0021); the subject token's audience is the authorisation server's check |
| P1.4 Result findings in the audit log, and an untuned measure (WP-TT32A) | KEPT | DONE | Audit each result finding; measure on untuned servers | `tunnelward audit search` finds the finding; an untuned rate published<br>**Done in v0.0.36.** Findings named on the answer and audited (ADR 0020 amended; gateway-blind answers name none; a server cannot forge one); `audit search --finding`; untuned measure published (F39). Released in v0.0.36 |
| P1.5 A setting for an issuer's client marker (WP-TT33A) | KEPT | DONE | `client_claim` per issuer | Call refused with the setting; `scripts/oidc-live.sh entra` passes<br>**Done in v0.0.36.** `scripts/oidc-live.sh entra` not run (no tenant) |
| P1.6 The protocol limits in the gateway file (WP-L1) | KEPT | DONE | `[limits.protocol]` table | Each limit set from the file; skew test passes<br>**Done in v0.0.36.** F37 found and fixed on the way |
| P1.7 Credentials that never reach the agent (WP-TT34) | MODIFIED | DONE | Connector holds the downstream credential (`[target.credential]`); `tools/list` filtered by policy (`filter_lists`) | List filtered; credential absent from gateway and agent traffic<br>**Done in v0.0.37.** PR #56, ADR 0022; `listed.rs`, `credential.rs`, `credential_files.rs`; Vault and OpenBao live. Modified: interface names changed (section 3) |
| P1.8 Attested tool sets and scoped trust roots (WP-TT35) | MODIFIED | BLOCKED | Serve the attested set intersected with policy; scoped keys | Out-of-scope admission refused. v0.0.38; needs passmcp per-tool digests<br>**Part done on `feat/v0.0.38`** (`aebded9`): `[[attestation.routes]] keys` scopes keys to routes. Attested tool sets and sensitivity limits wait for passmcp statements that name each tool's digest (none in passmcp v0.0.11, checked again 2026-12-10). Blocked: the request to passmcp is the owner's to make |
| P1.9 Evidence that holds without the gateway (WP-TT36) | MODIFIED | PARTIAL | Connector-signed answers in `tw-answer` (D31); RFC 3161 checkpoints; CBOM | Signed answers done: a changed answer or request fails `answer verify` and every SDK (`e2685e8`, `d80dbf0`). Checkpoints carry a TSA token: open, needs D16. CBOM open |
| P1.10 Benchmarks on a quiet host (WP-B1) | KEPT | BLOCKED | Latency, scaling, restart, burst, soak, size and start time | Each NFR row has a number with spread. Blocked on D12: no quiet 8-core Linux host |
| P1.11 Operations (WP-OP28) | KEPT | PARTIAL | In-house ACME client for the agent ingress | Test issues and renews a certificate. Admin reload and rotation, `on_invalid`, SLOs, runbooks (v0.0.26); Gateway API, SIEM content, skew job, multi-region (v0.0.30); ACME open |
| P1.12 Supply chain (WP-SC26) | KEPT | PARTIAL | Best Practices registration; branch protection as far as one maintainer allows | CII-Best-Practices above 0, badge passing. OpenVEX, tag signers, reproducible build (v0.0.28); SLSA Build Level 3 (v0.0.29); signed rpms (v0.0.32) |
| P1.13 ClusterFuzzLite (WP-FZ1) | KEPT | PARTIAL | `.clusterfuzzlite/` and a PR workflow | Job runs on pull requests and is a required check. `.clusterfuzzlite/` builds all 8 targets (`a2965c1`); `cflite.yml` prepared for the owner, who writes `.github/workflows` and makes it required; first run on PR #57 (13 min, no crash). Left: the owner makes it required |
| P1.14 Coverage threshold (WP-Q1) | MODIFIED | DONE | Per-crate floors in the gate; every crate above 90% of lines (D29); SDKs measured; tests for F49's hidden refusals | Every crate above 90%, unreachable lines named in `.coverage-floor`. Gate step and floors done (`b706dc6`); all thirteen crates above 90% (`d21fbb0`); SDKs measured and held (`8e1ba3f`, CI `0401f34`); F49's refusals tested |
| P1.15 Rendered manual (WP-D1) | KEPT | DONE | Render `docs/manual/` under `tunnelward.com/docs/` | Every chapter returns 200; site link check passes. Architecture page and link check done in v0.0.26. All 10 chapters render under `/docs/` from the release's tag (site `3f23a2e`, `scripts/sync-manual.py`; build and audit pass); <br>**Done in v0.0.38.** All 10 chapters return 200 on tunnelward.com and their links at `v0.0.38` resolve (2026-12-10) |
| P1.16 Community and governance files (WP-G1) | KEPT | PARTIAL | Devcontainer, pre-commit, docs lint | Docs-lint step in the gate and green. SUPPORT, CITATION, templates done in v0.0.26 |
| P1.17 Distribution packages (WP-PK29) | KEPT | PARTIAL | Signed APT and DNF repositories; winget on Windows; one distro submission prepared | `apt` and `dnf` install in CI; winget install recorded. deb, rpm, AUR, Nix, winget checked in containers (v0.0.31); signed rpms and AUR from CI (v0.0.32) |
| P1.18 Identity integrations (WP-ID27) | KEPT | PARTIAL | Live Entra ID and Okta runs; SIEM alerts in live Splunk and Sentinel | Dated passing runs recorded. Vault, OpenBao, SPIRE live and Keycloak in CI (v0.0.29, v0.0.30) |
| P1.19 Developer experience and the install contract (WP-DX29) | KEPT | DONE | Man page, completions, `GNUmakefile`, quickstart | Install smoke test and quickstart in the gate<br>**Done in v0.0.26 and v0.0.31.** man page, completions, `GNUmakefile`; quickstart run by the gate, `examples/`; five-user timing Dropped (D24); TLA+ moved to P2.8 |
| P1.20 SDKs and receipt verification (WP-SDK25) | KEPT | PARTIAL | A Java connector on the JDK alone; Terraform provider after D16 | Java connector serves a request in the `java` job. Receipt verification in TypeScript and Java (v0.0.26); .NET SDK (v0.0.27, ADR 0018); NuGet and Maven Central from CI (v0.0.32) |
| P1.21 Console, conformance, compliance (WP-CO30) | KEPT | PARTIAL | Compliance pack v2 reviewed by a partner's auditor; control-plane console when a paying tier needs it | Auditor review recorded. Read-only console, audit search, dispute bundles, conformance kit 1.0 (v0.0.32); bug bounty Dropped (D24); auditor review Blocked on D5 |
| P1.22 Documents in step with each release (WP-DOC1) | ADDED | DONE | Threat model and compliance mapping brought to 0.0.37; dated CHANGELOG headings with compare links and breaking changes marked; a gate step that fails when a known-gaps list names a shipped version | The gate fails on a stale known-gaps line; F41 and F42 closed. v0.0.38<br>**Done on `feat/v0.0.38`** (`4ddd1f4`, `5a831d2`): both documents in step; every CHANGELOG heading dated from its tag, linked, and nine breaking changes marked; `scripts/docs-check.sh` and the release preflight keep it so |
| P1.23 CI that does not fail on a registry's rate limit (WP-CI1) | ADDED | OPEN | Cache the Maven repository in the Testcontainers job and retry downloads (owner writes the workflow) | Two runs in a row pass with the cache warm; F46 closed |

### P2: Differentiators Backed by Research (after v0.0.38; site with each release)

| Item | Mark | State | Change | Done When |
| --- | --- | --- | --- | --- |
| P2.1 Post-quantum certificates, CNSA profile and FIPS build (WP-M5-PQC) | KEPT | OPEN | Composite ML-DSA SVIDs; `SecP384r1MLKEM1024` profile; FIPS build | A `cnsa2` handshake test passes |
| P2.2 Gateway in a TEE with remote attestation (WP-M5-TEE) | KEPT | OPEN | Gateway under SEV-SNP or TDX; connectors verify it | Registration refused without valid evidence |
| P2.3 Continuous re-attestation (WP-M5-REATTEST) | KEPT | OPEN | Scheduled passmcp reruns revoke on regression | A failing server drains within one lease |
| P2.4 agentgateway guide and Cranker V3 listener (WP-M5-INTEROP) | KEPT | OPEN | Joint example; Cranker V3 registration listener | An unmodified cranker-connector registers and serves in e2e |
| P2.5 Hardware-bound approvals and pushed revocation (WP-M5-REVOKE) | KEPT | OPEN | WebAuthn approvals; Shared Signals receiver | A RISC event cancels a pending approval |
| P2.6 MCP 2026-07-28 and tenant isolation (WP-M5-MCP) | MODIFIED | PARTIAL | Stateless revision; tenant id on records | Conformance suite passes through the gateway. Stateless revision done in v0.0.38: headers held to the body, `server/discover`, client info from `_meta`, stateless stdio clients; passmcp 0.0.11 passes through the tunnel on it (`e08d2b9`). Suite stays on 0.1.16 (D33); tenant ids deferred |
| P2.7 QUIC, h3, WebSocket upgrade and JA4 (WP-M5-TRANSPORT) | KEPT | BLOCKED | ADR on in-house QUIC; RFC 8441; in-house JA4 | h3 interop and migration tests pass. Blocked on D11 |
| P2.8 Formal models (WP-M5-FORMAL) | KEPT | OPEN | Tamarin or ProVerif models; TLA+ if TLC approved | Models verify in CI, read by an independent cryptographer (D20: after the review) |
| P2.9 Information architecture and pages (WP-W3) | KEPT | PARTIAL | Solutions, editions and Trust Center pages | Every page passes the claims and link checks. About, architecture, benchmarks, comparisons, compliance, security, getting started, roadmap, changelog live |
| P2.10 Design system (WP-W4) | KEPT | PARTIAL | Tokens with contrast checked in both themes | Every token passes in both themes. Site has its own CSS and theme |
| P2.11 Site security baseline (WP-W5) | KEPT | PARTIAL | Drop `'unsafe-inline'` from `script-src` | CSP without `'unsafe-inline'`. HSTS preload, CSP, `frame-ancestors 'none'`, `security.txt`, SBOM served |
| P2.12 Interactive proofs (WP-W6) | KEPT | OPEN | WebAssembly audit-chain verifier; policy playground | Browser test passes in site CI |
| P2.13 Trust Center (WP-W7) | KEPT | OPEN | Threat model, crypto summary, SBOM, review summary, disclosure, DORA and PQ pages | Every item has an owner and a verified date |
| P2.14 Performance and accessibility budgets (WP-W8) | KEPT | PARTIAL | Lighthouse and axe jobs required with budgets | Both required on the site's `main`. `lighthouse-check.mjs`, `a11y-axe.mjs` exist |
| P2.15 SEO and AI search (WP-W9) | KEPT | PARTIAL | Structured data in CI; query tracking | Check passes; consoles show no open issue. `sitemap.xml`, `llms.txt`, `llms-full.txt`, `check-seo.py` exist |
| P2.16 Conversion and measurement (WP-W10) | KEPT | OPEN | Contact path without third-party scripts | Form delivers in a test |

### Item Detail

From the previous plan's milestone notes. M4: only the external review is left; it may change interfaces. M4b: released; what is left rides with any later release and none of it breaks callers. M4c: from the review of the MCP security research (S1 to S8), enforcement belongs outside the model, so each item is a deterministic check at the gateway or connector; each ships with its default off or reporting, so no caller breaks without opting in, except v0.0.34's result checks, which withhold under `[register.describe]` by default (D26). M5: each starts with an ADR once a buyer or the review asks, unchanged from plan 2.1 except where noted. MW: the site is live and ships with each release (D23); every claim links to evidence a visitor can check; W3, W4, W8 and W9 have partial evidence in the site repository (pages, `quality-gate.yml`, `llms.txt`, sitemap), not rerun for the plan.

#### P0.3. Repository Hygiene for v0.0.34 (WP-H2)

- **Problem:** F25 (lost `## [0.0.27]` section), F28 (stale worktrees, SSH pull hang).
- **Change:** split the 0.0.27 entries back under `## [0.0.27]` from `git show v0.0.27:CHANGELOG.md`; add a gate check that every `v0.0.N` tag has a CHANGELOG heading; the owner removes the seven old worktrees and diagnoses the SSH hang (fetch over HTTPS with `gh` as a fallback). Code done in v0.0.34 (`4065086`: section restored; `scripts/docs-check.sh` checks one section per version from the workspace version down to 0.0.1). Left to the owner: remove the old worktrees; the SSH hang did not recur on 2026-12-09.
- **Files:** `CHANGELOG.md`, `scripts/version-check.sh`
- **Interface:** none.
- **Test first:** the new check fails on today's `CHANGELOG.md` (no 0.0.27 heading).
- **Done when:** the check passes in the gate and `git worktree list` shows only active branches.
- **Gate:** `cargo xtask ci`
- **Breaking:** none.
- **Rollback:** revert the commit.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P0.4. External Security Review of the Crypto, Identity and Protocol Crates (WP-REV)

- **Problem:** F3; old P1 and P4 cap at 8 without an outside review.
- **Change:** send `docs/security/REVIEW-SCOPE.md` and `THREAT-MODEL.md` to a firm; fix each finding with a failing test first; publish a summary.
- **Files:** `crates/tw-crypto/`, `crates/tw-identity/`, `crates/tw-proto/`, `crates/tw-mcp/src/blind.rs`, `docs/security/`
- **Interface:** none planned; findings may change it.
- **Test first:** one regression test per finding, seen to fail before its fix.
- **Done when:** every finding is closed or accepted in writing and the summary is in `docs/security/`.
- **Gate:** the regression tests in the gate.
- **Breaking:** possible; each break is recorded in the CHANGELOG with a migration note.
- **Rollback:** per finding, revert the fix commit.
- **Effort:** L (4 to 8 weeks lead time, CLAIMED by the website document) · **Depends on:** D10 · **Owner:** Sebastien Rousseau

#### P0.5. Launch Gates (WP-W11)

- **Problem:** F26; launching before evidence and legal review would fail the bank reader.
- **Change:** trademark search and counsel sign-off recorded; claims register complete; review summary published; then announce, with posts prepared for the owner to send.
- **Files:** site `LAUNCH.md`
- **Interface:** none.
- **Test first:** the launch checklist fails while any item is unticked.
- **Done when:** every item is ticked with evidence.
- **Gate:** the checklist.
- **Breaking:** a rename (if D2 finds a conflict) would break every package name.
- **Rollback:** none for an announcement; keep it unannounced until done.
- **Effort:** S of work, weeks of lead time · **Depends on:** D2, D17, P0.6, P0.4 · **Owner:** Sebastien Rousseau

#### P0.6. Claims Register and Corrected Positioning (WP-W2)

- **Problem:** F12, F29.
- **Change:** one table in the site repository (claim, page, evidence link, last verified); a check that fails a page using a claim without evidence; replace named comparisons with generic ones until D14 and D17 clear them.
- **Files:** site `claims.toml`, `scripts/check-content.py`, `_posts/comparisons.md`
- **Interface:** claim IDs in page front matter.
- **Test first:** a page with an unregistered claim passes the build today.
- **Done when:** the check fails such a page and every claim has evidence.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D14, D17 · **Owner:** Sebastien Rousseau

#### P0.8. Plan and Positioning Accuracy (WP-ACC)

- **State:** DONE in plan 6 (2026-12-09).
- **Problem:** F43, F45; plan 5 carried claims it had not checked.
- **Change:** every status figure measured again; 187 claims checked against the repositories, registries and site; competitors, dates and research rechecked against sources.
- **Files:** `docs/IMPLEMENTATION-PLAN.md`
- **Interface:** none.
- **Test first:** the claims check found 12 wrong and 25 stale claims in plan 5.
- **Done when:** none of them remains (this version).
- **Gate:** the plan's next review, 30 days at most.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.3. Delegated Identity and Per-Identity Limits (WP-TT33)

- **Problem:** F15; G13; delegation confusion [S6]; denial of wallet [S8].
- **Change:** read RFC 8693 `act` chains, check the subject token's audience, bound delegation depth; mark tokens user or non-user and refuse user-scoped tools to non-user tokens; both identities in provenance and audit; token buckets per OAuth client and session. Done in v0.0.35; per-session limits not built.
- **Files:** `crates/tw-gateway/src/auth/`, `crates/tw-gateway/src/ratelimit.rs`, `crates/tw-audit/`
- **Interface:** `[limits.per_client] rate = N, burst = N`; policy context `actor`, `subject_kind`.
- **Test first:** a client-credentials token calling a user-scoped tool is allowed today.
- **Done when:** that call is refused and a client over its budget gets 429.
- **Gate:** gate tests.
- **Breaking:** none by default (limits off until set); a delegated token with more than four actors is refused.
- **Rollback:** remove the keys.
- **Effort:** M · **Depends on:** P1.2 · **Owner:** Sebastien Rousseau

```toml
[limits.per_client] rate = N, burst = N
```

#### P1.4. Result Findings in the Audit Log, and an Untuned Measure (WP-TT32A)

- **State:** Done in v0.0.36 (PR #55).
- **Problem:** F33, F34.
- **Change:** the connector sends each result finding (tool, kind, JSON pointer, withheld or reported; never the text) to the gateway, which writes it to the audit log next to the call it belongs to; measure the result checks on answers from servers the rules were not tuned on (the reference server's other tools, a second public server) and publish that rate beside the tuned one.
- **Files:** `crates/tw-connector/src/results.rs`, `crates/tw-proto/`, `crates/tw-gateway/src/`, `crates/tw-audit/`, `docs/tool-checks.md`
- **Interface:** an audit record kind for a result finding; a protocol message or answer header carrying it (decided in an ADR 0020 amendment).
- **Test first:** a withheld result leaves no audit record naming its kind today.
- **Done when:** `tunnelward audit search` finds the finding by tool and kind, and `docs/tool-checks.md` shows an untuned rate.
- **Gate:** `tw-gateway/tests/audit.rs`, `cargo test -p tunnelward-mcp --test results_corpus`
- **Breaking:** none; a gateway that does not know the record ignores it (skew test).
- **Rollback:** stop sending findings.
- **Effort:** S to M · **Depends on:** P1.2 · **Owner:** Sebastien Rousseau

#### P1.5. A Setting for an Issuer's Client Marker (WP-TT33A)

- **State:** Done in v0.0.36 (PR #55); `scripts/oidc-live.sh entra` not run (no tenant).
- **Problem:** F35.
- **Change:** a `client_claim` per issuer, read before the built-in conventions; Entra ID's guide keeps the `idtyp` step.
- **Files:** `crates/tw-gateway/src/auth/`, `crates/tw-cli/src/agents.rs`, manual chapter 9
- **Interface:** `client_claim` per issuer.
- **Test first:** a token marked a client only by an issuer-specific claim calls a tool in `user_tools` and is allowed today.
- **Done when:** that call is refused with the setting, and `scripts/oidc-live.sh entra` passes on a tenant with `idtyp`.
- **Gate:** `tw-gateway/tests/delegation.rs`
- **Breaking:** none.
- **Rollback:** remove the setting.
- **Effort:** S · **Depends on:** P1.3 · **Owner:** Sebastien Rousseau

```toml
[[agents.issuers]] client_claim = { name = "...", value = "..." }
```

#### P1.6. The Protocol Limits in the Gateway File (WP-L1)

- **State:** Done in v0.0.36 (PR #55); F37 found and fixed on the way.
- **Problem:** F36.
- **Change:** a `[limits.protocol]` table for the `tw-proto` `Limits` a gateway grants, each bounded so a connector of the previous release still registers (skew test).
- **Files:** `crates/tw-cli/src/limits.rs`, `crates/tw-proto/src/limits.rs`
- **Interface:** `[limits.protocol]`
- **Test first:** a gateway file setting `max_frame_len` is refused today.
- **Done when:** each limit is set from the file and the skew test passes.
- **Gate:** `cargo xtask ci`, `scripts/skew.sh`
- **Breaking:** none.
- **Rollback:** remove the table.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.7. Credentials That Never Reach the Agent (WP-TT34)

- **State:** Done in v0.0.37 (PR #56, ADR 0022). Not built: filtering on gateway-blind paths (unreadable by design); credentials for stdio servers (they use `env`).
- **Problem:** static downstream keys in agent configs [S7]; agents see tools they may not call [S1].
- **Change:** the connector sets the downstream credential (file, Vault or OpenBao KV v2, refreshed every `refresh_secs`, last good value kept) on every request to the target in place of any copy the agent sent; on policy paths in `filter_lists` the gateway decides each listed tool as a `tools/call` for the caller and withholds an unreadable list (`TW-P009`).
- **Files:** `crates/tw-gateway/src/listed.rs`, `crates/tw-policy/`, `crates/tw-connector/src/credential.rs`, `crates/tw-cli/src/credential.rs`, `docs/adr/0022-listed-tools-and-held-credentials.md`
- **Interface:** policy `filter_lists = ["/mcp"]`; connector `[target.credential]` with `header`, `prefix`, `file` or `[target.credential.vault]`, `refresh_secs`; `Policy::filter_lists`, `PolicyEngine::filters_lists`, `Forward::with_credential`, `https_get_with`
- **Test first:** an agent receives a tool in `tools/list` that policy denies, today.
- **Done when:** the list is filtered and a capture test shows the credential in neither gateway nor agent traffic.
- **Gate:** gate tests.
- **Breaking:** code that builds `tunnelward_policy::Policy` adds `filter_lists`; nothing changes for a deployment until `filter_lists` or `[target.credential]` is set.
- **Rollback:** remove `filter_lists` or `[target.credential]`.
- **Effort:** M · **Depends on:** P1.3 · **Owner:** Sebastien Rousseau

#### P1.8. Attested Tool Sets and Scoped Trust Roots (WP-TT35)

- **State:** PART on `feat/v0.0.38` (`aebded9`). Built: a route names the keys that may admit it (`keys`); a statement signed only by other trusted keys is refused with TW-R007; tested in `tw-attest/tests/rules.rs` and `tw-cli/tests/attest_commands.rs`, both seen failing first. Not built: the attested tool set and sensitivity labels, blocked on passmcp statements naming per-tool digests (checked: `passmcp-reporting/attestation/statement.go` has no tool field; latest passmcp v0.0.11). Unscoped routes keep today's behaviour without the planned warning.
- **Problem:** G3 cannot pin the tool set (THREAT-MODEL "Known gaps"); a server could promote itself [S4, S5].
- **Change:** `tw/2` already carries tool names and digests, so routes serve the attested set intersected with policy; attestation keys scoped to routes and a maximum sensitivity; sensitivity labels on tools. Target v0.0.38; needs passmcp statements that name per-tool digests (not checked).
- **Files:** `crates/tw-attest/`, `crates/tw-policy/`, `crates/tw-gateway/src/attestation.rs`
- **Interface:** `[[attest.keys]] routes = [...], max_sensitivity = "confidential"`
- **Test first:** a key trusted for one route admits another route today.
- **Done when:** that admission is refused and a tool outside the attested set is not served.
- **Gate:** `tw-gateway/tests/attestation.rs`
- **Breaking:** keys without scope keep today's behaviour with a warning.
- **Rollback:** remove the scope fields.
- **Effort:** M · **Depends on:** a passmcp release with per-tool digests · **Owner:** Sebastien Rousseau

#### P1.9. Evidence That Holds Without the Gateway (WP-TT36)

- **Problem:** F14; a compromised gateway could rewrite answers [S4, S8].
- **Change:** the connector signs each `tools/call` answer it holds whole (ADR 0023): the SHA-256 of the request it got and of the answer it sent, with a composite key of its own, in a `tw-answer` header (D31); the gateway passes it on and records its digest and key in the log entry and the receipt. Then RFC 3161 timestamps on checkpoints and a CycloneDX cryptographic bill of materials. RFC 3161 needs D16.
- **Files:** `crates/tw-mcp/src/answer.rs`, `crates/tw-connector/src/answers.rs`, `crates/tw-gateway/src/audit.rs`, `crates/tw-audit/`, `crates/tw-cli/src/answers.rs`, the three SDKs, ADR 0023 with `crates/tw-mcp/tests/vectors/answer-v1.txt` (AGENTS.md rule 8)
- **Interface:** `[answers] key`, `max_bytes` in the connector's file; `tunnelward answer keygen --out`, `tunnelward answer verify --key --request --answer <token>`; receipt fields `answer_digest`, `answer_key`; `verifyAnswer`, `TunnelwardAnswer.verify`, `Answer.Verify`; later `[audit.tsa] url = "..."`
- **Test first:** an answer the gateway changed reached the agent with nothing to check it against.
- **Done when:** signed answers: a changed answer or request fails `tunnelward answer verify` and each SDK, on every vector (done, `e2685e8`, `d80dbf0`); checkpoints carry a TSA token (open, D16); the CBOM is published (open).
- **Gate:** `tw-mcp/tests/answer.rs`, `answer_vectors.rs`, `tw-connector/tests/answers.rs`, `tw-gateway/tests/audit.rs`, `tw-cli/tests/answer_files.rs`; the SDKs through `scripts/sdk-interop.sh`
- **Breaking:** none for agents: receipts stay format version 1. The 0.0.37 CLI's `receipt verify` refuses a receipt carrying the new fields; the SDKs ignore them.
- **Rollback:** remove `[answers]` from the connector's file; answers go unsigned.
- **CHANGELOG for 0.0.38** (it lands with the version commit, as `scripts/docs-check.sh` requires): Added: connector-signed answers (ADR 0023): `[answers]` in the connector's file signs each `tools/call` answer it holds whole in a `tw-answer` header, HTTP and stdio targets alike; the gateway passes it on and the log entry and receipt name its digest and key; `tunnelward answer keygen` and `tunnelward answer verify`; `verifyAnswer` in the TypeScript SDK, `TunnelwardAnswer.verify` in Java, `Answer.Verify` in .NET; 32 shared vectors; `tunnelward-bench answers`. `tunnelward_mcp::answer`, `tunnelward_connector::AnswerSigner`, `tunnelward_crypto::sha256`. Changed: receipts and log entries may carry `answer_digest` and `answer_key`; a 0.0.37 `tunnelward receipt verify` refuses such a receipt. Fixed: the Java receipt verifier threw on a key with an unreadable Ed25519 half (F52).
- **Effort:** M · **Depends on:** D16 for RFC 3161 · **Owner:** Sebastien Rousseau

#### P1.10. Benchmarks on a Quiet Host (WP-B1)

- **Problem:** F13; G6, NFR-1 p99, NFR-3, NFR-4, FR-8, G20.
- **Change:** run `tunnelward-bench` latency, scaling, kill -9 restart, burst and a 72-hour soak; binary size and start time per role; a rerunnable comparison against mu-cranker-router; publish with spread in `docs/BENCHMARKS.md`.
- **Files:** `crates/tw-bench/`, `docs/BENCHMARKS.md`
- **Interface:** `tunnelward-bench scaling|restart|burst|soak`
- **Test first:** a restart test asserting registrations return within 30 s fails today (not written).
- **Done when:** each NFR row has a number with spread from five runs and the soak shows flat memory.
- **Gate:** a scheduled benchmark job with thresholds.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D12 · **Owner:** Sebastien Rousseau

#### P1.11. Operations (WP-OP28)

- **Problem:** G16: a public gateway ingress needs a certificate renewed without the operator.
- **Change:** an in-house ACME client (RFC 8555, HTTP-01 and TLS-ALPN-01) for the agent ingress, reusing the certificate reload path; an ADR first.
- **Files:** `crates/tw-gateway/src/tls.rs`, a new `acme` module, `docs/adr/`
- **Interface:** `[ingress.acme] directory = "...", contact = "..."`
- **Test first:** a gateway with `[ingress.acme]` against a local Pebble-style test directory gets no certificate today (the key is unknown).
- **Done when:** the test issues and renews a certificate.
- **Gate:** gate tests.
- **Breaking:** none (new key).
- **Rollback:** remove the key; file certificates keep working.
- **Effort:** M · **Depends on:** a test ACME server image approved by name (D16) · **Owner:** Sebastien Rousseau

#### P1.12. Supply Chain (WP-SC26)

- **Problem:** F18 (Scorecard 7.6, CII-Best-Practices 0, Branch-Protection 3).
- **Change:** the owner registers the project at bestpractices.dev and fills the self-assessment from `SECURITY.md`, `docs/security/` and the gate; raise branch protection as far as one maintainer allows.
- **Files:** `README.md` (badge), `SECURITY.md`
- **Interface:** none.
- **Test first:** Scorecard CII-Best-Practices reads 0 today.
- **Done when:** Scorecard CII-Best-Practices above 0 and the badge passing.
- **Gate:** the Scorecard workflow (scheduled).
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S (owner) · **Depends on:** the owner's registration · **Owner:** Sebastien Rousseau

#### P1.13. ClusterFuzzLite (WP-FZ1)

- **Problem:** F27.
- **Change:** `.clusterfuzzlite/` (`Dockerfile` with the OSS-Fuzz base image pinned by digest, `build.sh`, `project.yaml`) for the 8 targets, and a pull-request workflow in `code-change` mode pinned to full SHAs; the existing seed replay stays in the gate. The workflow file is written by the owner (agents may not write `.github/workflows`).
- **Files:** `.clusterfuzzlite/`, `.github/workflows/cflite.yml`
- **Interface:** none.
- **Test first:** the workflow finds a crash seeded into a throwaway branch.
- **Done when:** the job runs on pull requests and is a required check.
- **Gate:** the ClusterFuzzLite job.
- **Breaking:** none.
- **Rollback:** remove the workflow.
- **Effort:** S · **Depends on:** none (approved in `~/Code/AGENTS.md` 6.1) · **Owner:** Sebastien Rousseau

#### P1.14. Coverage Threshold (WP-Q1)

- **Problem:** F31.
- **Problem:** F49 too.
- **Change:** measure each crate's line coverage with the toolchain's `llvm-tools` (no new dependency), gate each on a floor in `.coverage-floor` that may only rise, and raise every crate above 90% of its lines (D29, which replaces D28's 100% and 95% for now), the SDKs measured and raised. Lines no test can reach (aws-lc failures, I/O faults) are named in `.coverage-floor`.
- **Files:** `scripts/coverage.sh`, `.coverage-floor`, `crates/xtask/src/main.rs`, `DEVELOPMENT.md`
- **Interface:** `scripts/coverage.sh`, the `coverage` step of `cargo xtask ci`
- **Test first:** the step fails when a floor is set above the measure, when a crate has no floor, and when a floor is lower than `main`'s. Each new test is seen failing with the line it covers broken.
- **Done when:** every crate is above 90% (D29).
- **Gate:** the `coverage` step in `cargo xtask ci`.
- **Breaking:** none.
- **Rollback:** remove the step.
- **Effort:** M · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.15. Rendered Manual (WP-D1)

- **Problem:** F4.
- **Change:** the site build renders `docs/manual/` from the tagged release with the same `ssg` 0.0.77 under `tunnelward.com/docs/`, and README's Documentation section links there.
- **Files:** site repository `scripts/post-build.py` or a new import step, `ssg.toml`; `README.md` here
- **Interface:** `https://tunnelward.com/docs/`
- **Test first:** `curl -s -o /dev/null -w '%{http_code}' https://tunnelward.com/manual/` returns 404 today.
- **Done when:** every manual chapter returns 200 and the site's link check passes.
- **Gate:** the site's quality gate; `scripts/docs-check.sh` here.
- **Breaking:** none.
- **Rollback:** drop the import step; Markdown stays in the repository.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.16. Community and Governance Files (WP-G1)

- **Problem:** F8.
- **Change:** `.devcontainer/` booting to `make`; `.pre-commit-config.yaml`; a docs-lint step with markdownlint and codespell, or an in-house equivalent if neither is approved (D16).
- **Files:** `.devcontainer/`, `.pre-commit-config.yaml`, `crates/xtask/src/main.rs`
- **Interface:** none.
- **Test first:** the docs-lint step fails on a seeded misspelling.
- **Done when:** the step is in the gate and green.
- **Gate:** `cargo xtask ci`
- **Breaking:** none.
- **Rollback:** delete the files.
- **Effort:** S · **Depends on:** D16 for the linters · **Owner:** Sebastien Rousseau

#### P1.17. Distribution Packages (WP-PK29)

- **Problem:** F7.
- **Change:** signed APT and DNF repositories generated from the release assets and served from the site's domain; run the winget manifest on Windows; prepare one distro submission for the owner to send.
- **Files:** `scripts/pkg/`, `docs/PACKAGING.md`, `scripts/winget-pr.sh`
- **Interface:** repository URLs in `docs/PACKAGING.md`.
- **Test first:** `apt-get install tunnelward` in `debian:stable` after adding the repository fails today (no repository).
- **Done when:** `apt` and `dnf` install from the repositories in CI containers; a winget install on Windows is recorded.
- **Gate:** `packages` CI job.
- **Breaking:** none.
- **Rollback:** stop publishing the repositories.
- **Effort:** M · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.18. Identity Integrations (WP-ID27)

- **Problem:** F32.
- **Change:** run `scripts/oidc-live.sh` against an Entra ID and an Okta tenant and record the result in manual chapter 9; run the `deploy/siem/` alerts once in a live Splunk and Sentinel.
- **Files:** `docs/manual/09-identity-providers.md`
- **Interface:** none.
- **Test first:** `scripts/oidc-live.sh` has no recorded run today.
- **Done when:** a dated, passing run for each tenant and each SIEM is recorded.
- **Gate:** none in CI (needs the owner's tenant); recorded by hand.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** tenants and SIEM instances from the owner or a design partner · **Owner:** Sebastien Rousseau

#### P1.20. SDKs and Receipt Verification (WP-SDK25)

- **Problem:** F17, G18.
- **Change:** a Java connector (register, lease, drain, stdio bridge) on the JDK alone, published to Maven Central; the Terraform provider only after D16 approves its framework.
- **Files:** `sdk/java/connector/`, `scripts/sdk-interop.sh`
- **Interface:** Maven artifact `io.github.sebastienrousseau:tunnelward-connector`.
- **Test first:** `scripts/sdk-interop.sh` registering a Java connector with a gateway fails today (no connector).
- **Done when:** the Java connector serves a request through a gateway in the `java` CI job.
- **Gate:** `java` CI job.
- **Breaking:** none.
- **Rollback:** stop publishing the artifact; the Rust connector is unaffected.
- **Effort:** L · **Depends on:** D5 (a partner who needs it), D16 for Terraform · **Owner:** Sebastien Rousseau

#### P1.21. Console, Conformance, Compliance (WP-CO30)

- **Problem:** F20, F21.
- **Change:** compliance pack v2 reviewed by a design partner's auditor; a control-plane console only when a paying tier needs it.
- **Files:** `docs/compliance/`, `docs/DPIA.md`
- **Interface:** none.
- **Test first:** none possible: the review is a person's sign-off.
- **Done when:** the auditor's review is recorded in `docs/compliance/`.
- **Gate:** none (a recorded review).
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** M · **Depends on:** D5 · **Owner:** Sebastien Rousseau

#### P1.22. Documents in Step with Each Release (WP-DOC1)

- **State:** DONE on `feat/v0.0.38`. `4ddd1f4`: the threat model and mapping in step, and two rules in `scripts/docs-check.sh` (no control planned for a release that has shipped; every ADR a built threat-model row cites is mapped). `5a831d2`: every CHANGELOG heading dated from its tag and linked; breaking changes confirmed at their tags marked in 0.0.12, 0.0.33 to 0.0.37; rule 4 requires dates and links, and the release preflight requires the new heading to carry its tag's date. Each check seen failing first.
- **Problem:** F41, F42.
- **Change:** update the threat model's known gaps (tool-set pinning in v0.0.38) and the compliance mapping (tool checks 0.0.33 and 0.0.34, delegation 0.0.35, filtered lists and held credentials 0.0.37); date every CHANGELOG heading from its tag, add compare links, mark breaking changes; a step in `scripts/docs-check.sh` that fails when a known-gaps line names a version already tagged.
- **Files:** `docs/security/THREAT-MODEL.md`, `docs/compliance/MAPPING.md`, `CHANGELOG.md`, `scripts/docs-check.sh`
- **Interface:** none.
- **Test first:** the new step fails on today's threat model ("planned, v0.0.37" with v0.0.37 tagged).
- **Done when:** the step passes in the gate and both documents name what 0.0.37 ships.
- **Gate:** `cargo xtask ci` (docs step).
- **Breaking:** none.
- **Rollback:** revert the commit.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P1.23. CI That Does Not Fail on a Registry's Rate Limit (WP-CI1)

- **State:** OPEN.
- **Problem:** F46 (and F40, the same kind: a third-party service's rate limit).
- **Change:** cache `~/.m2/repository` in the Testcontainers job keyed on the poms, and pass Maven's retry settings; the workflow is written by the owner (agents may not write `.github/workflows`).
- **Files:** `.github/workflows/ci.yml`
- **Interface:** none.
- **Test first:** none possible: a 429 cannot be forced on Maven Central. The check is the cache hit in the job log.
- **Done when:** the job logs a cache hit and two runs in a row pass.
- **Gate:** the job itself.
- **Breaking:** none.
- **Rollback:** remove the cache step.
- **Effort:** S · **Depends on:** the owner · **Owner:** Sebastien Rousseau

#### P2.1. Post-Quantum Certificates, CNSA Profile and FIPS Build (WP-M5-PQC)

- **Problem:** F19; SVIDs are classical; no FIPS build.
- **Change:** composite ML-DSA SVIDs once SPIRE supports them (the IETF side is done: RFC 10073, November 2026; SPIRE not checked); an optional `SecP384r1MLKEM1024` profile (D18); a FIPS build on `aws-lc-fips-sys` (D16).
- **Files:** `crates/tw-crypto/`, `crates/tw-identity/`
- **Interface:** `[tls] profile = "default" | "cnsa2"`; cargo feature `fips`.
- **Test first:** a handshake test asserting `SecP384r1MLKEM1024` under `profile = "cnsa2"` fails today.
- **Done when:** it passes and `tunnelward crypto report` names the profile.
- **Gate:** gate tests; a `fips` build job.
- **Breaking:** none (opt-in).
- **Rollback:** remove the profile.
- **Effort:** M · **Depends on:** D16, D18 · **Owner:** Sebastien Rousseau

#### P2.2. Gateway in a TEE with Remote Attestation (WP-M5-TEE)

- **Problem:** the gateway operator is trusted for routing metadata.
- **Change:** the gateway under AMD SEV-SNP or Intel TDX; connectors verify its attestation before registering.
- **Files:** `crates/tw-connector/`, `crates/tw-gateway/`, an ADR
- **Interface:** `[connector.gateway_attestation] require = true`
- **Test first:** a connector registers with an unattested gateway when `require = true`, today.
- **Done when:** registration is refused without valid evidence.
- **Gate:** a job on TEE-capable runners.
- **Breaking:** none (opt-in).
- **Rollback:** `require = false`.
- **Effort:** L · **Depends on:** a buyer request · **Owner:** Sebastien Rousseau

#### P2.3. Continuous Re-attestation (WP-M5-REATTEST)

- **Problem:** admission is checked once per lease.
- **Change:** passmcp reruns on a schedule and admission is revoked on regression.
- **Files:** `crates/tw-attest/`, `crates/tw-gateway/`
- **Interface:** `[attest.recheck] every = "24h"`
- **Test first:** a server that starts failing passmcp stays admitted today.
- **Done when:** it drains within one lease of the failing run.
- **Gate:** `tw-gateway/tests/attestation.rs`
- **Breaking:** none.
- **Rollback:** remove the key.
- **Effort:** M · **Depends on:** P1.8 · **Owner:** Sebastien Rousseau

#### P2.4. agentgateway Guide and Cranker V3 Listener (WP-M5-INTEROP)

- **Problem:** G19; D4.
- **Change:** a joint agentgateway example; a Cranker V3 registration listener so unchanged cranker-connector services join.
- **Files:** `docs/migration/`, `crates/tw-gateway/`
- **Interface:** `[cranker] listen = "..."`
- **Test first:** an unmodified cranker-connector fails to register today.
- **Done when:** it registers and serves a request in an e2e test.
- **Gate:** a `cranker-e2e` CI job.
- **Breaking:** none.
- **Rollback:** disable the listener.
- **Effort:** M · **Depends on:** D4, D5 · **Owner:** Sebastien Rousseau

#### P2.5. Hardware-Bound Approvals and Pushed Revocation (WP-M5-REVOKE)

- **Problem:** approvals rest on an OIDC session; revocation is pulled.
- **Change:** WebAuthn assertions over the approval digest; an OpenID Shared Signals receiver ending sessions and pending approvals.
- **Files:** `crates/tw-gateway/src/approval/`, an ADR
- **Interface:** `[approval] require_webauthn = true`; `/ssf/events`.
- **Test first:** a revoked user's pending approval still completes today.
- **Done when:** a RISC event cancels it.
- **Gate:** gate tests.
- **Breaking:** none (opt-in).
- **Rollback:** turn the keys off.
- **Effort:** M · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P2.6. MCP 2026-07-28 and Tenant Isolation (WP-M5-MCP)

- **Problem:** no tenant id on records; the stateless revision is not supported.
- **Change:** the revision is current and the tier-1 SDKs support it (F48): test a stateless 2026-07-28 client through the gateway first, then support `Mcp-Method` and `Mcp-Name` for routing and policy; a tenant id on every config and audit record.
- **Files:** `crates/tw-mcp/`, `crates/tw-audit/`
- **Interface:** `tenant` field in audit entries and config.
- **Test first:** `scripts/mcp-conformance.sh` against the 2026-07-28 suite fails today.
- **Done when:** it passes through the gateway with the same result as direct.
- **Gate:** the conformance script in CI.
- **Breaking:** additive audit field.
- **Rollback:** revert.
- **Effort:** M · **Depends on:** D19 · **Owner:** Sebastien Rousseau

#### P2.7. QUIC, h3, WebSocket Upgrade and JA4 (WP-M5-TRANSPORT)

- **Problem:** FR-2 (WebSocket, h3); JA4 deferred since v0.0.7.
- **Change:** an ADR on in-house QUIC; WebSocket via RFC 8441; in-house JA4. Blocked on D11.
- **Files:** `crates/tw-gateway/`, `crates/tw-connector/`, `fuzz/`
- **Interface:** `[ingress] h3 = true`
- **Test first:** an h3 client cannot connect today.
- **Done when:** h3 interop and connection-migration tests pass.
- **Gate:** an interop CI job.
- **Breaking:** none.
- **Rollback:** `h3 = false`.
- **Effort:** L · **Depends on:** D11 · **Owner:** Sebastien Rousseau

#### P2.8. Formal Models (WP-M5-FORMAL)

- **Problem:** old P6 has no protocol models.
- **Change:** Tamarin or ProVerif models of the register handshake and gateway-blind mode; TLA+ of lease and drain if TLC is approved (D16). After the review (D20).
- **Files:** `formal/`
- **Interface:** none.
- **Test first:** the model finds a known attack on an earlier draft.
- **Done when:** models verify in CI and an independent cryptographer has read them.
- **Gate:** a `formal` CI job.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** L · **Depends on:** P0.4 · **Owner:** Sebastien Rousseau

#### P2.9. Information Architecture and Pages (WP-W3)

- **Problem:** the bank buyer's pages are missing (no solutions, editions or Trust Center pages).
- **Change:** solutions pages (banking, AI agents, enclaves), an editions page (D22), a Trust Center (P2.13).
- **Files:** site `_posts/`
- **Interface:** `/solutions/*`, `/editions`, `/trust`.
- **Test first:** the link checker fails on navigation to the new pages before they exist.
- **Done when:** every page passes the claims and link checks.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** unpublish a page.
- **Effort:** M · **Depends on:** P0.6 · **Owner:** Sebastien Rousseau

#### P2.10. Design System (WP-W4)

- **Problem:** W1 and W2 need a token set checked in both themes; tokens not checked against the contrast bar.
- **Change:** tokens with contrast checked in both themes; one diagram vocabulary.
- **Files:** site `styles.css`, `scripts/audit-contrast.py`
- **Interface:** none.
- **Test first:** `audit-contrast.py` fails on a token below 4.5:1.
- **Done when:** every token passes in both themes.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** revert tokens.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P2.11. Site Security Baseline (WP-W5)

- **Problem:** F30.
- **Change:** move inline scripts to files or hashes and drop `'unsafe-inline'` from `script-src`.
- **Files:** site `public/_headers`, `scripts/inline-styles.py`, `theme-init.js`
- **Interface:** response headers.
- **Test first:** a header check fails on `'unsafe-inline'` today.
- **Done when:** the CSP has no `'unsafe-inline'` and the site still passes its browser checks.
- **Gate:** the site's quality gate plus the header check.
- **Breaking:** none.
- **Rollback:** restore the header by Cloudflare rule.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P2.12. Interactive Proofs (WP-W6)

- **Problem:** the site describes; it should demonstrate.
- **Change:** the audit-chain verifier in WebAssembly over a sample log visitors can tamper with; a policy playground on the in-house engine.
- **Files:** a `website-proofs` crate set; site `_posts/`
- **Interface:** `/proofs`
- **Test first:** a browser test flipping one byte expects the verifier to name the entry; fails before the build exists.
- **Done when:** the test passes in site CI.
- **Gate:** site browser tests.
- **Breaking:** none.
- **Rollback:** remove a proof.
- **Effort:** M · **Depends on:** P2.9 · **Owner:** Sebastien Rousseau

#### P2.13. Trust Center (WP-W7)

- **Problem:** the vendor-risk questionnaire should be answered before it is sent; security and compliance pages exist, no Trust Center.
- **Change:** threat model, cryptography summary, SBOM and provenance per release, fuzzing summary, review summary (P0.4), disclosure policy, DORA and PQ readiness pages that say they support, not deliver, compliance.
- **Files:** site `_posts/trust*`
- **Interface:** `/trust`
- **Test first:** the claims check fails on a Trust Center item without a source.
- **Done when:** every public item has an owner and a verified date.
- **Gate:** the claims check.
- **Breaking:** none.
- **Rollback:** unpublish an item.
- **Effort:** M · **Depends on:** P0.6, P0.4 · **Owner:** Sebastien Rousseau

#### P2.14. Performance and Accessibility Budgets (WP-W8)

- **Problem:** W1, W2 bars need required gates; budgets not confirmed as required checks.
- **Change:** make the Lighthouse and axe jobs required with the section 5 budgets.
- **Files:** site `.github/workflows/quality-gate.yml` (owner)
- **Interface:** none.
- **Test first:** Lighthouse fails on a page over budget.
- **Done when:** both are required checks on the site's `main`.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P2.15. SEO and AI Search (WP-W9)

- **Problem:** W3; query tracking not set up.
- **Change:** structured data checked in CI; search-console tracking for named non-brand queries.
- **Files:** site templates, `scripts/check-seo.py`
- **Interface:** none.
- **Test first:** the structured-data check fails on a page without markup.
- **Done when:** the check passes and the consoles show no open issue.
- **Gate:** the site's quality gate.
- **Breaking:** none.
- **Rollback:** none needed.
- **Effort:** S · **Depends on:** none · **Owner:** Sebastien Rousseau

#### P2.16. Conversion and Measurement (WP-W10)

- **Problem:** W4: no measured path to a briefing or the quickstart.
- **Change:** a contact path without third-party scripts; cookieless measurement only if counsel agrees (D17).
- **Files:** site forms endpoint
- **Interface:** `/contact`
- **Test first:** an end-to-end form test fails before the endpoint exists.
- **Done when:** the form delivers in a test.
- **Gate:** site e2e test.
- **Breaking:** none.
- **Rollback:** fall back to a mailto link.
- **Effort:** M · **Depends on:** D17 · **Owner:** Sebastien Rousseau

### Release Map

| Release | Phase | Items | Breaking | Categories Lifted | Target |
| --- | --- | --- | --- | --- | --- |
| 0.0.33 | P1 (M4c) | P1.1 (WP-TT31) | No (opt-in names) | Architecture and Features (P14) | released 2026-12-09 |
| 0.0.34 | P1, P0 (M4c) | P1.2 (WP-TT32), P0.3 (WP-H2) | Withholds poisoned results under `[register.describe]` by default (D26) | Architecture and Features (P14), C4 | released 2026-12-09 |
| 0.0.35 | P1 (M4c) | P1.3 (WP-TT33) | A delegated token with more than four actors is refused | Security and Supply Chain (P2), Architecture and Features (P14) | released 2026-12-09 |
| 0.0.36 | P1 (M4c) | P1.4 (WP-TT32A), P1.5 (WP-TT33A), P1.6 (WP-L1); F37, F38 fixed | `Issuer` gains `client_claim`; an `Accept` with a window over 2^31 - 1 is refused | Security and Supply Chain (P4, P2), C3, Architecture and Features (P14) | released 2026-12-09 |
| 0.0.37 | P1 (M4c) | P1.7 (WP-TT34); F40 fixed | `Policy` and `TargetPart` gain fields; `filter_lists` off by default | Architecture and Features (P14), Security and Supply Chain (P2) | released 2026-12-09 |
| 0.0.38 | P1 (M4c) | P1.8 (WP-TT35) | `Rule` gains `keys`; unscoped routes unchanged, no warning (the config loader has no warnings channel) | Architecture and Features (P14), Security and Supply Chain (P1) | keys scoped (`aebded9`); tool sets with a passmcp release naming per-tool digests |
| 0.0.38 | P1 (M4c) | P1.22 (WP-DOC1) | No | C2, C4, Product, DX and Observability (P7) | done (`4ddd1f4`, `5a831d2`) |
| 0.0.38 | P1 (M4b) | P1.14 (WP-Q1): line coverage measured in the gate (83.4% on 2026-12-09, `cargo llvm-cov`); libraries to 100%, connector and CLI to at least 95%; the TypeScript, Java and .NET SDKs measured and raised | No | Verification and Reliability (8), C6 | done on `feat/v0.0.38` |
| 0.0.38 | P1 (M4c) | P1.9 (WP-TT36) | No: receipts stay version 1 (D31) | Security and Supply Chain (P4), Architecture and Features | signed answers done; RFC 3161 after D16; CBOM |
| 0.0.38 | P2 (M5) | P2.6 (WP-M5-MCP): the 2026-07-28 revision through the gateway | No | Architecture and Features (P9) | D19 trigger met (F48) |
| 0.0.38 | P1 (M4b) | P1.10 (WP-B1) | No | Performance and Resources (P13), Verification and Reliability (P5) | the host is D12 |
| 0.0.38 | P1 (M4b) | P1.13 (WP-FZ1) | No | C6, Verification and Reliability (P6) | the owner commits the workflow |
| 0.0.38 | P1 (M4b) | P1.15 (WP-D1) | No | C2 | in the website repository |
| 0.0.38 | P1 (M4b) | P1.16 (WP-G1), P1.17 (WP-PK29) | No | C8, C5 | each new tool approved by name; repository host chosen by the owner |
| 0.0.39 | P1 (M4b) | P1.20 (WP-SDK25): the Java connector | No | Architecture and Features (P8) | after 0.0.38 |
| 0.0.40 | P1 (M4b) | P1.11 (WP-OP28): the in-house ACME client | No | Product, DX and Observability (P10) | after 0.0.39 |
| 0.0.41 | P1 (M4b) | P1.21 (WP-CO30): the control-plane console | No | Product, DX and Observability (P11) | after 0.0.40; paid-tier boundary decided first (D22) |
| any | P1 (M4b) | P1.15 (WP-D1), P1.16 (WP-G1), P1.13 (WP-FZ1), P1.14 (WP-Q1), P1.17 (WP-PK29), P1.11 (WP-OP28), P1.20 (WP-SDK25) | No | C2, C5, C6, C8, Architecture and Features (P8), Product, DX and Observability (P10) | ride with the next release that has room |
| any | P0 (M4) | P0.4 (WP-REV) | Possible | Security and Supply Chain (P1) | after D10 |
| any | P1 (M4b) | P1.10 (WP-B1) | No | Verification and Reliability (P5), Performance and Resources (P13) | after D12 |
| site | P0, P2 (MW) | P0.5, P0.6, P2.9 to P2.16 (WP-W2 to WP-W11) | No | Website (W1 to W4) | with each release; launch after D2, D17 |
| after 0.0.38 | P2 (M5) | P2.1 to P2.8 (WP-M5-*) | Opt-in | Security and Supply Chain (P1), Verification and Reliability (P6), Architecture and Features (P9) | on request |

**This week:** (1) v0.0.38 on `feat/v0.0.38` (PR #57) as D28 sets it: P1.14 and P1.9's signed answers are done; MCP 2026-07-28, ClusterFuzzLite, the manual and the rest of P1.8 next; (2) owner: engage a review firm (D10), an auditor through a design partner (D5) and counsel (D17); start the D2 trademark search; Scorecard: a second reviewer, the OpenSSF Best Practices badge and protection of the site's `main` (P0.9); the Maven cache in CI (P1.23); choose the benchmark host (D12), the timestamp authority (D16) and the package repository host (P1.17); remove the nine old worktrees (F28).

## 8. Risks and Trade-offs
| Risk or Trade-off | Likelihood | Impact | Mitigation | Trigger to Act |
| --- | --- | --- | --- | --- |
| Name conflict found after five registries and a live site use it | Unknown | High | Search now (D2); Orbward fallback | Search result |
| Result checks withhold ordinary answers (pages that quote attacks, encoded payloads) | Medium | Medium | Measured: 1 of 40 ordinary results and 0 of 15 reference answers withheld; per-kind settings and `enabled = false`; TW-C011 names the kind and pointer; an untuned measure (P1.4) | A user reports a false withhold |
| Release pace outruns review: twelve releases in two days, one maintainer | High | High | The 20-step gate, skew tests, ClusterFuzzLite (P1.13), the external review (D10) | A regression found after release. FIRED: F38 (a v0.0.35 defect) and F37 were found after release and fixed in v0.0.36; F40 and F46 turned main red at release commits |
| Solo-maintainer bus factor scares enterprise buyers | High | High | Design partner, external review, public roadmap, second maintainer before v0.1.0 | A buyer asks in due diligence |
| Teleport, agentgateway or Cloudflare ships attestation-gated outbound MCP first | High | High | Teleport already tunnels MCP with per-tool RBAC and hybrid PQ by default, agentgateway has PQ by default, Cloudflare tunnels with portals (F44): lead on attested admission, offline-verifiable evidence and self-hosting, not PQ; integrate with agentgateway (D4) | A competitor announcement |
| MCP changes transport or auth | High | Medium | Parse only the envelope; conformance suite each release (D19) | A new MCP revision. FIRED: 2026-07-28 is current (F48); P2.6 is NEXT |
| Public comparison draws a complaint | Low | Medium | Generic comparisons until counsel clears them (D14, D17) | A complaint or takedown request |
| Security review finds serious issues late | Medium | High | Engage now (D10) | No firm engaged by v0.0.36. FIRED: v0.0.36 and v0.0.37 shipped with no firm engaged |
| Local SSH pull hang leaves a worktree on stale `main` | Medium | Low | Branch from `gh`-reported SHAs; fix the agent (P0.3) | A branch based on an old `main` |
| Dependency baseline grows through approvals | Medium | Low | Each addition approved by name (D9); in-house first (RFC 3161, coverage) | Any new line in `.dependency-baseline` |

## 9. Not to Build
- CUT LLM routing, prompt guardrails, token accounting: outside the D4 boundary.
- CUT a general L4 VPN or mesh; hosting MCP servers; a managed data plane that decrypts traffic: outside the product boundary and its trust model.
- CUT offline ASN, country and VPN or Tor enrichment, impossible travel and first-seen ASN: Dropped until a licensed IP data source is chosen.
- CUT an OPA/Rego adapter: Dropped under D9.
- CUT five-user quickstart timing and a bug bounty: Dropped by the owner (D24).
- CUT a Python gateway-blind helper: its standard library has no ML-KEM, X25519 or AEAD.
- CUT Cranker features not adopted: gzip at the gateway, static files, JAX-RS, file uploads.
- CUT the gateway as an OAuth authorisation server holding users' tokens.
- CUT G10 (ingress as `tower` Services): Dropped on a wrong premise (F24, D9).

Unchanged and still out of scope: every item above, carried from plan 3.3 section 13; commercial exclusions are in section 4.

## 10. Definition of Done
The plan is complete when:

- every Engineering Scorecard and Repository Standard category meets its 10/10 bar on the default branch;
- every bar's gate is a required status check;
- the last two releases kept every category (no waivers);
- every claim in the README, docs and tunnelward.com points to the test or benchmark that proves it;
- the ceilings in section 5 are lifted or still recorded with their reason.

## 11. Method and Evidence
**Read:** at `d0832b4` (v0.0.37) and the site at `1158764` (PR #18 merged) on 2026-12-09: the whole of plan 5; `CHANGELOG.md` (all 37 sections); `docs/security/THREAT-MODEL.md`; `docs/compliance/MAPPING.md`; `docs/tool-checks.md`; `docs/adr/`; `crates/` (for every evidence path the plan and section 3 cite); the site's `_posts/`. Three checks ran in parallel and were then checked against each other and the commands below: a claim-by-claim audit of plan 5 (187 claims), the release record and feature inventory from the CHANGELOG and source, and a market and research recheck against dated web sources. **Not done:** `cargo xtask ci`, `scripts/skew.sh` and `scripts/identity-e2e.sh` were run on `feat/v0.0.37` before the release and not again at `d0832b4` (CI ran them on PR #56); no benchmark, Lighthouse or axe run; no trademark search; full texts of [S2] to [S8] not read (abstracts only); GHCR image and Helm chart tags not checked; competitor features are vendor claims unless a row says otherwise; scores not re-scored. **Provenance:** each finding carries VERIFIED, READ, CLAIMED or INFERRED.

| Command | Result | Date |
| --- | --- | --- |
| `gh release view v0.0.37 --json name,publishedAt,assets,body` | `tunnelward 0.0.37`, 21 assets, 2026-12-09T17:18:05Z, no em dash | 2026-12-09 |
| `gh run view 48357965493` | release run succeeded, 17:28Z | 2026-12-09 |
| `gh run list --branch main` | CodeQL and Scorecard success on `d0832b4`; CI failed once in the Testcontainers job (Maven Central 429), rerun passed | 2026-12-09 |
| `gh api 'repos/.../{dependabot,code-scanning,secret-scanning}/alerts?state=open' --jq length` | 0, 0, 0 | 2026-12-09 |
| `gh issue list`, `gh pr list` | 0 issues, 0 PRs (site: PR #18 merged 17:29Z) | 2026-12-09 |
| `gh api repos/.../rulesets/26802622` | 9 required checks | 2026-12-09 |
| `grep -vc '^#' .dependency-baseline` / `.complexity-baseline` | 101 / 0 | 2026-12-09 |
| `curl api.securityscorecards.dev/.../tunnelward` | 7.6, scored 17:07:42Z on `d0832b4` | 2026-12-09 |
| crates.io (12 crates), NuGet, Maven Central (3 artifacts), AUR | all at 0.0.37; `tunnelward` 128 downloads | 2026-12-09 |
| `cargo test -p tunnelward-mcp --test results_corpus --test corpus`; `scripts/results-untuned.sh` | 4 passed; 0 of 1,054 plain, 1,054 of 1,054 prefixed, 0 of 110 ordinary withheld | 2026-12-09 |
| `cargo xtask ci` on `feat/v0.0.37` | all 20 checks passed; 101 crates; 0 complexity offenders | 2026-12-09 |
| `bash scripts/skew.sh` | a request through gateway 0.0.37 with connector 0.0.36, and the reverse | 2026-12-09 |
| `bash scripts/identity-e2e.sh vault`, `openbao` | SVID test and the live `[target.credential]` test pass on Vault 2.2.2 and OpenBao 2.7.3 | 2026-12-09 |
| `gh release list -L 40` | v0.0.26 to v0.0.37 published on 2026-12-08 and 2026-12-09 | 2026-12-09 |
| `grep -oi cranker _posts/comparisons.md \| wc -l` (site) | 13 (on 9 lines) | 2026-12-09 |
| `curl -s -o /dev/null -w '%{http_code}' https://tunnelward.com/manual/`, `/docs/`, `/documentation/` | 404, 404, 200 | 2026-12-09 |
| `git worktree list` | nine old worktrees, the `-0.0.37` worktree, one prunable | 2026-12-09 |

## 12. Family Members
| Repository | Role | Latest Release | Plan Coverage |
| --- | --- | --- | --- |
| `sebastienrousseau/tunnelward` | Lead: gateway, connector, CLI, SDKs, operator, Helm chart, packages | v0.0.37 (2026-12-09) | This plan |
| `sebastienrousseau/tunnelward.github.io` | Website: tunnelward.com on `ssg` 0.0.77, Cloudflare Workers; ships at the product's version (D23) | 0.0.38 (site PR #19, 2026-12-10) | This plan (former milestone MW: P0.5 to P0.7, P0.9, P2.9 to P2.16) |

## 13. Sources
*Read on 2026-12-09 unless a date is given. VERIFIED means the primary page or API answered; READ means read in source, docs or an abstract; CLAIMED means a vendor's or a secondary source's statement, not tested. Every competitor and horizon row in section 4 carries its own URL.*

- VERIFIED Repository: [github.com/sebastienrousseau/tunnelward](https://github.com/sebastienrousseau/tunnelward) at `d0832b4`.
- VERIFIED Website repository: [github.com/sebastienrousseau/tunnelward.github.io](https://github.com/sebastienrousseau/tunnelward.github.io) at `1158764` (0.0.37).
- VERIFIED OpenSSF Scorecard: [api.securityscorecards.dev/projects/github.com/sebastienrousseau/tunnelward](https://api.securityscorecards.dev/projects/github.com/sebastienrousseau/tunnelward).
- VERIFIED Registries: [crates.io/crates/tunnelward](https://crates.io/crates/tunnelward), [nuget.org/packages/Tunnelward](https://www.nuget.org/packages/Tunnelward), [repo1.maven.org/maven2/io/github/sebastienrousseau/](https://repo1.maven.org/maven2/io/github/sebastienrousseau/), [aur.archlinux.org/packages/tunnelward-bin](https://aur.archlinux.org/packages/tunnelward-bin).
- READ Research [S2] to [S8] and InjecAgent: the arXiv pages in section 4 (abstracts).
- READ MCP versioning: [modelcontextprotocol.io/specification/versioning](https://modelcontextprotocol.io/specification/versioning) and [the 2026-07-28 announcement](https://blog.modelcontextprotocol.io/posts/2026-07-28/).
- CLAIMED NIST IR 8547 final and US Executive Order 14412: from a Cloud Security Alliance research note (the primary pages were not read; NIST's returned 503).
- CLAIMED Competitor features: vendor documentation and blogs linked in section 4.
- READ Website positioning document (merged as MW in plan 2): [claude.ai/artifact/WvEvf1ze59vfy4JM2iUYt8](https://claude.ai/artifact/WvEvf1ze59vfy4JM2iUYt8) (read 2026-11-29).
- UNVERIFIED A trademark search on the name Tunnelward: none on record in any plan or doc (D2, F26).

## 14. Plan History
| Plan Version | Date | Change |
| --- | --- | --- |
| 6.5 | 2026-12-10 | v0.0.38 released (PRs #57, #58; site PR #19); P1.15 done, F4 done; C2 7 to 8 (repository 8.0 to 8.1). Status rewritten |
| 6.4 | 2026-12-10 | v0.0.38 prepared: MCP 2026-07-28 served end to end and checked with passmcp 0.0.11 (F56 to F58 found and fixed); P2.6, P1.13 and P1.15 partial; P1.8 blocked on passmcp; D33 made; re-checked, no score moved. Status rewritten |
| 6.3 | 2026-12-10 | Re-scored (engineering 6.0 to 6.2, repository 7.9 to 8.0); the header scorecard shows the previous score and the gap to 10, as the template asks. PR #57 green again: F53 to F55 found and fixed. Status rewritten |
| 6.2 | 2026-12-10 | Status rewritten: P1.14 done (SDK coverage, F49 tested, F52 found and fixed); P1.9 partial with signed answers done (ADR 0023 accepted, D31), its detail rewritten to match; D30 to D32 made; F31 and F49 done. Scores not re-scored |
| 6.1 | 2026-12-10 | Status rewritten for v0.0.38 in progress: the coverage gate and per-crate coverage measured; F31 partly done; F49 added; P1.14 modified and partial; D16 no longer covers a coverage tool. Scores not re-scored |
| 6 | 2026-12-09 | Title changed to "tunnelward - Plan" on the owner's instruction (standards PR #31). Accuracy pass at `d0832b4` (v0.0.37 released): every status figure measured again; 187 claims of plan 5 checked (12 wrong, 25 stale, all corrected); market, horizon and research rechecked against dated sources; Feature Inventory and Release Record added to the Snapshot (section 3); F41 to F48 with P0.8, P0.9, P1.22 and P1.23; P2.6 to NEXT; risk triggers for the review and the release pace marked fired. Scores not re-scored |
| 5 | 2026-12-09 | Plan 3.4 and 3.5 carried into this layout: v0.0.36 released and recorded; D27 made; P1.7 (WP-TT34) done on `feat/v0.0.37` (ADR 0022) with its interface names corrected; F33 to F38 done in v0.0.36; F40 added and fixed; P1.8 moved to v0.0.38; release count corrected from 9 to 11; title restored to the template's, "tunnelward Implementation Plan"; `docs/IMPLEMENTATION-PLAN.md` rewritten in this layout. Scores not re-scored |
| 4 | 2026-12-09 | Reformatted to the tunnelward - Plan standard; content and scores carried over, not re-verified. Title "Tunnelward Implementation Plan" became "tunnelward - Plan"; milestones regrouped into phases P0 to P2 with WP IDs in brackets; P1 to P14 mapped onto the five engineering categories (6.0); C1 to C8 unchanged (7.9) |
| 3.3 | 2026-12-09 | v0.0.35 recorded; v0.0.36 prepared on `feat/v0.0.36`: WP-TT32A, WP-TT33A, WP-L1 done there; F33 to F36 done; F37 and F38 found and fixed; F39 and D27 added from the untuned measure; P2 7 to 8 (delegation shipped); WP-TT34 moved to 0.0.37 |
| 3.2 | 2026-12-09 | v0.0.35 prepared on `feat/v0.0.35`: WP-TT33 done there (ADR 0021); F15 done; F35 and F36 added with WP-TT33A and WP-L1; WP-TT32A moved to 0.0.36; scores unchanged until it merges |
| 3.1 | 2026-12-09 | v0.0.34 recorded at `fc328cc`: WP-TT32 done (in the connector, withholding by default), WP-H2 done in code; D26 opened and made (keep as shipped); F23 and F25 closed, F33 and F34 added with WP-TT32A; C4 to 10, P14 to 6 (7.9 and 5.9); WP-TT33 next |
| 3 | 2026-12-09 | First repository copy (`docs/IMPLEMENTATION-PLAN.md`, closing AGENTS.md 13.1); rewritten from evidence at `9d83fa3`: v0.0.26 to v0.0.33 recorded, decisions D13 and D23 to D25 made, findings F25 to F32 added, re-scored (7.6 and 5.8, P14 added), MW unblocked, open decisions reordered, earlier status compressed |
| 2.1 | 2026-12-07 | Status re-verified at `9a0f82e`; v0.0.25 and PR #42 recorded; dated status paragraphs appended through 2026-12-09 |
| 2 | 2026-11-29 | Rewritten to the implementation-plan template; website plan merged as milestone MW; first REPO-STANDARD scoring |
| 1.x | 2026-11-06 to 2026-11-28 | Specification and plan page, revised in place through v0.0.23 |

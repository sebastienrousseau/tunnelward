<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Compliance mapping, v1

Which Tunnelward controls support which requirements of four
frameworks, with the evidence for each, so a deployment's assessor can
start from it. Version 1, first written for Tunnelward 0.0.24, with every
control built since; `scripts/docs-check.sh` fails when the threat model
marks a control built under an ADR this table does not map.

**What this is not.** Using Tunnelward does not make anyone compliant
with anything. Each framework applies to an organisation and its whole
system; Tunnelward is one component of it. This table says where
Tunnelward provides a mechanism a control can rely on. Whether the
control is met depends on how it is deployed, configured and operated,
which is the deployer's to show. The mapping has not been reviewed by an
auditor; a reviewed version 2 is planned.

Frameworks: Regulation (EU) 2022/2554 (**DORA**), at article level;
**ISO/IEC 27001:2022** Annex A; **NIST SP 800-53** Rev. 5; the AICPA
2017 Trust Services Criteria used for **SOC 2**.

## The mapping

| Tunnelward control | Evidence | DORA | ISO/IEC 27001:2022 | NIST SP 800-53 r5 | SOC 2 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **No inbound port**: connectors dial out; the service behind them listens only on loopback or a socket | ADR 0001; `tw-gateway/tests/tunnel.rs` | Art. 9 | 8.20, 8.21, 8.22 | SC-7, AC-17 | CC6.6 |
| **Connector identity**: mutual TLS with an X.509-SVID; the SPIFFE ID must be the certificate's; source allowlist | `admit.rs`; `tests/ownership.rs`, `tests/admission.rs` | Art. 9 | 5.16, 5.17, 8.5 | IA-3, IA-5, IA-9 | CC6.1 |
| **Route ownership**: a route reaches only the identity that owns it | FR-3; `tests/ownership.rs` | Art. 9 | 5.15, 8.3 | AC-3, AC-4 | CC6.1 |
| **Short-lived credentials and enrolment**: SVIDs of an hour by default, one-time enrolment tokens, revocation | `tw-identity/src/enrol`; `tests/enrolment.rs` | Art. 9 | 5.17, 5.18 | IA-5 | CC6.2, CC6.3 |
| **Agent authentication**: an OAuth token per call, for this resource, with its scopes; optionally bound to a key (DPoP, RFC 8705) and single-use | `[agents]`; `tests/agent_auth.rs`, `tests/dpop.rs`, `tests/cert_bound.rs` | Art. 9 | 5.17, 8.5 | IA-8, IA-9, SC-23 | CC6.1 |
| **Per-tool policy**: deny by default; forbid wins; tested offline with `tunnelward policy test` | FR-4, ADR 0006; `tests/policy.rs` | Art. 9 | 5.15, 5.18, 8.3 | AC-3, AC-6 | CC6.1, CC6.3 |
| **Approval of high-impact calls**: a person approves exactly one call, bound to its digest | FR-17, ADR 0014; `tests/approval.rs` | Art. 9 | 5.15, 8.2 | AC-3(2) | CC6.1 |
| **Idempotency keys** on high-impact tools | FR-13; `tests/idempotency.rs` | Art. 9 | 8.26 | none | CC8.1 |
| **Encryption in transit**: TLS 1.3 only, hybrid post-quantum key exchange (X25519MLKEM768) first on every hop | ADR 0002; `tw-crypto/tests/handshake.rs` | Art. 9 | 8.24 | SC-8, SC-12, SC-13 | CC6.7 |
| **Gateway-blind mode** (experimental): call arguments sealed to the connector, unreadable by the gateway | ADR 0016; `tests/blind.rs` | Art. 9 | 8.24, 8.12 | SC-8 | CC6.7 |
| **Connector-signed answers**: the connector signs the digests of each `tools/call` request it got and answer it sent; the agent checks both offline, so a gateway that changed either is caught; the receipt names the answer. Streams and answers over the limit go unsigned | ADR 0023; `tw-mcp/tests/answer_vectors.rs`, `tw-connector/tests/answers.rs`, `tw-gateway/tests/audit.rs` | Art. 9 | 8.24 | SC-8, SI-7, AU-10 | CC6.7 |
| **Tamper-evident audit log**: hash-chained, composite ML-DSA-65 + Ed25519 signed checkpoints, per-call receipts, verifiable offline | ADR 0008, 0007; `tw-audit/tests/log.rs`, `tests/audit.rs` | Art. 10, Art. 17 | 8.15, 5.28 | AU-2, AU-3, AU-9, AU-10, AU-12 | CC7.2 |
| **Monitoring and alerting**: metrics, OTLP spans, OCSF export to a SIEM, risk score and canaries | ADR 0010, 0011, 0013; `tests/risk.rs`, `tests/siem_tls.rs` | Art. 10 | 8.16 | SI-4, AU-6 | CC7.2, CC7.3 |
| **Admission by attestation**: only connectors fronting a server passmcp tested, signed by a trusted key, recent and not revoked | FR-5, ADR 0009; `tests/attestation.rs` | Art. 28 | 5.19, 5.21, 8.29 | SR-4, SI-7 | CC7.1, CC9.2 |
| **Tool-list guard**: a rewritten or new tool refused before an agent sees it | ADR 0017; `tw-connector/tests/pinned.rs` | Art. 9 | 8.26, 8.32 | SI-7, CM-3 | CC7.1, CC8.1 |
| **Tool metadata checks**: hidden Unicode, instructions, encoded text and links in a tool's description refused at registration; homoglyph and duplicate tool names refused | ADR 0019; `tw-mcp/tests/corpus.rs`, `tw-gateway/tests/tools.rs` | Art. 9 | 8.7, 8.26 | SI-3, SI-10 | CC6.8 |
| **Tool result checks**: a result with hidden Unicode or text addressed to the model withheld by the connector, each finding audited. Heuristic: plain-English instructions pass, so per-call policy stays the control | ADR 0020; `tw-connector/tests/results.rs`, `tw-gateway/tests/result_findings.rs`, `tw-mcp/tests/results_corpus.rs` | Art. 9 | 8.7, 8.26 | SI-3, SI-10, SI-15 | CC6.8, CC7.2 |
| **Delegated identity**: the user and the agent acting for them both named per call (RFC 8693 `act` chains, depth limit); tools that act for a user denied to a client acting for itself | ADR 0021; `tw-gateway/tests/delegation.rs` | Art. 9 | 5.15, 5.16, 8.5 | AC-3, AC-6, IA-8 | CC6.1, CC6.3 |
| **Filtered tool lists**: an agent's `tools/list` holds only the tools policy lets it call; an unreadable list is withheld | ADR 0022; `tw-gateway/tests/listed.rs` | Art. 9 | 5.15, 8.3 | AC-3, AC-6 | CC6.1, CC6.3 |
| **Connector-held downstream credentials**: the key to the target stays on the connector (a file, or a Vault or OpenBao secret rotated in place) and never reaches the agent or crosses the tunnel | ADR 0022; `tw-gateway/tests/credential.rs`, `tw-cli/tests/credential_files.rs` | Art. 9 | 5.17, 8.5 | IA-5, IA-5(7) | CC6.1 |
| **Resource limits**: every limit checked before allocation; per-client rate limits | `tw-proto/src/limits.rs`; `tests/ingress_limits.rs`, `tests/cranker.rs` | Art. 9 | 8.6 | SC-5 | A1.1 |
| **Graceful operation**: drain, dark mode, leases, several connectors and gateways per route | ADR 0005; `tests/drain.rs`, `tests/dark.rs`, `tests/failover.rs` | Art. 11 | 8.14 | CP-10, SC-5 | A1.2 |
| **Privacy by design**: client addresses as keyed-hash pseudonyms, arguments and results as digests, raw addresses only on opt-in and for at most 30 days | `[audit]`; [DPIA template](../DPIA.md) | Art. 9 | 5.34, 8.11 | AU-3 | P4.1 |
| **Supply chain of Tunnelward itself**: signed tags and releases, SBOM, SLSA provenance, `cargo vet`, `cargo deny`, pinned CI actions, no `unsafe` | `.github/workflows/release.yml`, `supply-chain/`, `deny.toml` | Art. 28 | 5.21, 8.8, 8.25, 8.28 | SR-3, SR-4, SR-11, SA-11, CM-14 | CC7.1, CC8.1 |
| **Cryptographic inventory**: each connection's TLS version, key exchange, cipher suite and key | `tunnelward crypto report`; `tw-cli/tests/crypto_report.rs` | Art. 8 | 5.9, 8.24 | CM-8, SC-13 | CC6.1 |

## What the deployer provides

The controls above assume the deployment does its part. Among others:

- Keys and certificates kept on protected hosts (or an HSM), and rotated.
- The OAuth issuer, its users and their scopes managed (joiners, movers,
  leavers).
- The audit log retained, backed up and reviewed, and its public key
  kept where an investigator can trust it.
- Policy and route owners reviewed, and changes to them approved.
- The gateway's availability: redundancy, DDoS protection, monitoring.
- Incident response, for which the audit log and receipts are evidence.

## Known gaps

The [threat model](../security/THREAT-MODEL.md#known-gaps) keeps the
list: its known gaps and the rows it marks planned, each with the release
it is planned for. This page does not copy it, so it cannot fall behind
it. Each gap is on the [roadmap](../../ROADMAP.md).

<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Roadmap

What is planned after the current release, in order. Plans change; the
[CHANGELOG](CHANGELOG.md) records what shipped. Each release adds 0.0.1
to the version.

## Next releases

(Identity integrations, the Keycloak, Entra ID and Okta guides and SLSA
Build Level 3 shipped in v0.0.29; OpenVEX, the signing keys and the
reproducible release build in v0.0.28. v0.0.30 shipped operations: the
Gateway API routes, Splunk and Sentinel alerts, version-skew tests, a
multi-region reference architecture, and live tests of the Keycloak
guide and cert-manager; Entra ID and Okta need a tenant, so
`scripts/oidc-live.sh` checks your own. v0.0.31 shipped developer
experience: the five-minute quickstart, `examples/`, deb, rpm, AUR,
Nix and winget packages, and the NuGet and Maven Central packages,
which wait for the maintainer's registry accounts to be published;
see `docs/PACKAGING.md`. v0.0.32 shipped readiness: audit search,
dispute bundles, a read-only console checked against WCAG 2.2 AA,
conformance kit 1.0, signed rpms and registry publishing from CI.
v0.0.33 shipped the tool checks at registration with their measured
rates (`docs/tool-checks.md`), protocol `tw/2` carrying tool names, a
tool name on one route set only, and `tunnelward tools check`.
v0.0.34 shipped the same checks on tool results, withheld at the
connector, with their measured rates and misses. v0.0.35 shipped
delegated identity: RFC 8693 `act` chains in policy and audit, tools
that act for a user refused to a client acting for itself, and a rate
limit per OAuth client. v0.0.36 shipped result findings in the audit
log and the result checks measured on text they were not tuned on:
they catch injection wording, not intent, so the per-call policy stays
the control. v0.0.37 shipped tool lists filtered by the policy, so
agents see only the tools they may call, and the downstream key held
by the connector, so agents never hold it. v0.0.38 shipped answers the
connector signs, beside the gateway's receipts; signing keys scoped to
routes; and MCP's 2026-07-28 revision through the gateway and the
connector. v0.0.39 shipped the guard on the desktop, a program between an
agent and one MCP server on the same computer.)

From a review of the research on MCP security: enforcement belongs
outside the model, so each of these is a deterministic check at the
gateway or connector.

- **v0.0.40**: a connector in Java. **v0.0.41**: certificates by ACME.
  **v0.0.42**: a control-plane console.
- **When what they need exists**: attestations that name the tool set,
  sensitivity levels and labels on tools (a passmcp release whose
  statements name each tool's digest); external timestamps on audit
  checkpoints (the choice of a timestamp authority); a cryptographic
  bill of materials.

## Later

A gateway in a confidential-computing enclave, attested to connectors;
post-quantum certificates once the standards and SPIRE support them;
continuous re-attestation; approvers signing with their own hardware
key; revocation pushed through OpenID Shared Signals; formal models of
the register handshake and gateway-blind mode; a second maintainer from
another organisation.

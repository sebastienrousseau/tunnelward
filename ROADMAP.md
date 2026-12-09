<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Roadmap

What is planned after the current release, in order. Plans change; the
[CHANGELOG](CHANGELOG.md) records what shipped. Each release adds 0.0.1
to the version.

## Tool trust and delegated identity (v0.0.38)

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
by the connector, so agents never hold it.)

From a review of the research on MCP security: enforcement belongs
outside the model, so each of these is a deterministic check at the
gateway or connector.

- **v0.0.38**: attestations that name the tool set, signing keys scoped
  to routes and sensitivity levels, sensitivity labels on tools;
  connector-signed answers in call receipts; external timestamps on
  audit checkpoints; a cryptographic bill of materials.

## Later

A gateway in a confidential-computing enclave, attested to connectors;
post-quantum certificates once the standards and SPIRE support them;
continuous re-attestation; approvers signing with their own hardware
key; revocation pushed through OpenID Shared Signals; MCP's 2026-07-28
revision once clients adopt it; formal models of the register handshake
and gateway-blind mode; a second maintainer from another organisation.

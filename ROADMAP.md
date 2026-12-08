<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Roadmap

What is planned after the current release, in order. Plans change; the
[CHANGELOG](CHANGELOG.md) records what shipped. Each release adds 0.0.1
to the version.

## Readiness (v0.0.27 to v0.0.32)

- **v0.0.27**: a .NET SDK (connector, gateway-blind helper and
  receipt verifier). The TypeScript and Java receipt verifiers shipped
  in 0.0.26.
- **v0.0.28**: supply chain: builds reproduced by a second builder, SLSA
  Build Level 3, OpenVEX statements, `security.txt`.
- **v0.0.29**: identity integrations (SPIRE, cert-manager, Vault) and
  tested OAuth guides for Entra ID, Okta and Keycloak.
- **v0.0.30**: operations: the Kubernetes Gateway API, Splunk and
  Sentinel content, a multi-region reference architecture, version-skew
  tests. (SLOs and runbooks shipped early, in v0.0.26.)
- **v0.0.31**: developer experience: a five-minute quickstart, an
  examples repository, packages for common package managers.
- **v0.0.32**: the console's accessibility audit, audit search and
  receipt export for disputes, conformance kit 1.0, a bug bounty.

## Tool trust and delegated identity (v0.0.33 to v0.0.38)

From a review of the research on MCP security: enforcement belongs
outside the model, so each of these is a deterministic check at the
gateway or connector.

- **v0.0.33**: tool-metadata checks at registration (hidden
  instructions, URLs, encoded content, hidden Unicode), with a published
  false-positive rate; tool names normalised, and the same tool name on
  two routes refused.
- **v0.0.34**: the same checks on tool results.
- **v0.0.35**: delegated identity: an agent acting for a user (OAuth
  token exchange, RFC 8693), user and service personas, the agent never
  exceeding its user; per-identity rate limits.
- **v0.0.36**: the connector attaches downstream credentials itself, so
  agents never hold them; agents see only the tools they may call.
- **v0.0.37**: attestations that name the tool set, signing keys scoped
  to routes and sensitivity levels, sensitivity labels on tools.
- **v0.0.38**: connector-signed answers in call receipts; external
  timestamps on audit checkpoints; a cryptographic bill of materials.

## Later

A gateway in a confidential-computing enclave, attested to connectors;
post-quantum certificates once the standards and SPIRE support them;
continuous re-attestation; approvers signing with their own hardware
key; revocation pushed through OpenID Shared Signals; MCP's 2026-07-28
revision once clients adopt it; formal models of the register handshake
and gateway-blind mode; a second maintainer from another organisation.

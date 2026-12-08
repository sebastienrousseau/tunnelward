<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# 6. The audit log and evidence

The audit log records every request, every admin action and every
connector registration, accepted or refused, as JSON Lines. Each line
carries the hash of the one before it, and signed checkpoints cover the
chain, so a removed, reordered or edited line is found by anyone with
the public key, offline (ADR 0008). The format is in
[`audit.rs`](../../crates/tw-cli/src/audit.rs).

## Turning it on

```bash
tunnelward audit keygen --out audit.key   # audit.key, audit.key.pub, audit.key.pseudonym
```

```toml
[audit]
path = "audit.jsonl"
key = "audit.key"
checkpoint_every = 1000   # a signed checkpoint after this many lines
checkpoint_secs = 60      # or after this long
receipts = false          # true: a signed receipt on every answer
```

Checkpoints and receipts are signed with a composite ML-DSA-65 and
Ed25519 key: both signatures must verify, so the log holds even if one
of the two algorithms is broken (ADR 0007).

## What it records, and what it does not

For each request: who called (the OAuth client id, the AI provider the
gateway saw, the evidence level, and any claim the evidence does not
back), what (host, path, the MCP calls in the body), the decision, its
error id and status, the risk score and its signals, `would_deny` in
shadow mode, digests of the request and response bodies, and the time
taken. Each connector registration is an entry of its own: the identity
its certificate proved, what it claimed, the attestation and the MCP
server it was admitted with, or why it was refused. Client addresses
and certificates are kept as keyed-hash pseudonyms, with the
`.pseudonym` key, and arguments and results as digests, never in the
clear. `raw_days` (at most 30, 0 by default) keeps raw client
addresses beside the log for that long, for incident response.
[`docs/DPIA.md`](../DPIA.md) states each field for a data protection
impact assessment.

## Checking it

```bash
tunnelward audit verify --key audit.key.pub audit.jsonl
```

checks the chain, the order and every checkpoint's signature. After a
key rotation, pass both public keys, comma-separated.

## Rotating the signing key

Make a new key with `tunnelward audit keygen --out audit-2.key`, point
`[audit] key` at it (keep `pseudonym_key` as it is: a new one ends
linkability across the rotation), then `POST /keys/rotate` on the admin
API. The gateway checkpoints everything already queued with the old
key, then signs checkpoints and receipts with the new one; no request
waits and nothing goes unsigned. From then on, `audit verify` needs
both public keys, and a receipt verifies with the key that was in use
when it was issued. Without the admin API, a restart does the same.

## Receipts

With `receipts = true`, every answer carries a `tw-receipt`: a signed
statement of the call, its decision and digests, which the caller can
keep and anyone can check without the log:

```bash
tunnelward receipt verify --key audit.key.pub <receipt>
```

A caller can check them in its own code too, with nothing but its
runtime: the TypeScript verifier on Node 24.7 or later
([`sdk/typescript/receipt`](../../sdk/typescript/receipt/README.md)) and
the Java one on JDK 25 or later
([`sdk/java/receipt`](../../sdk/java/receipt/README.md)).

## To a SIEM

`tunnelward audit export audit.jsonl` writes the entries as OCSF 1.3.0
events. `[audit.export]` ([`export.rs`](../../crates/tw-cli/src/export.rs))
sends them live, over TLS, as they are written.

### Splunk and Microsoft Sentinel

[`deploy/siem/`](../../deploy/siem) has six alerts for each, the same in
both: many refused requests from one client, an agent identity
mismatch, a refused connector registration, an admin change, a policy
in shadow mode that would deny, and a request with a risk score of 70
or more.

- **Splunk:** `splunk/props.conf` defines the sourcetype
  `tunnelward:ocsf`, one event per line; `splunk/savedsearches.conf`
  holds the alerts. Splunk's TCP input does not read the octet-counted
  framing `[audit.export.syslog]` sends, so put a relay that writes one
  message per line in front (SC4S, rsyslog, syslog-ng), or index the
  output of `tunnelward audit export`.
- **Sentinel:** send `[audit.export.syslog]` to a host with the Azure
  Monitor Agent and a Syslog data collection rule for facility
  `log_audit`. Save `sentinel/TunnelwardOCSF.kql` as a workspace
  function named `TunnelwardOCSF`; each file in `sentinel/rules/` is a
  scheduled analytics rule's query, its name and severity in its
  header.

**Tested:** every field a search or rule names, and every event class
it filters on, is checked against the events the gateway exports
(`crates/tw-audit/tests/siem_content.rs`), so a change to the OCSF
mapping that breaks an alert fails the build. **Not tested:** the
content in a running Splunk or Sentinel; check the thresholds against
your traffic.

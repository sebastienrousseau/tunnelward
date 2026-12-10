<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- title: The Tunnelward audit log and its evidence -->
<!-- description: A hash-chained audit log with signed checkpoints: turning it on, what it records, checking it offline, searching it, receipts and sending it to a SIEM. -->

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
previous_keys = []        # .pub files of keys that signed it before `key`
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
taken. When the connector's result checks find something in a tool's
answer (chapter 4), the entry's `result_findings` lists each: the tool,
the kind, where, and whether it was withheld, never the text. Each connector registration is an entry of its own: the identity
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

## Searching it

```bash
tunnelward audit search --key audit.key.pub --decision refused \
  --tool delete_file --since 2026-12-01T00:00:00Z audit.jsonl
```

verifies the whole log first, as `audit verify` does, and searches only
a log that passes: an entry it prints is one the signed chain backs. It
prints the newest matches as JSON Lines, newest first, each with its
`seq`, its time in RFC 3339 and `signed`, false for lines after the
last checkpoint. Filters, all optional and all required to match:
`--request`, `--decision`, `--tool`, `--finding` (a result finding's
kind, such as `instructions`), `--client` (the OAuth client id),
`--path` (a prefix), `--error`, `--min-risk`, `--since` and `--until`.
`--limit` is 100 by default and 1,000 at most; the count of every match
goes to standard error.

## Disputes

When a caller disputes what the gateway did with a request, give them
the evidence for that one request, not the log:

```bash
tunnelward audit dispute --key audit.key.pub --request <id> \
  --receipt <receipt | file | -> --out dispute.json audit.jsonl
tunnelward audit dispute verify --key audit.key.pub dispute.json
```

The bundle (`tunnelward-dispute/1`, JSON) holds the request's line, the
lines after it up to the checkpoint that signs them, exactly as the log
holds them, and the caller's receipt if they kept one. `dispute verify`
needs nothing but the bundle and the gateway's public key, which the
person checking must get from you, not from the bundle: it follows the
chain to the checkpoint, checks its signature, and checks that the
receipt is signed, names the same request and is the one whose digest
the entry recorded. Changing any byte of the entry fails it. The lines
between the request and its checkpoint are other callers' entries, with
addresses as pseudonyms and bodies as digests, at most a checkpoint
interval of them: lower `checkpoint_every` if that is too many to
share. A request no checkpoint signs yet has no bundle until the next
checkpoint, at most `checkpoint_secs` later.

## Rotating the signing key

Make a new key with `tunnelward audit keygen --out audit-2.key`, point
`[audit] key` at it (keep `pseudonym_key` as it is: a new one ends
linkability across the rotation), then `POST /keys/rotate` on the admin
API. The gateway checkpoints everything already queued with the old
key, then signs checkpoints and receipts with the new one; no request
waits and nothing goes unsigned. From then on, `audit verify` needs
both public keys (add the old one to `previous_keys`, so the gateway's
own console can check the whole log after a restart), and a receipt verifies with the key that was in use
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

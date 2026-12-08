<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# Conformance kit 1.0

The conformance kit shows that a gateway, Tunnelward's or another
implementation of `tw/1`, accepts what a connector may send and refuses
what it must refuse. It connects as a connector, with an X.509-SVID the
gateway trusts, and needs nothing else from the gateway's operator.

```bash
tunnelward conformance --gateway gateway.example.org:8443 \
  --server-name gateway.example.org --ca ca.crt --cert svid.crt --key svid.key \
  --format json > report.json
```

The command exits 0 only when every check passes. The same checks are a
library, `tunnelward-conformance` (MIT OR Apache-2.0), for a test suite
of your own: `tunnelward_conformance::run`.

## The checks

A gateway conforms to version 1.0 when every check below passes.

| Id | Name | The gateway must |
| :--- | :--- | :--- |
| `TWC-001` | `alpn` | refuse a connection that does not offer `tw/1` |
| `TWC-002` | `malformed` | answer bytes that are not a frame with `Reject` `Malformed` |
| `TWC-003` | `oversized` | answer a length prefix over its limit before reading the body |
| `TWC-004` | `version` | answer an unknown protocol version with `Reject` `UnsupportedVersion` |
| `TWC-005` | `identity` | answer a SPIFFE ID that is not the certificate's with `Reject` `IdentityMismatch` |
| `TWC-006` | `register` | accept a valid registration, then open HTTP/2 as the client |

## The report

`--format json` writes one object in the format
`tunnelward-conformance/1`:

| Field | What it holds |
| :--- | :--- |
| `format` | `tunnelward-conformance/1` |
| `spec` | the version of the checks, `1.0` |
| `kit` | the version of the kit that ran them |
| `protocol` | `tw/1` |
| `started_ms` | when the run started, in milliseconds since 1970 |
| `target` | `addr`, `server_name`, `spiffe_id` and `route`: what was checked, as whom |
| `passed` | true when every check passed |
| `outcomes` | one object per check, in the table's order: `id`, `check` (the name), `requirement`, `passed`, and `detail`, what the gateway did |

## What stays stable

- A check's id never changes and is never given to another check. A
  check whose meaning changes gets a new id; the old one is retired,
  not reused. `check_ids_never_change` in the crate pins the list.
- A new check means a new spec version: 1.1 adds checks to 1.0, and a
  gateway that conforms to 1.1 conforms to 1.0.
- Fields may be added to the report within `tunnelward-conformance/1`;
  read it ignoring fields you do not know. Removing or changing a field
  makes it `tunnelward-conformance/2`.
- `detail` is for people and may change between kit versions; match on
  `id` and `passed`.

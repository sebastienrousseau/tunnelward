<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# External security review: scope

This is the brief for the first external review of Tunnelward. It names
the code under review, what to look at first, what is already checked
mechanically, and what is known to be missing, so reviewers spend their
time where nothing else looks. The threat model behind it is
[THREAT-MODEL.md](THREAT-MODEL.md).

Review a fixed commit: the tag the engagement names (`v0.0.24` or
later), never a moving branch.

## In scope

Three crates, about 4,200 lines of Rust under `src/` (unit tests
included, integration tests not). They are the
part of Tunnelward that decides who a connector is and keeps traffic
confidential; everything else builds on them.

| Crate | Lines | What it does | Modules |
| :--- | ---: | :--- | :--- |
| `tunnelward-crypto` (`crates/tw-crypto`) | 1,481 | Every TLS configuration (TLS 1.3 only, hybrid X25519MLKEM768 first), composite ML-DSA-65 + Ed25519 signatures, and gateway-blind mode's HPKE and X-Wing | `config`, `holder`, `rotating`, `identity`, `composite`, `hpke`, `xwing`, `blind` |
| `tunnelward-identity` (`crates/tw-identity`) | 1,664 | The SPIFFE ID in an X.509-SVID, the enrolment CA and its signing requests, and the SPIFFE Workload API client, over a hand-written DER and protobuf reader | `der`, `x509`, `enrol`, `proto`, `workload`, `key` |
| `tunnelward-proto` (`crates/tw-proto`) | 1,100 | The register frames sent before a connector connection becomes HTTP/2: length-prefixed CBOR, validation and hard limits | `codec`, `frame`, `validate`, `limits`, `io`, `code` |

### Context, read but not reviewed

The code that uses those crates to admit a connector, to follow a
finding to its consequence:

- `crates/tw-gateway/src/admit.rs`: TLS, ALPN `tw/1`, the register
  frame, the SPIFFE ID check against the client certificate, the answer.
- `crates/tw-gateway/src/claims.rs`, `attestation.rs`: route ownership
  and admission by passmcp attestation (ADR 0009).
- `crates/tw-gateway/src/enrol/`: the enrolment and renewal endpoints
  that run the CA in `tunnelward-identity`.
- `crates/tw-connector/src/blind.rs`, `guard.rs`: the connector's side
  of gateway-blind mode (ADR 0016) and the tool-list guard (ADR 0017).

## What to look at first

In order of where a defect would cost most and where the least outside
review has happened.

1. **HPKE and X-Wing, written here** (`hpke.rs`, 436 lines; `xwing.rs`,
   255 lines; `blind.rs`, 182 lines). No HPKE or X-Wing implementation
   was available on aws-lc-rs, so ADR 0016 composes them over its
   primitives (ML-KEM-768, X25519, SHA3-256, HKDF, HMAC, AES-256-GCM).
   This is the only protocol construction in the project not taken from
   an audited library. Questions: key schedule and nonce handling
   against RFC 9180; the X-Wing combiner against draft-11; the response
   key exported from the HPKE context and used with a fixed nonce, once
   per call; what binds a call's AAD; behaviour on a malformed or
   low-order X25519 share.
2. **Pre-authentication parsing in the enrolment CA** (`enrol/keys.rs`,
   `x509.rs`, `der.rs`). The gateway reads a PKCS#10 request from any
   client that holds a one-time token, before any other proof. The DER
   reader is ours (definite lengths, low tag numbers only). Questions:
   whether a request can make the CA certify a key the sender does not
   hold, or an identity the token does not allow; whether the issued
   certificate's extensions are what SPIFFE requires.
3. **Composite signatures** (`composite.rs`). Sign the audit log's
   checkpoints and receipts (`tw-audit`), the AI-provider address
   snapshots (`providers`) and the control plane's config bundles
   (`tw-cli/src/control`). Both halves must verify; each signs
   behind a fixed domain label. Questions: label separation, encoding
   of the two signatures, and verification that cannot pass on one half.
4. **TLS policy** (`config.rs`, `holder.rs`, `rotating.rs`). Questions:
   whether any path offers TLS 1.2 or a classical-only group under
   `HybridOnly`; the `AnyHolder` verifier (accepts any client
   certificate and checks only that the client signed the handshake
   with its key, for RFC 8705 bound tokens): whether it can be selected
   where identity is required; certificate rotation races.
5. **SPIFFE ID extraction** (`lib.rs` `spiffe_id`). It runs on a
   certificate the handshake has already verified, and admission rests
   on it. Questions: one URI SAN exactly, as X.509-SVID requires;
   confusion between SAN types or encodings.
6. **Register frames** (`tunnelward-proto`). Lengths are checked before
   allocation; frames are CBOR with stable codes. Lower priority: this
   crate has the most mechanical checking (below).

## Already checked mechanically

So that review time goes elsewhere. Each runs in CI on every pull
request unless stated.

| Check | Covers |
| :--- | :--- |
| `unsafe_code = "forbid"` (workspace lints) and `scripts/unsafe-boundary.sh` | No unsafe code in any published crate |
| clippy denies `unwrap_used`, `expect_used`, `panic` outside tests | No panicking shortcuts on input |
| Kani 0.68.0, 2 proofs (`cargo xtask kani`) | Frame length checks and framing in `tw-proto` never panic or over-read |
| Miri (`cargo xtask miri`) | `tw-proto`'s tests under Miri |
| cargo-fuzz, 8 targets, seeds replayed and 60 s each per PR (`fuzz/`); ClusterFuzzLite on each PR's changed code, 10 min (`cflite.yml`); 30 min each weekly (`fuzz.yml`) | Frame decoder, PROXY protocol, MCP envelope, SVID reader, signing-request reader, certificate readers, blind-mode open, tool-metadata and result checks |
| Property tests (`tw-proto/tests/properties.rs`) | Valid frames round-trip; no input panics or reads past its limit |
| RFC 9180 test vectors | The HPKE key schedule (with DHKEM(X25519) for the vectors) |
| draft-connolly-cfrg-xwing-kem-11 known answers | X-Wing encapsulation and decapsulation, the draft's seeds expanded through kyberlib (test only) |
| NIST ACVP vectors, ML-DSA-65 | The post-quantum half of composite signatures is FIPS 204 |
| ML-KEM-768 differential against kyberlib (2,000 round trips each way, 500 tampered ciphertexts) | aws-lc-rs's ML-KEM agrees with an independent implementation |
| Handshake tests (`tw-crypto/tests/handshake.rs`) | X25519MLKEM768 is negotiated; `HybridOnly` refuses a classical-only peer; mutual TLS refuses a missing or foreign certificate |
| `cargo deny`, `cargo vet` | Dependency advisories, licences, sources and provenance |

81 tests across the three crates (24 in `tw-proto`, 28 in `tw-crypto`,
29 in `tw-identity`).

## Known limitations

Stated so they are not reported as findings unless the reviewer thinks
the reasoning is wrong.

- **Gateway-blind mode is experimental** (`experimental = true`, ADR
  0016): one JSON answer per call, no key discovery, and the browser
  helper is untested in a browser.
- **X-Wing private keys are kept expanded** (2,400 + 32 bytes), not as
  the draft's 32-byte seed, because aws-lc-rs has no SHAKE256 or seeded
  ML-KEM key generation.
- **No certificate revocation lists or OCSP.** SVIDs are short-lived
  (default 3,600 s, configurable from 300 s to 7 days); revoking an
  enrolment stops renewal and the SVID lapses within one lifetime.
- **Classical fallback is on by default.** `KeyExchange` defaults to
  X25519MLKEM768 first, then X25519 and secp256r1; `HybridOnly` removes
  the fallback.
- **Certificates are classical** (ECDSA P-256, as SPIRE issues). Post-
  quantum signatures cover only what Tunnelward signs itself (ADR 0002).
- **The Workload API protobuf reader is not fuzzed.** It reads only from
  the local SPIRE agent's Unix socket; its parser is private.
- **No formal models yet.** Tamarin or ProVerif models of the register
  handshake and gateway-blind mode are planned after this review.

## Build and run

```bash
cargo xtask ci                                   # the gate: every CI check
cargo test --locked -p tunnelward-crypto -p tunnelward-identity -p tunnelward-proto
cargo xtask fuzz 60 blind                        # one fuzz target (nightly)
cargo xtask kani                                 # the Kani proofs
```

[DEVELOPMENT.md](../../DEVELOPMENT.md) has the toolchain and the rest.

## Reporting

Findings go through [SECURITY.md](../../SECURITY.md): GitHub private
vulnerability reporting, acknowledged within 72 hours. Each finding
needs a severity, the commit it was found at, and a reproducer where one
can be written; a fix lands with a test that fails before it.

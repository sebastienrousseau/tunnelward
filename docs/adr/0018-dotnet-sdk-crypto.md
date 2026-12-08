<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau -->
<!-- SPDX-License-Identifier: GPL-3.0-only -->

# ADR 0018: The .NET SDK takes ML-DSA and ML-KEM from the platform and writes the 25519 halves

- Status: Accepted, implemented in 0.0.27
- Date: 2026-12-08

## Context

The SDKs verify receipts (ADR 0008) and, for gateway-blind mode, seal
calls (ADR 0016). Both use a classical and a post-quantum algorithm
together: receipts are signed with Ed25519 and ML-DSA-65 (ADR 0007),
blind mode encapsulates with X-Wing, X25519 and ML-KEM-768. The
TypeScript and Java SDKs find all four in their runtimes.

.NET 10 has ML-DSA (`MLDsa`) and ML-KEM (`MLKem`), but only where the
operating system provides them: Windows with CNG's post-quantum
algorithms, Linux with OpenSSL 3.5 or later. On macOS both report
`IsSupported = false`. .NET has no Ed25519 and no X25519 on any
platform.

The options were a NuGet package that has all four (BouncyCastle), all
four written here, or the platform's post-quantum algorithms with the
two 25519 algorithms written here. Rule 7 of AGENTS.md asks for no new
dependency.

## Decision

- **ML-DSA-65 and ML-KEM-768 come from the platform.** Where it lacks
  them, the SDK throws `PlatformNotSupportedException` naming what is
  needed, and `Receipt.IsSupported` says so beforehand. It never falls
  back to the classical half alone.
- **Ed25519 verification is written here** (`Ed25519.cs`), a port of
  RFC 8032's reference code (section 6): extended coordinates,
  non-canonical points and an `s` at or above the group order refused,
  and the cofactorless check `[s]B = R + [k]A`. It uses `BigInteger`,
  which is not constant time; verification handles only public values,
  so this leaks nothing. The class is internal and verifies only.
- **X25519 is written here** for blind mode (`X25519.cs`), separately
  and constant time, because it handles the agent's ephemeral secret: a
  port of TweetNaCl's `crypto_scalarmult`, sixteen 16-bit limbs, a
  255-step Montgomery ladder with masked swaps, nothing branching or
  indexing on the scalar. An all-zero result is refused, as aws-lc
  does. SHA3-256, HMAC-SHA256, HKDF and AES-256-GCM come from the
  platform.

## Evidence

- `crates/tw-audit/tests/sdk_ed25519.rs` is a differential test against
  aws-lc, the gateway's own Ed25519: 64 fresh keys, each with a valid
  signature and seven tamperings (public key, R, S and message bits,
  `S + L`, a non-canonical R, a short signature), and five edge cases
  with small-order and malformed keys. aws-lc decides every expected
  verdict. Dropping the `s < L` check or the `y < p` check each fails
  it.
- RFC 8032's first test vector verifies, and fails with one byte
  changed.
- `crates/tw-crypto/tests/sdk_x25519.rs` checks the SDK's X25519
  against aws-lc: RFC 7748's two vectors, then random scalars on 64
  random u-coordinates and eight edge ones (0, 1, p - 1, p, p + 1, all
  ones, a point of order 8). Dropping the mask on u's top bit fails it.
  Doing one final reduction instead of TweetNaCl's two is not caught:
  random inputs almost never need the second.
- `crates/tw-mcp/tests/sdk_interop.rs` runs a blind exchange between
  the .NET helper and the Rust connector side, both ways. A helper that
  leaves the tool name out of the AAD fails it.
- `crates/tw-audit/tests/sdk_receipts.rs` gives the .NET verifier the
  same 11 receipts as the TypeScript and Java ones, on .NET 10 with
  OpenSSL 3.5 (Alpine 3.23). A verifier that skips the ML-DSA half fails
  it.

## Consequences

- The .NET SDK works on Windows and on Linux with OpenSSL 3.5; on macOS
  it reports that it cannot, rather than verify half a signature.
  `scripts/sdk-interop.sh` runs the .NET receipt check in a Linux
  container there (`scripts/dotnet-linux.sh`).
- Two more implementations to keep: Ed25519 verification (about 130
  lines, RFC 8032) and X25519 (about 200 lines, RFC 7748); their
  differential tests run with every interop check.
- If .NET adds Ed25519 and X25519, the SDK switches to them and keeps
  the tests.
